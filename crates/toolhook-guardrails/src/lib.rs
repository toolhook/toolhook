use std::collections::{BTreeSet, VecDeque};
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aho_corasick::AhoCorasick;
use glob::Pattern;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlparser::ast::{self, Query, SetExpr, Statement, TableFactor, Visit, Visitor};
use sqlparser::dialect::{MySqlDialect, PostgreSqlDialect, SQLiteDialect};
use sqlparser::parser::Parser;
use thiserror::Error;
use toolhook_i18n::{tr, Locale, MsgKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SqlDialectKind {
    Postgres,
    MySql,
    Sqlite,
}

#[derive(Debug, Error)]
pub enum GuardrailError {
    #[error("{message}")]
    SqlBlocked { code: &'static str, message: String },
    #[error("{0}")]
    RateLimited(String),
    #[error("{0}")]
    LoopBreakerOpen(String),
}

#[derive(Debug, Clone)]
pub struct SanitizedSql {
    pub sql: String,
    pub driver_prefix: String,
    pub driver_suffix: String,
}

const PG_BLOCKED_FUNCS: &[&str] = &[
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "pg_stat_file",
    "lo_import",
    "lo_export",
    "dblink",
    "dblink_exec",
    "pg_sleep",
    "set_config",
    "query_to_xml",
    "pg_terminate_backend",
    "pg_cancel_backend",
];

const MYSQL_BLOCKED_FUNCS: &[&str] = &[
    "load_file",
    "sleep",
    "benchmark",
    "get_lock",
    "sys_exec",
    "sys_eval",
];

const SQLITE_BLOCKED_FUNCS: &[&str] = &["load_extension", "fts3_tokenizer", "writefile", "edit"];

struct SafetyVisitor<'a> {
    dialect: SqlDialectKind,
    locale: Locale,
    blocked_err: Option<GuardrailError>,
    referenced_tables: BTreeSet<String>,
    cte_names: BTreeSet<String>,
    _marker: &'a (),
}

impl<'a> SafetyVisitor<'a> {
    fn is_blocked_func(&self, lower_name: &str) -> bool {
        match self.dialect {
            SqlDialectKind::Postgres => PG_BLOCKED_FUNCS.contains(&lower_name),
            SqlDialectKind::MySql => MYSQL_BLOCKED_FUNCS.contains(&lower_name),
            SqlDialectKind::Sqlite => SQLITE_BLOCKED_FUNCS.contains(&lower_name),
        }
    }
}

impl<'a> Visitor for SafetyVisitor<'a> {
    type Break = ();

    fn pre_visit_statement(&mut self, stmt: &Statement) -> ControlFlow<Self::Break> {
        match stmt {
            Statement::Query(_) => ControlFlow::Continue(()),
            Statement::Explain { analyze: false, .. } => ControlFlow::Continue(()),
            Statement::Explain { analyze: true, .. } => {
                self.blocked_err = Some(GuardrailError::SqlBlocked {
                    code: "SQL_EXPLAIN_ANALYZE_BLOCKED",
                    message: tr(self.locale, MsgKey::GuardrailSqlExplainAnalyzeBlocked, &[]),
                });
                ControlFlow::Break(())
            }
            other => {
                let kind = format!("{other:?}")
                    .split('{')
                    .next()
                    .unwrap_or("WRITE")
                    .trim()
                    .to_owned();
                self.blocked_err = Some(GuardrailError::SqlBlocked {
                    code: "SQL_WRITE_BLOCKED",
                    message: tr(
                        self.locale,
                        MsgKey::GuardrailSqlWriteBlocked,
                        &[("stmt", &kind)],
                    ),
                });
                ControlFlow::Break(())
            }
        }
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        if let Some(with) = &query.with {
            for cte in &with.cte_tables {
                self.cte_names
                    .insert(cte.alias.name.value.to_ascii_lowercase());
            }
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        if let TableFactor::Table { name, .. } = factor {
            let full = name
                .0
                .last()
                .map(|part| {
                    part.to_string()
                        .trim_matches('"')
                        .trim_matches('`')
                        .to_ascii_lowercase()
                })
                .unwrap_or_default();
            if !full.is_empty() {
                self.referenced_tables.insert(full);
            }
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &ast::Expr) -> ControlFlow<Self::Break> {
        if let ast::Expr::Function(func) = expr {
            let fname = func
                .name
                .0
                .last()
                .map(|id| id.to_string().trim_matches('"').to_ascii_lowercase())
                .unwrap_or_default();
            if self.is_blocked_func(&fname) {
                self.blocked_err = Some(GuardrailError::SqlBlocked {
                    code: "SQL_FUNCTION_BLOCKED",
                    message: tr(
                        self.locale,
                        MsgKey::GuardrailSqlFunctionBlocked,
                        &[("func", &fname)],
                    ),
                });
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    }
}

/// Validate, rewrite (LIMIT cap), and wrap a SQL statement with dual-layer READ ONLY guarantees.
pub fn validate_and_rewrite_sql(
    raw_sql: &str,
    dialect: SqlDialectKind,
    allowed_tables: Option<&[String]>,
    max_rows: u32,
    timeout_ms: u32,
    locale: Locale,
) -> Result<SanitizedSql, GuardrailError> {
    let trimmed = raw_sql.trim();
    if trimmed.is_empty() {
        return Err(GuardrailError::SqlBlocked {
            code: "SQL_EMPTY",
            message: tr(locale, MsgKey::GuardrailSqlEmpty, &[]),
        });
    }

    // Fast pre-check for MySQL outfile / SQLite forbidden commands
    let lower_raw = trimmed.to_ascii_lowercase();
    if dialect == SqlDialectKind::MySql
        && (lower_raw.contains("into outfile") || lower_raw.contains("into dumpfile"))
    {
        return Err(GuardrailError::SqlBlocked {
            code: "SQL_OUTFILE_BLOCKED",
            message: tr(locale, MsgKey::GuardrailSqlOutfileBlocked, &[]),
        });
    }
    if dialect == SqlDialectKind::Sqlite
        && (lower_raw.starts_with("attach ")
            || lower_raw.starts_with("detach ")
            || lower_raw.starts_with("pragma "))
    {
        return Err(GuardrailError::SqlBlocked {
            code: "SQL_SQLITE_CMD_BLOCKED",
            message: tr(locale, MsgKey::GuardrailSqlSqliteCmdBlocked, &[]),
        });
    }

    let parse_res = match dialect {
        SqlDialectKind::Postgres => Parser::parse_sql(&PostgreSqlDialect {}, trimmed),
        SqlDialectKind::MySql => Parser::parse_sql(&MySqlDialect {}, trimmed),
        SqlDialectKind::Sqlite => Parser::parse_sql(&SQLiteDialect {}, trimmed),
    };
    let mut statements = parse_res.map_err(|e| GuardrailError::SqlBlocked {
        code: "SQL_PARSE_ERROR",
        message: e.to_string(),
    })?;

    if statements.len() != 1 {
        return Err(GuardrailError::SqlBlocked {
            code: "SQL_MULTI_STATEMENT",
            message: tr(locale, MsgKey::GuardrailSqlMultiStatement, &[]),
        });
    }

    let marker = ();
    let mut visitor = SafetyVisitor {
        dialect,
        locale,
        blocked_err: None,
        referenced_tables: BTreeSet::new(),
        cte_names: BTreeSet::new(),
        _marker: &marker,
    };

    // Guard nested write statements inside CTEs explicitly via top-level AST check + Visit
    let stmt = &mut statements[0];
    let _ = stmt.visit(&mut visitor);
    if let Some(err) = visitor.blocked_err {
        return Err(err);
    }

    // Verify top-level allowed shapes strictly (Query or non-ANALYZE Explain of Query)
    match stmt {
        Statement::Query(query) => {
            ensure_no_select_into(query, dialect, locale)?;
            clamp_limit(query, max_rows);
        }
        Statement::Explain {
            analyze: false,
            statement,
            ..
        } => {
            if !matches!(statement.as_ref(), Statement::Query(_)) {
                return Err(GuardrailError::SqlBlocked {
                    code: "SQL_WRITE_BLOCKED",
                    message: tr(
                        locale,
                        MsgKey::GuardrailSqlWriteBlocked,
                        &[("stmt", "EXPLAIN_NON_QUERY")],
                    ),
                });
            }
        }
        other => {
            return Err(GuardrailError::SqlBlocked {
                code: "SQL_WRITE_BLOCKED",
                message: tr(
                    locale,
                    MsgKey::GuardrailSqlWriteBlocked,
                    &[("stmt", &format!("{other:?}"))],
                ),
            });
        }
    }

    // Enforce table allowlist while excluding local CTE aliases
    if let Some(allow) = allowed_tables {
        let allow_set: BTreeSet<String> = allow.iter().map(|t| t.to_ascii_lowercase()).collect();
        for table in visitor.referenced_tables {
            if visitor.cte_names.contains(&table) {
                continue;
            }
            if !allow_set.contains(&table) {
                return Err(GuardrailError::SqlBlocked {
                    code: "SQL_TABLE_NOT_ALLOWED",
                    message: tr(
                        locale,
                        MsgKey::GuardrailSqlTableNotAllowed,
                        &[("table", &table)],
                    ),
                });
            }
        }
    }

    let final_sql = stmt.to_string();
    let (driver_prefix, driver_suffix) = match dialect {
        SqlDialectKind::Postgres => (
            format!(
                "BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY; SET LOCAL statement_timeout = '{timeout_ms}ms';"
            ),
            "ROLLBACK;".to_owned(),
        ),
        SqlDialectKind::MySql => (
            format!("SET SESSION MAX_EXECUTION_TIME = {timeout_ms}; START TRANSACTION READ ONLY;"),
            "ROLLBACK;".to_owned(),
        ),
        SqlDialectKind::Sqlite => ("PRAGMA query_only = ON;".to_owned(), String::new()),
    };

    Ok(SanitizedSql {
        sql: final_sql,
        driver_prefix,
        driver_suffix,
    })
}

fn ensure_no_select_into(
    query: &Query,
    dialect: SqlDialectKind,
    locale: Locale,
) -> Result<(), GuardrailError> {
    if let SetExpr::Select(sel) = query.body.as_ref() {
        if sel.into.is_some() {
            let key = if dialect == SqlDialectKind::MySql {
                MsgKey::GuardrailSqlOutfileBlocked
            } else {
                MsgKey::GuardrailSqlWriteBlocked
            };
            return Err(GuardrailError::SqlBlocked {
                code: "SQL_SELECT_INTO_BLOCKED",
                message: tr(locale, key, &[("stmt", "SELECT INTO")]),
            });
        }
    }
    Ok(())
}

fn clamp_limit(query: &mut Query, max_rows: u32) {
    let cap_expr = ast::Expr::Value(ast::Value::Number(max_rows.to_string(), false));
    match &mut query.limit {
        None => {
            query.limit = Some(cap_expr);
        }
        Some(expr) => {
            if extract_u64(expr)
                .map(|n| n > max_rows as u64)
                .unwrap_or(true)
            {
                *expr = cap_expr;
            }
        }
    }
}

fn extract_u64(expr: &ast::Expr) -> Option<u64> {
    match expr {
        ast::Expr::Value(ast::Value::Number(s, _)) => s.parse::<u64>().ok(),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Linear-Time O(n) PII Redaction Engine (Column Globs + RegexSet + Luhn)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskMode {
    Full,
    Last4,
}

pub struct PiiScrubber {
    column_patterns: Vec<Pattern>,
    secret_prefixes: AhoCorasick,
    re_ssn: Regex,
    re_card: Regex,
    re_email: Regex,
    re_phone: Regex,
    re_jwt: Regex,
    re_dsn: Regex,
    re_secret_tok: Regex,
    mask_mode: MaskMode,
}

impl PiiScrubber {
    pub fn new(mask_columns: &[String], mask_mode: MaskMode) -> Self {
        let column_patterns = mask_columns
            .iter()
            .filter_map(|c| Pattern::new(&c.to_ascii_lowercase()).ok())
            .collect();
        let secret_prefixes = AhoCorasick::new([
            "sk-",
            "AKIA",
            "ghp_",
            "xoxb-",
            "AIza",
            "postgres://",
            "postgresql://",
            "mysql://",
            "eyJ",
        ])
        .expect("static patterns compile");

        Self {
            column_patterns,
            secret_prefixes,
            re_ssn: Regex::new(r"(?-u)\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b").unwrap(),
            re_card: Regex::new(r"(?-u)\b(?:[0-9][ -]?){13,19}\b").unwrap(),
            re_email: Regex::new(r"(?-u)\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b").unwrap(),
            re_phone: Regex::new(r"(?-u)(?:\+1[ \-.]?)?(?:\([0-9]{3}\)|\b[0-9]{3})[ \-.]?[0-9]{3}[ \-.]?[0-9]{4}\b")
                .unwrap(),
            re_jwt: Regex::new(r"(?-u)\beyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")
                .unwrap(),
            re_dsn: Regex::new(
                r#"(?-u)\b(?:postgres|postgresql|mysql)://[\x21\x23-\x26\x28-\x5b\x5d-\x5f\x61-\x7e]+"#,
            )
            .unwrap(),
            re_secret_tok: Regex::new(r"(?-u)\b(?:sk-[A-Za-z0-9_\-]{12,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xoxb-[A-Za-z0-9\-]{12,}|AIza[0-9A-Za-z_\-]{20,})\b").unwrap(),
            mask_mode,
        }
    }

    pub fn scrub_json(&self, value: &Value) -> (Value, u32) {
        let mut count = 0u32;
        let out = self.scrub_value(value, None, &mut count);
        (out, count)
    }

    fn matches_column(&self, key: &str) -> bool {
        let lower = key.to_ascii_lowercase();
        self.column_patterns.iter().any(|pat| pat.matches(&lower))
    }

    fn mask_scalar_column(&self, key: &str, value: &Value) -> Value {
        let tag = key.to_ascii_uppercase();
        if self.mask_mode == MaskMode::Last4 {
            if let Some(s) = value.as_str() {
                let digits: String = s.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
                if digits.len() > 4 {
                    return Value::String(format!("***-{}", &digits[digits.len() - 4..]));
                }
            }
        }
        Value::String(format!("[REDACTED:{tag}]"))
    }

    fn scrub_value(&self, value: &Value, current_key: Option<&str>, count: &mut u32) -> Value {
        if let Some(key) = current_key {
            if self.matches_column(key)
                && !matches!(value, Value::Null | Value::Object(_) | Value::Array(_))
            {
                *count += 1;
                return self.mask_scalar_column(key, value);
            }
        }

        match value {
            Value::String(s) => Value::String(self.scrub_string(s, count)),
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| self.scrub_value(item, current_key, count))
                    .collect(),
            ),
            Value::Object(map) => {
                let mut next = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    next.insert(k.clone(), self.scrub_value(v, Some(k.as_str()), count));
                }
                Value::Object(next)
            }
            other => other.clone(),
        }
    }

    pub fn scrub_string(&self, input: &str, count: &mut u32) -> String {
        let mut s = input.to_owned();

        if self.secret_prefixes.find(&s).is_some() {
            s = self
                .re_dsn
                .replace_all(&s, |_caps: &regex::Captures| {
                    *count += 1;
                    "[REDACTED:DSN]"
                })
                .into_owned();
            s = self
                .re_jwt
                .replace_all(&s, |_caps: &regex::Captures| {
                    *count += 1;
                    "[REDACTED:JWT]"
                })
                .into_owned();
            s = self
                .re_secret_tok
                .replace_all(&s, |_caps: &regex::Captures| {
                    *count += 1;
                    "[REDACTED:SECRET]"
                })
                .into_owned();
        }

        s = self
            .re_ssn
            .replace_all(&s, |_caps: &regex::Captures| {
                *count += 1;
                "[REDACTED:SSN]"
            })
            .into_owned();

        s = self
            .re_card
            .replace_all(&s, |caps: &regex::Captures| {
                let m = caps.get(0).unwrap().as_str();
                if passes_luhn(m) {
                    *count += 1;
                    "[REDACTED:CARD]".to_owned()
                } else {
                    m.to_owned()
                }
            })
            .into_owned();

        s = self
            .re_email
            .replace_all(&s, |_caps: &regex::Captures| {
                *count += 1;
                "[REDACTED:EMAIL]"
            })
            .into_owned();

        s = self
            .re_phone
            .replace_all(&s, |_caps: &regex::Captures| {
                *count += 1;
                "[REDACTED:PHONE]"
            })
            .into_owned();

        s
    }
}

pub fn passes_luhn(candidate: &str) -> bool {
    let digits: Vec<u32> = candidate.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let mut sum = 0u32;
    let mut alt = false;
    for d in digits.into_iter().rev() {
        let mut n = d;
        if alt {
            n *= 2;
            if n > 9 {
                n -= 9;
            }
        }
        sum += n;
        alt = !alt;
    }
    sum % 10 == 0
}

// ---------------------------------------------------------------------------
// Sliding-Window Rate Limiter & Identical-Error Loop Circuit Breaker
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct CircuitBreaker {
    inner: Arc<Mutex<BreakerState>>,
}

struct BreakerState {
    rpm_limit: u32,
    error_burst_limit: usize,
    cooldown: Duration,
    calls: VecDeque<Instant>,
    recent_errors: VecDeque<(Instant, String)>,
    open_until: Option<Instant>,
}

impl CircuitBreaker {
    pub fn new(rpm_limit: u32, error_burst_limit: usize, cooldown: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(BreakerState {
                rpm_limit,
                error_burst_limit,
                cooldown,
                calls: VecDeque::new(),
                recent_errors: VecDeque::new(),
                open_until: None,
            })),
        }
    }

    pub fn update_rpm(&self, rpm: u32) {
        if let Ok(mut g) = self.inner.lock() {
            g.rpm_limit = rpm;
        }
    }

    pub fn check_allow(&self, locale: Locale) -> Result<(), GuardrailError> {
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        if let Some(until) = g.open_until {
            if now < until {
                let remaining = (until - now).as_secs().max(1).to_string();
                return Err(GuardrailError::LoopBreakerOpen(tr(
                    locale,
                    MsgKey::GuardrailLoopBreakerOpen,
                    &[("cooldown_sec", &remaining)],
                )));
            }
            g.open_until = None;
        }
        while let Some(front) = g.calls.front() {
            if now.duration_since(*front) > Duration::from_secs(60) {
                g.calls.pop_front();
            } else {
                break;
            }
        }
        if g.calls.len() >= g.rpm_limit as usize {
            let rpm_s = g.rpm_limit.to_string();
            return Err(GuardrailError::RateLimited(tr(
                locale,
                MsgKey::GuardrailRateLimited,
                &[("rpm", &rpm_s)],
            )));
        }
        g.calls.push_back(now);
        Ok(())
    }

    pub fn record_error(&self, error_code: &str) {
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        while let Some((ts, _)) = g.recent_errors.front() {
            if now.duration_since(*ts) > Duration::from_secs(10) {
                g.recent_errors.pop_front();
            } else {
                break;
            }
        }
        g.recent_errors.push_back((now, error_code.to_owned()));
        let same_count = g
            .recent_errors
            .iter()
            .filter(|(_, code)| code == error_code)
            .count();
        if same_count > g.error_burst_limit {
            g.open_until = Some(now + g.cooldown);
        }
    }
}

// ---------------------------------------------------------------------------
// Sliding-Window Bulk Exfiltration Detector (SEC-05, v0.2)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExfilCheckOutcome {
    Ok,
    Alert { rows_60s: u32, pii_60s: u32 },
    AutoFreeze { rows_60s: u32, pii_60s: u32 },
}

#[derive(Debug, Clone)]
pub struct SlidingWindowExfilDetector {
    max_rows_60s: u32,
    max_pii_60s: u32,
    auto_freeze: bool,
    events: Arc<Mutex<VecDeque<(Instant, u32, u32)>>>,
}

impl SlidingWindowExfilDetector {
    pub fn new(max_rows_60s: u32, max_pii_60s: u32, auto_freeze: bool) -> Self {
        Self {
            max_rows_60s,
            max_pii_60s,
            auto_freeze,
            events: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    pub fn record(&self, rows: u32, pii_masked: u32, now: Instant) -> ExfilCheckOutcome {
        let mut q = self.events.lock().unwrap();
        let cutoff = Duration::from_secs(60);
        while let Some((ts, _, _)) = q.front() {
            if now.duration_since(*ts) > cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        q.push_back((now, rows, pii_masked));
        let rows_60s: u32 = q.iter().map(|e| e.1).fold(0u32, u32::saturating_add);
        let pii_60s: u32 = q.iter().map(|e| e.2).fold(0u32, u32::saturating_add);
        if rows_60s > self.max_rows_60s || pii_60s > self.max_pii_60s {
            if self.auto_freeze {
                ExfilCheckOutcome::AutoFreeze { rows_60s, pii_60s }
            } else {
                ExfilCheckOutcome::Alert { rows_60s, pii_60s }
            }
        } else {
            ExfilCheckOutcome::Ok
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_blocks_injection_write_cte_explain_analyze_and_dangerous_funcs() {
        let allow = vec!["orders".to_string(), "patients".to_string()];

        // Safe query with CTE alias passes and receives LIMIT 100
        let ok = validate_and_rewrite_sql(
            "WITH recent AS (SELECT id, status FROM orders) SELECT * FROM recent",
            SqlDialectKind::Postgres,
            Some(&allow),
            100,
            5000,
            Locale::En,
        )
        .unwrap();
        assert!(ok.sql.to_ascii_uppercase().contains("LIMIT 100"));
        assert!(ok.driver_prefix.contains("READ ONLY"));

        // Overly large LIMIT clamped
        let clamped = validate_and_rewrite_sql(
            "SELECT id FROM orders LIMIT 99999",
            SqlDialectKind::Postgres,
            Some(&allow),
            100,
            5000,
            Locale::En,
        )
        .unwrap();
        assert!(clamped.sql.to_ascii_uppercase().contains("LIMIT 100"));

        // Multi-statement blocked
        assert!(validate_and_rewrite_sql(
            "SELECT * FROM orders; DROP TABLE orders",
            SqlDialectKind::Postgres,
            None,
            100,
            5000,
            Locale::En
        )
        .is_err());

        // EXPLAIN ANALYZE write-CTE bypass blocked
        assert!(validate_and_rewrite_sql(
            "EXPLAIN ANALYZE WITH d AS (DELETE FROM orders RETURNING id) SELECT * FROM d",
            SqlDialectKind::Postgres,
            None,
            100,
            5000,
            Locale::En
        )
        .is_err());

        // Write CTE inside SELECT blocked
        assert!(validate_and_rewrite_sql(
            "WITH d AS (DELETE FROM orders RETURNING id) SELECT * FROM d",
            SqlDialectKind::Postgres,
            None,
            100,
            5000,
            Locale::En
        )
        .is_err());

        // Dangerous Postgres functions blocked
        for bad in [
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT pg_sleep(10)",
            "SELECT dblink('host=evil', 'SELECT 1')",
        ] {
            assert!(
                validate_and_rewrite_sql(
                    bad,
                    SqlDialectKind::Postgres,
                    None,
                    100,
                    5000,
                    Locale::En
                )
                .is_err(),
                "expected blocked: {bad}"
            );
        }

        // Disallowed table blocked
        assert!(validate_and_rewrite_sql(
            "SELECT * FROM secrets",
            SqlDialectKind::Postgres,
            Some(&allow),
            100,
            5000,
            Locale::En
        )
        .is_err());

        // MySQL INTO OUTFILE & LOAD_FILE blocked
        assert!(validate_and_rewrite_sql(
            "SELECT 1 INTO OUTFILE '/tmp/x'",
            SqlDialectKind::MySql,
            None,
            100,
            5000,
            Locale::En
        )
        .is_err());
        assert!(validate_and_rewrite_sql(
            "SELECT load_file('/etc/passwd')",
            SqlDialectKind::MySql,
            None,
            100,
            5000,
            Locale::En
        )
        .is_err());

        // SQLite ATTACH & query_only wrapper
        assert!(validate_and_rewrite_sql(
            "ATTACH DATABASE '/tmp/pwn.db' AS pwn",
            SqlDialectKind::Sqlite,
            None,
            100,
            5000,
            Locale::En
        )
        .is_err());
        let sqlite_ok = validate_and_rewrite_sql(
            "SELECT id FROM orders",
            SqlDialectKind::Sqlite,
            Some(&allow),
            50,
            5000,
            Locale::En,
        )
        .unwrap();
        assert!(sqlite_ok.driver_prefix.contains("query_only = ON"));
    }

    #[test]
    fn pii_scrubber_masks_columns_luhn_email_phone_jwt_and_secrets() {
        let scrubber = PiiScrubber::new(&["api_token".into(), "password".into()], MaskMode::Full);
        let input = serde_json::json!({
            "api_token": "secret123",
            "password": "hunter2",
            "note": "SSN 123-45-6789 card 4111-1111-1111-1111 order 4111-1111-1111-1112 email alice@acme.com phone +1 (555) 234-5678",
            "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig_part_here",
            "dsn": "postgres://admin:pw@10.0.0.1:5432/prod"
        });
        let (scrubbed, count) = scrubber.scrub_json(&input);
        assert!(count >= 7, "expected >=7 redactions, got {count}");
        let s = scrubbed.to_string();
        assert!(!s.contains("123-45-6789"));
        assert!(!s.contains("4111-1111-1111-1111"));
        assert!(
            s.contains("4111-1111-1111-1112"),
            "non-Luhn order ID must not false-positive"
        );
        assert!(!s.contains("alice@acme.com"));
        assert!(!s.contains("234-5678"));
        assert!(!s.contains("admin:pw"));
        assert!(s.contains("[REDACTED:JWT]"));
        assert!(s.contains("[REDACTED:API_TOKEN]"));
    }

    #[test]
    fn circuit_breaker_opens_after_error_burst() {
        let breaker = CircuitBreaker::new(60, 5, Duration::from_secs(30));
        for _ in 0..6 {
            breaker.record_error("DB_TIMEOUT");
        }
        assert!(matches!(
            breaker.check_allow(Locale::En),
            Err(GuardrailError::LoopBreakerOpen(_))
        ));
    }

    #[test]
    fn sliding_window_exfil_detector_alerts_and_autofreezes() {
        let det = SlidingWindowExfilDetector::new(100, 10, true);
        let t0 = Instant::now();
        assert_eq!(det.record(40, 3, t0), ExfilCheckOutcome::Ok);
        assert_eq!(
            det.record(70, 4, t0 + Duration::from_secs(10)),
            ExfilCheckOutcome::AutoFreeze {
                rows_60s: 110,
                pii_60s: 7
            }
        );
        // After 61 seconds window rolls forward cleanly
        assert_eq!(
            det.record(10, 1, t0 + Duration::from_secs(62)),
            ExfilCheckOutcome::Ok
        );
    }
}
