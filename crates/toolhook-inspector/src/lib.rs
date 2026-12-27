use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::Html,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use toolhook_i18n::{catalog_for, tr, Locale, MsgKey};

pub const RING_BUFFER_CAPACITY: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallRecord {
    pub id: u64,
    pub trace_id: String,
    pub timestamp: String,
    pub tool_name: String,
    pub actor_class: String,
    pub ok: bool,
    pub raw_preview: serde_json::Value,
    pub scrubbed_preview: serde_json::Value,
    pub pii_masked_count: u32,
    pub latency_ms: u32,
    pub args_json: String,
}

#[derive(Clone)]
pub struct InspectorState {
    inner: Arc<Mutex<RingInner>>,
}

struct RingInner {
    next_id: u64,
    calls: VecDeque<CallRecord>,
}

impl Default for InspectorState {
    fn default() -> Self {
        Self::new()
    }
}

impl InspectorState {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(RingInner {
                next_id: 1,
                calls: VecDeque::with_capacity(RING_BUFFER_CAPACITY),
            })),
        }
    }

    pub fn record(&self, mut entry: CallRecord) -> u64 {
        let mut g = self.inner.lock().unwrap();
        let id = g.next_id;
        g.next_id += 1;
        entry.id = id;
        if g.calls.len() >= RING_BUFFER_CAPACITY {
            g.calls.pop_front();
        }
        g.calls.push_back(entry);
        id
    }

    pub fn list(&self) -> Vec<CallRecord> {
        let g = self.inner.lock().unwrap();
        g.calls.iter().rev().cloned().collect()
    }

    pub fn get(&self, id: u64) -> Option<CallRecord> {
        let g = self.inner.lock().unwrap();
        g.calls.iter().find(|c| c.id == id).cloned()
    }
}

#[derive(Deserialize)]
struct LangQuery {
    lang: Option<String>,
}

fn resolve_locale(headers: &HeaderMap, query: Option<&str>) -> Locale {
    if let Some(q) = query {
        if let Some(loc) = Locale::from_bcp47(q) {
            return loc;
        }
    }
    let accept = headers.get("accept-language").and_then(|v| v.to_str().ok());
    Locale::negotiate_accept_language(accept)
}

pub fn build_router(state: InspectorState) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/api/calls", get(list_calls_handler))
        .route("/api/replay/{id}", post(replay_handler))
        .route("/api/i18n", get(i18n_handler))
        .with_state(state)
}

async fn index_handler(headers: HeaderMap, Query(q): Query<LangQuery>) -> Html<String> {
    let locale = resolve_locale(&headers, q.lang.as_deref());
    let title = tr(locale, MsgKey::InspectorTitle, &[]);
    let subtitle = tr(locale, MsgKey::InspectorSubtitle, &[]);
    let replay_label = tr(locale, MsgKey::InspectorReplay, &[]);
    let empty_label = tr(locale, MsgKey::InspectorEmpty, &[]);
    let html = format!(
        r#"<!doctype html>
<html lang="{lang}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>{title}</title>
  <style>
    body{{margin:0;background:#09090b;color:#fafafa;font:14px/1.5 ui-sans-serif,system-ui,sans-serif;padding:24px}}
    .wrap{{max-width:1040px;margin:0 auto}}
    h1{{margin:0 0 6px;font-size:20px;color:#34d399}}
    p.sub{{margin:0 0 20px;color:#a1a1aa;font-size:13px}}
    .row{{border:1px solid #27272a;background:#111115;border-radius:10px;padding:14px;margin-bottom:10px}}
    .meta{{display:flex;justify-content:space-between;align-items:center;gap:8px;font-family:ui-monospace,monospace;font-size:12px;color:#d4d4d8}}
    button{{background:#10b981;color:#052e16;border:none;border-radius:6px;padding:5px 10px;font-weight:700;cursor:pointer}}
    pre{{background:#0d1117;border:1px solid #27272a;border-radius:6px;padding:10px;overflow:auto;font-size:12px}}
    .cols{{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:8px}}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>{title}</h1>
    <p class="sub">{subtitle}</p>
    <div id="list">{empty_label}</div>
  </div>
  <script>
    async function load(){{
      const r=await fetch('/api/calls');const items=await r.json();
      const el=document.getElementById('list');
      if(!items.length){{el.textContent={empty_json};return;}}
      el.innerHTML=items.map(i=>`<div class="row">
        <div class="meta"><span>#${{i.id}} · ${{i.tool_name}} · ${{i.actor_class}} · ${{i.pii_masked_count}} masked · ${{i.latency_ms}}ms</span>
        <button onclick="fetch('/api/replay/${{i.id}}',{{method:'POST'}}).then(load)">{replay_label}</button></div>
        <div class="cols"><div><small>Local Raw</small><pre>${{JSON.stringify(i.raw_preview,null,2)}}</pre></div>
        <div><small>Scrubbed Sent to Tunnel</small><pre>${{JSON.stringify(i.scrubbed_preview,null,2)}}</pre></div></div>
      </div>`).join('');
    }}
    load();setInterval(load,2500);
  </script>
</body>
</html>"#,
        lang = locale.code(),
        title = title,
        subtitle = subtitle,
        replay_label = replay_label,
        empty_label = empty_label,
        empty_json = serde_json::to_string(&empty_label).unwrap_or_else(|_| "\"\"".into()),
    );
    Html(html)
}

async fn list_calls_handler(State(state): State<InspectorState>) -> Json<Vec<CallRecord>> {
    Json(state.list())
}

async fn replay_handler(
    State(state): State<InspectorState>,
    Path(id): Path<u64>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let record = state.get(id).ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(serde_json::json!({
        "status": "replay_queued",
        "original_id": record.id,
        "tool_name": record.tool_name,
        "args_json": record.args_json
    })))
}

async fn i18n_handler(headers: HeaderMap, Query(q): Query<LangQuery>) -> Json<serde_json::Value> {
    let locale = resolve_locale(&headers, q.lang.as_deref());
    Json(serde_json::json!({
        "locale": locale.code(),
        "messages": catalog_for(locale)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_caps_at_200_records() {
        let state = InspectorState::new();
        for i in 0..250u32 {
            state.record(CallRecord {
                id: 0,
                trace_id: format!("tr-{i}"),
                timestamp: "2026-12-27T00:00:00Z".into(),
                tool_name: "query_readonly".into(),
                actor_class: "human_interactive".into(),
                ok: true,
                raw_preview: serde_json::json!({"i": i}),
                scrubbed_preview: serde_json::json!({"i": i}),
                pii_masked_count: 1,
                latency_ms: 4,
                args_json: "{}".into(),
            });
        }
        let items = state.list();
        assert_eq!(items.len(), RING_BUFFER_CAPACITY);
        assert_eq!(items.first().unwrap().trace_id, "tr-249");
        assert_eq!(items.last().unwrap().trace_id, "tr-50");
    }
}
