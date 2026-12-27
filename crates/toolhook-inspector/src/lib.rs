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
    :root{{--bg:#09090b;--elev:#111115;--border:#27272a;--fg:#fafafa;--muted:#a1a1aa;--em:#34d399;--embg:rgba(16,185,129,.14)}}
    *{{box-sizing:border-box}}
    body{{margin:0;background:var(--bg);color:var(--fg);font:13.5px/1.5 ui-sans-serif,system-ui,sans-serif;padding:24px}}
    .wrap{{max-width:1100px;margin:0 auto}}
    .top{{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:16px}}
    h1{{margin:0 0 4px;font-size:20px;color:var(--em)}}
    p.sub{{margin:0;color:var(--muted);font-size:12.5px}}
    .filter{{background:var(--elev);color:var(--fg);border:1px solid var(--border);border-radius:8px;padding:8px 12px;width:280px;font-size:13px}}
    .row{{border:1px solid var(--border);background:var(--elev);border-radius:12px;padding:14px;margin-bottom:10px}}
    .meta{{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;font-family:ui-monospace,monospace;font-size:12px}}
    .pills{{display:flex;gap:6px;align-items:center;flex-wrap:wrap}}
    .pill{{padding:2px 8px;border-radius:999px;font-size:11px;border:1px solid var(--border);color:var(--muted);background:#17171f}}
    .pill-ok{{border-color:rgba(16,185,129,.35);color:var(--em);background:var(--embg)}}
    button{{background:#10b981;color:#052e16;border:none;border-radius:7px;padding:5px 11px;font-weight:700;cursor:pointer;font-size:12px}}
    button:hover{{background:var(--em)}}
    pre{{background:#0d1117;border:1px solid var(--border);border-radius:8px;padding:10px;overflow:auto;font-size:11.5px;margin:4px 0 0}}
    .cols{{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:10px}}
    small{{color:var(--muted);font-size:11px;font-weight:600}}
    #toast{{position:fixed;bottom:18px;right:18px;background:#052e16;color:#bbf7d0;border:1px solid rgba(16,185,129,.5);padding:8px 14px;border-radius:8px;font-weight:600;display:none}}
    @media(max-width:760px){{.cols{{grid-template-columns:1fr}}}}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="top">
      <div><h1>{title}</h1><p class="sub">{subtitle}</p></div>
      <input id="q" class="filter" placeholder="Filter by tool, actor, trace ID..." oninput="render()" />
    </div>
    <div id="list">{empty_label}</div>
  </div>
  <div id="toast"></div>
  <script>
    let allItems=[];
    function showToast(m){{const t=document.getElementById('toast');t.textContent=m;t.style.display='block';setTimeout(()=>t.style.display='none',2200);}}
    function esc(s){{return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}}
    async function replay(id){{const r=await fetch('/api/replay/'+id,{{method:'POST'}});showToast(r.ok?'Queued replay for #'+id:'Replay failed');}}
    function render(){{
      const q=(document.getElementById('q').value||'').trim().toLowerCase();
      const items=allItems.filter(i=>(i.tool_name+' '+i.actor_class+' '+i.trace_id).toLowerCase().includes(q));
      const el=document.getElementById('list');
      if(!items.length){{el.textContent={empty_json};return;}}
      el.innerHTML=items.map(i=>`<div class="row">
        <div class="meta">
          <div class="pills">
            <span class="pill pill-ok">#${{i.id}} ${{esc(i.tool_name)}}</span>
            <span class="pill">${{esc(i.actor_class)}}</span>
            <span class="pill">${{i.pii_masked_count}} PII masked</span>
            <span class="pill">${{i.latency_ms}}ms</span>
          </div>
          <button onclick="replay(${{i.id}})">{replay_label}</button>
        </div>
        <div class="cols">
          <div><small>Local Raw (never leaves machine)</small><pre>${{esc(JSON.stringify(i.raw_preview,null,2))}}</pre></div>
          <div><small>Scrubbed Sent to Tunnel</small><pre>${{esc(JSON.stringify(i.scrubbed_preview,null,2))}}</pre></div>
        </div>
      </div>`).join('');
    }}
    async function load(){{const r=await fetch('/api/calls');allItems=await r.json();render();}}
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
