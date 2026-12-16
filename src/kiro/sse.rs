//! Streaming-Variante (Port von `oa_events`): Kiro-Bytes → OpenAI-SSE-Daten. Fehler → Fehler-Chunk, dann Ende.
use bytes::Bytes;
use futures::{Stream, StreamExt};
use serde_json::{Value, json};

use super::KiroError;
use super::answer::State;
use super::stream::EventStream;

/// Liefert die `data:`-Payloads (JSON-Strings bzw. `[DONE]`), wie Python `oa_events` (event=None).
pub fn oa_events<S, E>(mut bytes: S, model: String, ctx: Option<i64>, bill: bool) -> impl Stream<Item = String>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin + Send + 'static,
    E: Send + 'static,
{
    async_stream::stream! {
        let mut st = State::new(&model, ctx, bill);
        let mut es = EventStream::new();
        let mut failed: Option<KiroError> = None;
        'outer: while let Some(chunk) = bytes.next().await {
            let Ok(data) = chunk else { break };
            let frames = match es.feed(&data) {
                Ok(f) => f,
                Err(e) => { failed = Some(e); break 'outer; }
            };
            for (hdr, payload) in frames {
                match super::answer::handle(&mut st, &hdr, &payload) {
                    Ok(list) => for c in list { yield c; },
                    Err(e) => { failed = Some(e); break 'outer; }
                }
            }
        }
        if let Some(e) = failed {
            yield crate::pyjson::dumps_opts(&json!({"error": {"message": format!("Kiro: {e}"), "code": 502}}), true, false);
            return;
        }
        let finish = if st.tools.is_empty() { "stop" } else { "tool_calls" };
        yield st.chunk(Some(json!({})), Some(finish), None);
        let usage: Value = st.usage(0, 0);
        yield st.chunk(None, None, Some(usage));
        yield "[DONE]".to_string();
    }
}
