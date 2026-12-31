//! Einheiten für `ext_guardrails`: Antwort-Texte sammeln und Engine-Auswahl.

use super::*;

#[test]
fn engines_complete() {
    for e in ["presidio", "bedrock_guardrail", "azure_content_safety", "azure_prompt_shields", "model_armor"] {
        assert!(engine_ok(e), "{e}");
    }
    assert!(!engine_ok("unbekannt"));
}

#[test]
fn sse_events_byte_exact_at_every_split() {
    let raw: &[u8] = b"event: message\ndata: {\"a\":\"H\xc3\xa4llo\"}\n\ndata: {\"b\":1}\r\n\r\ndata: [DONE]\n\nrest-ohne-trenner";
    for split in 0..=raw.len() {
        let mut g = SseEvents::new();
        let mut got: Vec<Vec<u8>> = Vec::new();
        got.extend(g.push(&raw[..split]));
        got.extend(g.push(&raw[split..]));
        let rest = g.finish();
        let joined: Vec<u8> = got.iter().flatten().copied().chain(rest.iter().copied()).collect();
        assert_eq!(joined, raw.to_vec(), "Split bei {split}");
        for ev in &got {
            assert!(ev.ends_with(b"\n\n") || ev.ends_with(b"\r\n\r\n"), "Split bei {split}: Ereignis ohne Trenner");
        }
    }
    // Leere Zeilen/Trenner bleiben erhalten (0 von 3 war der alte Fehler).
    let mut g = SseEvents::new();
    let evs = g.push(b"data: x\n\ndata: y\n\n\n");
    assert_eq!(evs.len(), 2);
    assert!(evs[0].ends_with(b"\n\n") && evs[1].ends_with(b"\n\n"));
}

