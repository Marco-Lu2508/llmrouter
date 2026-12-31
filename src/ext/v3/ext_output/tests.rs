use super::*;

fn found(v: Value) -> Vec<(bool, String)> {
    leaves(&v).into_iter().map(|l| (l.field.is_some(), l.text)).collect()
}

#[test]
fn finds_visible_text_in_every_format() {
    let grows = |t: &str| vec![(true, t.to_string())];
    let whole = |t: &str| vec![(false, t.to_string())];
    assert_eq!(found(json!({"choices": [{"index": 0, "delta": {"content": "a"}}]})), grows("a"));
    assert_eq!(found(json!({"choices": [{"index": 0, "text": "a"}]})), grows("a"));
    assert_eq!(found(json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "a"}})), grows("a"));
    assert_eq!(found(json!({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "a"}})), grows("a"));
    assert_eq!(found(json!({"type": "response.output_text.delta", "item_id": "m", "delta": "a"})), grows("a"));
    assert_eq!(found(json!({"type": "response.output_item.done", "item": {"type": "function_call", "arguments": "a"}})), whole("a"));
    assert_eq!(found(json!({"choices": [{"message": {"content": "a", "tool_calls": [{"id": "x", "function": {"name": "f", "arguments": "a"}}]}}]})).len(), 2);
    assert_eq!(found(json!({"content": [{"type": "tool_use", "id": "x", "name": "f", "input": {"to": {"mail": "a"}}}]})), whole("a"));
    assert_eq!(found(json!({"jsonrpc": "2.0", "id": 1, "result": {"structuredContent": {"data": "a"}}})), whole("a"));
}

#[test]
fn never_sends_binary_data_or_request_echo() {
    for v in [
        json!({"type": "response.audio.delta", "delta": "UklGRg"}),
        json!({"content": [{"type": "image", "source": {"data": "iVBOR"}}, {"type": "image", "data": "iVBOR"}]}),
        json!({"response": {"instructions": "geheim", "tools": [{"description": "x"}], "metadata": {"text": "x"}}}),
        json!({"data": [{"b64_json": "iVBOR", "url": "https://example.org/a.png"}]}),
        Value::Null,
    ] {
        assert!(leaves(&v).is_empty(), "{v}");
    }
}

#[test]
fn parallel_fields_stay_apart() {
    let id = |v: Value| leaves(&v).remove(0).field;
    let chat = |n: i64| json!({"choices": [{"index": n, "delta": {"content": "x"}}]});
    assert_eq!(id(chat(0)), id(chat(0)));
    assert_ne!(id(chat(0)), id(chat(1)));
    let resp = |item: &str| json!({"type": "response.output_text.delta", "item_id": item, "output_index": 0, "content_index": 0, "delta": "x"});
    assert_ne!(id(resp("a")), id(resp("b")));
}
