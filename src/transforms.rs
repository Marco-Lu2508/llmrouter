//! Port von app/transforms.py: OpenRouter-`transforms` „middle-out“ – zu lange Prompts in der Mitte kürzen statt mit
//! Fehler abbrechen.
//!
//! Anfang (System-Prompt, erste Nutzer-Nachricht) und Ende (jüngste Nachrichten) bleiben, Nachrichten aus der Mitte
//! fallen weg, bis der Prompt passt. Tool-Aufrufe bleiben mit ihren Ergebnissen zusammen. Reicht das nicht, wird die
//! längste Nachricht in der Mitte gekürzt. Längen und Schnitte zählen Zeichen (Code-Points) wie Python.

use serde_json::Value;

use crate::core::stats::{request_profile, tok_estimate, tok_factor};
use crate::pyjson::dumps;

/// Trennmarker beim Kürzen (Python `MARK`): Prefix + Anzahl + Suffix.
const MARK_PREFIX: &str = "\n\n[… middle-out: ";
const MARK_SUFFIX: &str = " Zeichen ausgelassen …]\n\n";
/// Endpoints mit ≤ 8k Kontext nutzen middle-out automatisch (wie OpenRouter).
pub const AUTO_CTX: i64 = 8192;

/// Ergebnis von [`apply`] (Schlüssel wie im Python-info-Dict).
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct Info {
    pub removed: i64,
    pub truncated: i64,
    pub before: i64,
    pub after: i64,
}

/// Python `str(x).lower()`-artige Darstellung für Listenelemente.
pub(crate) fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        Value::Null => "None".to_string(),
        other => dumps(other),
    }
}

/// Python-Wahrheitswert eines JSON-Werts.
pub(crate) fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// `obj.get(key)` für Objekte, sonst None (Python prüft mit isinstance).
pub(crate) fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|o| o.get(key))
}

/// Ob middle-out aktiv ist: explizite `transforms`-Liste, sonst automatisch bei kleinem Kontext.
pub fn enabled(body: &Value, max_ctx: Option<i64>) -> bool {
    if let Some(list) = get(body, "transforms").and_then(Value::as_array) {
        return list.iter().any(|x| py_str(x).to_lowercase() == "middle-out");
    }
    max_ctx.is_some_and(|c| c != 0 && c <= AUTO_CTX)
}

/// Feldname der Nachrichtenliste: `input` für Responses, sonst `messages`.
fn key(endpoint: &str) -> &'static str {
    if endpoint == "responses" { "input" } else { "messages" }
}

fn role(m: &Value) -> Option<&str> {
    get(m, "role").and_then(Value::as_str)
}

fn is_sys(m: &Value) -> bool {
    matches!(role(m), Some("system") | Some("developer"))
}

/// Tool-Ergebnis (Chat `tool`, Responses `*_output`, Anthropic `tool_result`-Blöcke).
fn is_tool_result(m: &Value) -> bool {
    if !m.is_object() {
        return false;
    }
    let ty = get(m, "type").and_then(Value::as_str);
    if role(m) == Some("tool") || matches!(ty, Some("function_call_output") | Some("custom_tool_call_output")) {
        return true;
    }
    match get(m, "content").and_then(Value::as_array) {
        Some(c) if role(m) == Some("user") && !c.is_empty() => c
            .iter()
            .all(|b| b.is_object() && get(b, "type").and_then(Value::as_str) == Some("tool_result")),
        _ => false,
    }
}

/// Tool-Aufruf (Chat `tool_calls`, Responses `function_call`/`reasoning`, Anthropic `tool_use`).
fn is_tool_call(m: &Value) -> bool {
    if !m.is_object() {
        return false;
    }
    if matches!(get(m, "type").and_then(Value::as_str), Some("function_call") | Some("custom_tool_call") | Some("reasoning")) {
        return true;
    }
    if get(m, "tool_calls").is_some_and(truthy) {
        return true;
    }
    role(m) == Some("assistant")
        && get(m, "content").and_then(Value::as_array).is_some_and(|c| {
            c.iter().any(|b| b.is_object() && get(b, "type").and_then(Value::as_str) == Some("tool_use"))
        })
}

/// Index-Gruppen, die nur gemeinsam wegfallen dürfen (Tool-Call + Ergebnisse, Responses-Reasoning + Call).
fn units(msgs: &[Value]) -> Vec<Vec<usize>> {
    let mut out: Vec<Vec<usize>> = Vec::new();
    for (i, m) in msgs.iter().enumerate() {
        let joins = match out.last() {
            Some(last) if !last.is_empty() => {
                is_tool_result(m)
                    || (is_tool_call(&msgs[last[last.len() - 1]])
                        && matches!(get(m, "type").and_then(Value::as_str), Some("function_call") | Some("function_call_output")))
            }
            _ => false,
        };
        if joins {
            if let Some(last) = out.last_mut() {
                last.push(i);
            }
        } else {
            out.push(vec![i]);
        }
    }
    out
}

/// Token-Zahl des Bodys (Endpoint „chat“, wie Python `_tok`).
fn tok(body: &Value, slug: &str) -> i64 {
    request_profile(Some(slug), Some(body), "chat", None).prompt
}

/// Mittlere `cut` Zeichen durch den Trennmarker ersetzen (Zeichen, nicht Bytes – wie Python `len`).
fn mid(s: &str, cut: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    let a = (chars.len() - cut) / 2;
    let mut out: String = chars[..a].iter().collect();
    out.push_str(&format!("{MARK_PREFIX}{cut}{MARK_SUFFIX}"));
    out.extend(chars[a + cut..].iter());
    out
}

/// Wo eine Textstelle liegt, die gekürzt werden kann.
enum Path {
    /// `content` ist direkt ein String.
    Str,
    /// `content[j].text`
    Text(usize),
    /// `content[j].content` eines `tool_result`-Blocks
    Res(usize),
}

/// Längsten Textteil (unter `keep`) in der Mitte kürzen. → Anzahl gekürzter Zeichen (0 = nichts getan).
fn truncate_longest(msgs: &mut [Value], keep: &[usize], over_chars: i64) -> i64 {
    // best = (Länge, Nachrichten-Index, Pfad); bei Gleichstand gewinnt der erste (wie Python).
    let mut best: Option<(usize, usize, Path)> = None;
    let better = |best: &Option<(usize, usize, Path)>, n: usize| best.as_ref().is_none_or(|b| n > b.0);
    for &i in keep {
        let m = &msgs[i];
        if !m.is_object() {
            continue;
        }
        match get(m, "content") {
            Some(Value::String(c)) => {
                let n = c.chars().count();
                if better(&best, n) {
                    best = Some((n, i, Path::Str));
                }
            }
            Some(Value::Array(blocks)) => {
                for (j, b) in blocks.iter().enumerate() {
                    if !b.is_object() {
                        continue;
                    }
                    if let Some(Value::String(t)) = get(b, "text") {
                        let n = t.chars().count();
                        if better(&best, n) {
                            best = Some((n, i, Path::Text(j)));
                            continue;
                        }
                    }
                    if let (Some("tool_result"), Some(Value::String(c))) = (
                        get(b, "type").and_then(Value::as_str),
                        get(b, "content"),
                    ) {
                        let n = c.chars().count();
                        if better(&best, n) {
                            best = Some((n, i, Path::Res(j)));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    let (n, i, path) = match best {
        Some(b) if b.0 >= 2000 => b,
        _ => return 0,
    };
    let cut = (n as i64 - 1000).min(over_chars + 200);
    if cut <= 0 {
        return 0;
    }
    let cut = cut as usize;
    let m = &mut msgs[i];
    match path {
        Path::Str => {
            let s = mid(m["content"].as_str().unwrap_or(""), cut);
            m["content"] = Value::String(s);
        }
        Path::Text(j) => {
            let s = mid(m["content"][j]["text"].as_str().unwrap_or(""), cut);
            m["content"][j]["text"] = Value::String(s);
        }
        Path::Res(j) => {
            let s = mid(m["content"][j]["content"].as_str().unwrap_or(""), cut);
            m["content"][j]["content"] = Value::String(s);
        }
    }
    cut as i64
}

/// Body mit ersetzter Nachrichtenliste `k` (Kopie, Original bleibt unverändert).
fn with_msgs(body: &Value, k: &str, msgs: &[Value]) -> Value {
    let mut b = body.clone();
    if let Some(o) = b.as_object_mut() {
        o.insert(k.to_string(), Value::Array(msgs.to_vec()));
    }
    b
}

/// → (neuer Body, info{removed, truncated, before, after}). Ändert den Original-Body nicht.
pub fn apply(body: &Value, endpoint: &str, slug: &str, target: i64) -> (Value, Info) {
    let k = key(endpoint);
    let before = tok(body, slug);
    let mut info = Info { before, ..Default::default() };
    let src = match get(body, k).and_then(Value::as_array) {
        Some(m) if before > target => m,
        _ => {
            info.after = before;
            return (body.clone(), info);
        }
    };
    let msgs: Vec<Value> = src.clone();
    let us = units(&msgs);
    let (sys_u, body_u): (Vec<Vec<usize>>, Vec<Vec<usize>>) =
        us.into_iter().partition(|u| u.iter().all(|&i| is_sys(&msgs[i])));
    // Anfang (erste Nutzer-Nachricht) und Ende (letzte Nachricht) bleiben immer
    let first = body_u
        .iter()
        .position(|u| role(&msgs[u[0]]) == Some("user"))
        .unwrap_or(0);
    // Schätzung pro Einheit einmal, dann nur noch subtrahieren (Verläufe mit Tausenden Nachrichten)
    let f = tok_factor(Some(slug));
    let ut: Vec<f64> = body_u
        .iter()
        .map(|u| u.iter().map(|&i| tok_estimate(&msgs[i], 750)).sum::<i64>() as f64 * f)
        .collect();
    let mut alive: Vec<usize> = (0..body_u.len()).collect();
    let mut cur = before as f64;
    while cur > target as f64 {
        let last = alive.last().copied();
        let cand: Vec<usize> = alive.iter().copied().filter(|&n| n != first && Some(n) != last).collect();
        if cand.is_empty() {
            break;
        }
        let drop = cand[cand.len() / 2]; // aus der Mitte
        alive.retain(|&x| x != drop);
        info.removed += body_u[drop].len() as i64;
        cur -= ut[drop];
    }
    // Systemnachrichten zuerst, dann die verbliebenen Einheiten in Originalreihenfolge
    let mut keep: Vec<usize> = sys_u
        .iter()
        .flatten()
        .copied()
        .chain(alive.iter().flat_map(|&n| body_u[n].iter().copied()))
        .collect();
    keep.sort_unstable();
    keep.dedup();
    // Anthropic/OpenAI: nach dem System darf der Verlauf nicht mit Assistant-Nachricht/Tool-Ergebnis anfangen
    loop {
        let rest: Vec<usize> = keep.iter().copied().filter(|&i| !is_sys(&msgs[i])).collect();
        if rest.len() > 1 && (role(&msgs[rest[0]]) == Some("assistant") || is_tool_result(&msgs[rest[0]])) {
            keep.retain(|&i| i != rest[0]);
            info.removed += 1;
        } else {
            break;
        }
    }
    let mut kept: Vec<Value> = keep.iter().map(|&i| msgs[i].clone()).collect();
    let mut b = with_msgs(body, k, &kept);
    let mut cur_tok = tok(&b, slug);
    // immer noch zu groß → längste Nachricht in der Mitte kürzen (mehrfach, falls nötig)
    let all: Vec<usize> = (0..kept.len()).collect();
    for _ in 0..6 {
        if cur_tok <= target {
            break;
        }
        let over = ((cur_tok - target) as f64 * 4.0 / tok_factor(Some(slug)).max(0.5)) as i64 + 400;
        let cut = truncate_longest(&mut kept, &all, over);
        if cut == 0 {
            break;
        }
        info.truncated += cut;
        b = with_msgs(body, k, &kept);
        cur_tok = tok(&b, slug);
    }
    info.after = cur_tok;
    (b, info)
}
