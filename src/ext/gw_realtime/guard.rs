//! Output-Guardrails für Realtime-Sitzungen. Geprüft wird jeder Text an den Client: Antworten, Mitschriften der Sprachausgabe,
//! Tool-Argumente und abgerufene Einträge. Der Ton selbst lässt sich nicht prüfen; fällt seine Mitschrift auf, endet auch er.
use std::collections::{HashMap, HashSet, VecDeque};

use serde_json::{Value, json};

use super::err_event;
use crate::ext::gw_guard::Terms;
use crate::ext::v3::{alerts, output_guard};

const BLOCKED: &str = "Antwort durch Output-Guardrail blockiert";

/// Was mit einem Event des Anbieters geschieht.
#[derive(Default)]
pub struct Verdict {
    pub send: Vec<String>,
    /// Diese Antwort beim Anbieter abbrechen.
    pub cancel: Option<String>,
    /// Die Ausgabe lässt sich nicht einzeln abbrechen: Sitzung beenden.
    pub stop: bool,
}

struct Open {
    win: output_guard::StreamWindow,
    /// Zurückgehalten, solange der Text mit einem gesperrten Begriff endet, der noch weitergehen könnte.
    held: Vec<String>,
}

pub struct RtGuard {
    terms: Terms,
    open: HashMap<String, Open>,
    /// Mitschriften der Eingabe, deren Stücke zurückbleiben. Der fertige Text kommt geprüft hinterher.
    muted: HashSet<String>,
    responses: HashSet<String>,
    items: HashSet<String>,
    stopped: bool,
}

fn text<'a>(v: &'a Value, path: &str) -> &'a str {
    v.pointer(path).and_then(Value::as_str).unwrap_or("")
}

/// Nimmt Ton (Base64 im Feld `audio`) aus dem Event oder setzt ihn in derselben Reihenfolge wieder ein.
fn swap_audio(v: &mut Value, store: &mut VecDeque<String>, take: bool) {
    match v {
        Value::Array(a) => a.iter_mut().for_each(|x| swap_audio(x, store, take)),
        Value::Object(o) => o.iter_mut().for_each(|(k, x)| match x {
            Value::String(s) if k == "audio" => {
                if take {
                    store.push_back(std::mem::take(s));
                } else {
                    *s = store.pop_front().unwrap_or_default();
                }
            }
            _ => swap_audio(x, store, take),
        }),
        _ => {}
    }
}

/// `response.done` einer gesperrten Antwort, wie OpenAI einen Filter meldet. Der Verbrauch bleibt stehen.
fn closed(mut ev: Value) -> String {
    if let Some(r) = ev.get_mut("response").and_then(Value::as_object_mut) {
        r.insert("output".into(), json!([]));
        r.insert("status".into(), json!("incomplete"));
        r.insert("status_details".into(), json!({"type": "incomplete", "reason": "content_filter"}));
    }
    ev.to_string()
}

impl RtGuard {
    pub fn new(terms: Terms) -> Self {
        Self { terms, open: HashMap::new(), muted: HashSet::new(), responses: HashSet::new(), items: HashSet::new(), stopped: false }
    }

    pub fn event(&mut self, raw: &str) -> Verdict {
        let pass = || Verdict { send: vec![raw.to_string()], ..Default::default() };
        if self.stopped {
            return Verdict::default();
        }
        let mut ev: Value = serde_json::from_str(raw).unwrap_or_else(|_| json!(raw));
        let ty = text(&ev, "/type").to_string();
        // Einstellungen und Einträge, die der Client selbst geschickt hat
        let echo = matches!(text(&ev, "/item/role"), "user" | "system") || text(&ev, "/item/type") == "function_call_output";
        let is_item = matches!(ty.as_str(), "conversation.item.created" | "conversation.item.added" | "conversation.item.done");
        if matches!(ty.as_str(), "session.created" | "session.updated" | "session.started" | "rate_limits.updated") || (is_item && echo) {
            return pass();
        }
        let rid = [text(&ev, "/response_id"), text(&ev, "/response/id")].into_iter().find(|s| !s.is_empty()).unwrap_or("").to_string();
        let item = [text(&ev, "/item_id"), text(&ev, "/item/id")].into_iter().find(|s| !s.is_empty()).unwrap_or("").to_string();
        if !rid.is_empty() && self.responses.contains(&rid) {
            self.items.insert(item);
            return Verdict { send: if ty == "response.done" { vec![closed(ev)] } else { vec![] }, ..Default::default() };
        }
        if is_item && !item.is_empty() && self.items.contains(&item) {
            return Verdict::default();
        }
        if ty.ends_with("audio.delta") {
            return pass();
        }
        let (kind, step) = ty.rsplit_once('.').unwrap_or((&ty, ""));
        let key = format!("{kind} {rid} {item} {} {}", ev["output_index"], ev["content_index"]);
        if step == "delta"
            && let Some(t) = ev["delta"].as_str()
        {
            if self.muted.contains(&key) {
                return Verdict::default();
            }
            let terms = &self.terms;
            let o = self.open.entry(key.clone()).or_insert_with(|| Open { win: output_guard::StreamWindow::new(512, None, terms.clone()).with_pii_block(true), held: vec![] });
            return match o.win.push(t) {
                Ok(()) => {
                    o.held.push(raw.to_string());
                    let send = if o.win.pending() { vec![] } else { std::mem::take(&mut o.held) };
                    Verdict { send, ..Default::default() }
                }
                Err(_) if rid.is_empty() && kind.contains("input") => {
                    self.open.remove(&key);
                    self.muted.insert(key);
                    Verdict::default()
                }
                Err(why) => self.refuse(&why, ev, &ty, rid, item),
            };
        }
        self.muted.remove(&key);
        if let Some(Err(why)) = self.open.remove(&key).map(|o| o.win.end()) {
            return self.refuse(&why, ev, &ty, rid, item);
        }
        let mut audio = VecDeque::new();
        swap_audio(&mut ev, &mut audio, true);
        let before = ev.clone();
        if let Err(why) = output_guard::check_json(&mut ev, &self.terms) {
            return self.refuse(&why, ev, &ty, rid, item);
        }
        if ev == before {
            return pass();
        }
        swap_audio(&mut ev, &mut audio, false);
        Verdict { send: vec![ev.as_str().map_or_else(|| ev.to_string(), str::to_string)], ..Default::default() }
    }

    fn refuse(&mut self, why: &str, ev: Value, ty: &str, rid: String, item: String) -> Verdict {
        alerts::emit("guardrail_block".into(), "high".into(), format!("realtime blocked: {why}"));
        let mut out = Verdict { send: vec![err_event(BLOCKED, "content_filter")], ..Default::default() };
        if !rid.is_empty() {
            self.open.retain(|k, _| !k.contains(&format!(" {rid} ")));
            self.items.insert(item);
            if ty == "response.done" {
                out.send.push(closed(ev));
            } else {
                out.cancel = Some(rid.clone());
            }
            self.responses.insert(rid);
        } else if ty.ends_with(".delta") {
            self.stopped = true;
            return Verdict { stop: true, ..Default::default() }; // die Meldung kommt mit dem Ende der Sitzung
        }
        out
    }
}
