//! Filter, Tests und Globals der Templates (app/ui.py + Jinja2-Verhalten, das minijinja anders macht).
use minijinja::value::{Kwargs, Rest, Serde, ValueKind};
use minijinja::{Environment, Error, ErrorKind, Value};
use serde_json::Value as J;

use super::fmt;
use super::logo;
use super::pyfmt::{self, num};
use super::session::{quote, quote_plus};
use crate::db::{Row, RowExt};
use crate::{core, ext, media, openrouter, tiers};

fn err(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidOperation, msg.into())
}

/// minijinja-Wert → JSON (für Aufrufe in die Fach-Module).
pub fn to_json(v: &Value) -> J {
    if v.is_undefined() {
        return J::Null;
    }
    serde_json::to_value(v).unwrap_or(J::Null)
}

pub fn to_row(v: &Value) -> Row {
    match to_json(v) {
        J::Object(m) => m,
        _ => Row::new(),
    }
}

pub fn from_json(j: J) -> Value {
    Value::from(Serde(j))
}

pub fn from_row(r: Row) -> Value {
    from_json(J::Object(r))
}

fn safe(s: String) -> Value {
    Value::from_safe_string(s)
}

/// Python-`str()` eines Template-Werts (None → "None", True → "True", Float wie repr).
pub fn pystr(v: &Value) -> String {
    match v.kind() {
        ValueKind::Undefined => String::new(),
        ValueKind::None => "None".into(),
        ValueKind::Bool => if v.is_true() { "True".into() } else { "False".into() },
        ValueKind::Number if !v.is_integer() => pyfmt::repr_float(num(v)),
        _ => v.to_string(),
    }
}

fn truthy_pair(items: &Value) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    match items.kind() {
        ValueKind::Map => {
            if let Ok(it) = items.try_iter() {
                for k in it {
                    let val = items.get_item(&k).unwrap_or(Value::UNDEFINED);
                    out.push((pystr(&k), val));
                }
            }
        }
        ValueKind::Seq | ValueKind::Iterable => {
            if let Ok(it) = items.try_iter() {
                for p in it {
                    if let Ok(mut pi) = p.try_iter()
                        && let (Some(k), Some(v)) = (pi.next(), pi.next()) {
                            out.push((pystr(&k), v));
                        }
                }
            }
        }
        _ => {}
    }
    out
}

/// qstr(cur, **kw): Query-String aus dict oder Liste von (k, v); kw überschreibt; leere Werte entfallen. Immer mit „?“.
fn qstr(cur: Value, kw: Kwargs) -> Result<String, Error> {
    let kws: Vec<(String, Value)> = kw.args().map(|k| k.to_string()).collect::<Vec<_>>().into_iter().map(|k| {
        let v: Value = kw.get(&k).unwrap_or(Value::UNDEFINED);
        (k, v)
    }).collect();
    let mut items: Vec<(String, Value)> = truthy_pair(&cur).into_iter().filter(|(k, _)| !kws.iter().any(|(kk, _)| kk == k)).collect();
    items.extend(kws);
    let q: Vec<String> = items
        .into_iter()
        .filter(|(_, v)| v.is_true())
        .map(|(k, v)| format!("{}={}", quote_plus(&k), quote_plus(&pystr(&v))))
        .collect();
    Ok(format!("?{}", q.join("&")))
}

fn or_variant(r: Value) -> Value {
    let get = |k: &str| r.get_item(&Value::from(k)).ok().filter(|v| !v.is_undefined());
    let (Some(q), Some(up), Some(pt)) = (get("quant"), get("upstream_model"), get("ptype")) else { return Value::from(()) };
    let qs = if q.is_true() { Some(pystr(&q)) } else { None };
    if pystr(&pt) != "openrouter" {
        return qs.map(Value::from).unwrap_or(Value::from(()));
    }
    let (_, tag) = openrouter::split_up(&pystr(&up));
    let v = openrouter::variant(tag.as_deref()).unwrap_or_default();
    let mut parts: Vec<String> = if v.is_empty() {
        vec![]
    } else {
        v.split('/').filter(|x| !x.is_empty() && Some(*x) != qs.as_deref()).map(String::from).collect()
    };
    if let Some(tr) = get("tier_rates")
        && !parts.is_empty() && tr.is_true() && pystr(&tr).contains("\"_only\"") {
            parts.pop(); // „…/fast“: steht schon in der Pill „nur Fast“
        }
    let mut all: Vec<String> = qs.into_iter().collect();
    all.extend(parts);
    if all.is_empty() { Value::from(()) } else { Value::from(all.join(" · ")) }
}

fn eff_prices(a: Rest<Value>) -> Result<Value, Error> {
    let r = a.first().ok_or_else(|| err("eff_prices: Route fehlt"))?;
    let pt = a.get(1).map(pyfmt::int_of).unwrap_or(0);
    let ts = a.get(2).filter(|v| v.is_true()).map(num);
    let batch = a.get(3).map(|v| v.is_true()).unwrap_or(false);
    let no_time = a.get(4).map(|v| v.is_true()).unwrap_or(false);
    let tier = a.get(5).filter(|v| v.is_true()).map(pystr);
    let mut row = to_row(r);
    if no_time {
        row.insert("time_pricing".into(), J::Null);
    }
    Ok(from_row(core::effective_prices(&row, pt, ts, batch, tier.as_deref())))
}

fn list<I: IntoIterator<Item = Value>>(it: I) -> Value {
    Value::from(it.into_iter().collect::<Vec<_>>())
}

fn kind_label(k: Value) -> String {
    let ks = pystr(&k);
    match ks.as_str() {
        "embed" => return "Embeddings".into(),
        "chat" => return "Chat".into(),
        _ => {}
    }
    media::LABEL.iter().find(|(a, _)| *a == ks).map(|(_, b)| crate::ui::msgs::msg(b).into_owned()).unwrap_or(ks)
}

fn tojson(v: Value) -> Value {
    // Jinja: json.dumps(sort_keys=True, ensure_ascii=True) + htmlsafe-Ersetzungen, Ergebnis ist Markup.
    // Nur für `<script type="application/json">`-Blöcke (gültiges JSON, kein `</script>`-Ausbruch); in Attributen
    // NICHT verwenden – R3-4: alle Attribut-Verwendungen sind in Script-Blöcke umgezogen. `"` darf hier nicht
    // ersetzt werden, sonst ist das JSON ungültig (JSON.parse in chat/home/activity/model/media/rankings).
    let s = crate::pyjson::dumps_opts(&to_json(&v), true, true);
    safe(s.replace('<', "\\u003c").replace('>', "\\u003e").replace('&', "\\u0026").replace('\'', "\\u0027"))
}

fn urlencode(v: Value) -> String {
    if v.kind() == ValueKind::Map {
        let q: Vec<String> = truthy_pair(&v).into_iter().filter(|(_, x)| !x.is_none()).map(|(k, x)| format!("{}={}", quote_plus(&k), quote_plus(&pystr(&x)))).collect();
        return q.join("&");
    }
    if v.is_none() || v.is_undefined() { String::new() } else { quote(&pystr(&v)) }
}

fn format_filter(a: Rest<Value>) -> Result<Value, Error> {
    let f = a.first().ok_or_else(|| err("format: Formatstring fehlt"))?;
    let s = f.as_str().ok_or_else(|| err("format: kein String"))?;
    pyfmt::printf(s, &a[1..]).map(Value::from).map_err(err)
}

fn is_en_state(state: &minijinja::State) -> bool {
    state.lookup("is_en").is_some_and(|x| x.is_true())
}

pub fn register(env: &mut Environment<'static>) {
    // Sprachabhängige Filter lesen `is_en` aus dem Render-State (DE ist Standard ohne Kontext).
    env.add_filter("fee", |v: Value| fmt::fee(&v));
    env.add_filter("cost", |v: Value| fmt::cost(&v));
    env.add_filter("ppm", |state: &minijinja::State, v: Value| fmt::ppm_lang(&v, is_en_state(state)));
    env.add_filter("int", |v: Value| fmt::int(&v));
    env.add_filter("short", |v: Value| fmt::short(&v));
    env.add_filter("ctx", |v: Value| fmt::ctx(&v));
    env.add_filter("ts", |v: Value| safe(fmt::ts(&v)));
    env.add_filter("ago", |state: &minijinja::State, v: Value| fmt::ago_lang(&v, is_en_state(state)));
    env.add_filter("month", |state: &minijinja::State, v: Value| {
        fmt::month_lang(&v, is_en_state(state))
    });
    env.add_filter("ms", |v: Value| fmt::ms(&v));
    env.add_filter("tps", |v: Value| fmt::tps(&v));
    env.add_filter("pct", |v: Value| fmt::pct(&v));
    // Dezimalzeichen der Sprache: 1.5 bzw. 1,5
    env.add_filter("dec", |state: &minijinja::State, v: String| if is_en_state(state) { v } else { v.replace('.', ",") });
    env.add_filter("usd", |v: Value| fmt::usd(num(&v), 2));
    env.add_filter("price", |v: Value| fmt::price(&v));
    env.add_filter("pm", |v: Value| fmt::pm(&v));
    env.add_filter("ctxs", |v: Value| fmt::ctxs(&v));
    env.add_filter("tok", |v: Value| fmt::tok(&v));
    env.add_filter("date", |state: &minijinja::State, v: Value| fmt::date_lang(&v, is_en_state(state)));
    env.add_filter("mdate", |state: &minijinja::State, v: Value| fmt::mdate_lang(&v, is_en_state(state)));
    env.add_filter("tsplain", |v: Value| fmt::tsplain(&v));
    env.add_filter("isodate", |v: Value| fmt::isodate(&v));
    env.add_filter("delta", |v: Value| safe(fmt::delta(&v)));
    env.add_filter("sortmods", |v: Value| list(fmt::sort_mods(&v).into_iter().map(Value::from)));
    env.add_filter("mprice", |v: Value| fmt::mprice(&v));
    env.add_filter("dayname", |v: Value| fmt::dayname(&v));
    env.add_filter("desc", |v: Value| fmt::clean_desc(&if v.is_true() { pystr(&v) } else { String::new() }));
    env.add_filter("fromjson", |v: Value| -> Result<Value, Error> {
        if !v.is_true() {
            return Ok(Value::from(()));
        }
        serde_json::from_str::<J>(&pystr(&v)).map(from_json).map_err(|e| err(format!("fromjson: {e}")))
    });
    // Jinja2-Verhalten statt minijinja-Varianten
    env.add_filter("format", format_filter);
    env.add_filter("tojson", tojson);
    env.add_filter("urlencode", urlencode);
    let esc = |v: Value| if v.is_safe() { v } else { safe(fmt::escape(&pystr(&v))) };
    env.add_filter("escape", esc);
    env.add_filter("e", esc);

    env.add_function("qstr", |cur: Value, kw: Kwargs| qstr(cur, kw));
    env.add_function("tr", |state: &minijinja::State, de: String, en: String| {
        if state.lookup("lang").is_some_and(|v| v.as_str() == Some("en")) { en } else { de }
    });
    // Laufzeit-Meldungen aus Rust (Flash-Meldungen, Routing-Notizen, Labels) im EN-Modus übersetzen
    env.add_filter("tmsg", |state: &minijinja::State, v: Value| {
        if v.is_safe() || !state.lookup("lang").is_some_and(|l| l.as_str() == Some("en")) {
            return v;
        }
        match v.as_str().and_then(super::msgs::to_en) {
            Some(en) => Value::from(en),
            None => v,
        }
    });
    env.add_function("asset", |p: String| crate::assets::asset_url(&p));
    // Instanz-Name und abgeleitete Kennungen (Doku-Beispiele, Client-Konfigs, eigene CA)
    env.add_function("site_name", crate::brand::site_name);
    env.add_function("brand_slug", crate::brand::slug);
    env.add_function("brand_env", crate::brand::env_prefix);
    env.add_function("key_env", crate::brand::key_env);
    env.add_function("ca_name", || crate::brand::ca_name().map(Value::from).unwrap_or(Value::from(())));
    env.add_function("ca_fingerprint", || crate::brand::ca_fingerprint().map(Value::from).unwrap_or(Value::from(())));
    env.add_function("icon", |name: Value, cls: Option<String>| safe(logo::icon(&pystr(&name), cls.as_deref().unwrap_or(""))));
    env.add_function("alogo", |a: Value, size: Option<i64>, round: Option<bool>| {
        let name = if a.is_none() || a.is_undefined() { None } else { Some(pystr(&a)) };
        safe(logo::alogo_html(name.as_deref(), size.unwrap_or(20), round.unwrap_or(false)))
    });
    env.add_function("alogo_html", |a: Value, size: Option<i64>, round: Option<bool>| {
        let name = if a.is_none() || a.is_undefined() { None } else { Some(pystr(&a)) };
        logo::alogo_html(name.as_deref(), size.unwrap_or(20), round.unwrap_or(false))
    });
    env.add_function("modchip", |m: Value| safe(logo::mod_chip(&pystr(&m))));
    env.add_function("live_rev", |uid: i64| core::live_rev(uid));
    env.add_function("access_state", |state: &minijinja::State, u: Value| {
        let en = is_en_state(state);
        let (ok, txt) = core::access_state_lang(&to_row(&u), en);
        list([Value::from(ok), Value::from(txt)])
    });
    env.add_function("month_usage", |uid: i64, month: Option<String>| from_row(core::month_usage(uid, month.as_deref())));
    env.add_function("ext_links", |state: &minijinja::State, kind: String| {
        let en = is_en_state(state);
        let name = |a: &str| en.then(|| crate::ui::msgs::to_en(a)).flatten().unwrap_or_else(|| a.to_string());
        let l = if kind == "admin" { ext::admin_links() } else { ext::settings_links() };
        list(l.into_iter().map(|(a, b, c)| list([Value::from(name(a)), Value::from(b), Value::from(c)])))
    });
    env.add_function("ext_docs", || {
        list(ext::docs().into_iter().map(|(a, b, c, d)| list([Value::from(a), Value::from(b), Value::from(c), Value::from(d)])))
    });
    env.add_function("price_factor", |r: Value, ts: Option<Value>| {
        let (f, l) = core::price_factor(&to_row(&r), ts.filter(|t| t.is_true()).map(|t| num(&t)));
        list([Value::from(f), l.map(Value::from).unwrap_or(Value::from(()))])
    });
    env.add_function("parse_tp", |raw: Value| core::parse_time_pricing(&to_json(&raw)).map(from_row).unwrap_or(Value::from(())));
    env.add_function("tp_windows", |raw: Value| list(core::tp_windows_utc(&to_json(&raw)).into_iter().map(from_row)));
    env.add_function("eff_prices", eff_prices);
    env.add_function("route_tiers", |r: Value, ts: Option<Value>| {
        list(tiers::available(&to_row(&r), ts.filter(|t| t.is_true()).map(|t| num(&t))).into_iter().map(Value::from))
    });
    env.add_global("tier_label", Value::from(tiers::LABEL.iter().map(|(k, v)| (k.to_string(), Value::from(*v))).collect::<std::collections::BTreeMap<String, Value>>()));
    env.add_function("batch_only", |r: Value| core::batch_only(&to_row(&r)));
    env.add_function("kind_label", kind_label);
    env.add_function("media_pricing", |r: Value| media::pricing(&to_row(&r)).map(from_row).unwrap_or(Value::from(())));
    env.add_function("media_rows", |mp: Value| list(media::price_rows(&to_row(&mp)).into_iter().map(from_row)));
    env.add_function("media_headline", |mp: Value| {
        let (p, u) = media::headline(&to_row(&mp));
        list([p.map(Value::from).unwrap_or(Value::from(())), Value::from(u)])
    });
    env.add_function("media_units_text", |state: &minijinja::State, k: Value, n: Value| {
        fmt::media_units_text_lang(&k, &n, is_en_state(state))
    });
    env.add_function("or_variant", or_variant);
    env.add_function("cache_rate_pct", || pyfmt::g(core::cache_rate() * 100.0));
    env.add_function("idp_buttons", || list(ext::idp::login_buttons().into_iter().map(from_json)));
    let _ = Row::new().i64("x");
}
