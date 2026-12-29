//! Formatierung für Templates und Seiten – 1:1 aus app/ui.py (deutsches Zahlenformat, OpenRouter-Preisformate).
use chrono::{DateTime, TimeZone};
use chrono_tz::Tz;
use minijinja::Value;
use minijinja::value::ValueKind;

use super::pyfmt::{commas, fixed, num, repr_float, round_py, trim_num};
use crate::db;

pub const MONTHS_DE: [&str; 12] = ["Jan", "Feb", "Mär", "Apr", "Mai", "Jun", "Jul", "Aug", "Sep", "Okt", "Nov", "Dez"];
pub const MOD_ORDER: [&str; 5] = ["text", "image", "file", "audio", "video"];

/// Python `round(x)` (Banker's Rounding) → i64.
pub fn round_half_even(x: f64) -> i64 {
    let f = x.floor();
    let d = x - f;
    let r = if d > 0.5 || (d == 0.5 && (f as i64) % 2 != 0) { f + 1.0 } else { f };
    r as i64
}

/// `_de`: 1.234,56
pub fn de(v: f64, digits: usize) -> String {
    let s = commas(v, digits);
    // Gerundete Null ohne Vorzeichen: „0,00“ statt „-0,00“.
    let s = match s.strip_prefix('-') {
        Some(r) if !r.contains(|c: char| ('1'..='9').contains(&c)) => r.to_string(),
        _ => s,
    };
    s.replace(',', "X").replace('.', ",").replace('X', ".")
}

pub fn fee(v: &Value) -> String {
    let cur = db::get_setting("fee_currency");
    format!("{}\u{a0}{}", de(num(v), 2), if cur.is_empty() { "€".to_string() } else { cur })
}

/// fmt_cost == fmt_usd(v)
pub fn cost(v: &Value) -> String {
    usd(num(v), 2)
}

/// Preis pro 1 Mio. Tokens (DE: „kostenlos“).
pub fn ppm(v: &Value) -> String { ppm_lang(v, false) }
/// Sprachabhängiger Preis pro 1 Mio. Tokens („kostenlos“ / „free“).
pub fn ppm_lang(v: &Value, en: bool) -> String {
    let v = num(v);
    let c = db::get_setting("price_currency");
    let cur = if c.is_empty() { "$".to_string() } else { c };
    if v == 0.0 {
        return if en { "free".into() } else { "kostenlos".into() };
    }
    let s = trim_num(&fixed(v, 3));
    let s = if en { s } else { s.replace('.', ",") };
    format!("{cur}{s}/M")
}

pub fn int(v: &Value) -> String {
    let n = super::pyfmt::int_of(v);
    super::pyfmt::commas_str(&n.to_string())
}

pub fn short_f(v: f64) -> String {
    for (div, suf) in [(1e12, "T"), (1e9, "B"), (1e6, "M"), (1e3, "K")] {
        if v.abs() >= div {
            return format!("{}{suf}", trim_num(&fixed(v / div, 1)));
        }
    }
    (v as i64).to_string()
}

pub fn short(v: &Value) -> String {
    short_f(num(v))
}

pub fn ctx(v: &Value) -> String {
    if !v.is_true() { "–".into() } else { short(v) }
}

fn dt(ts: f64) -> Option<DateTime<Tz>> {
    if !ts.is_finite() {
        return None;
    }
    let mut secs = ts.floor();
    let mut us = round_half_even((ts - secs) * 1e6);
    if us >= 1_000_000 {
        secs += 1.0;
        us -= 1_000_000;
    }
    crate::config::tz().timestamp_opt(secs as i64, (us * 1000) as u32).single()
}

fn iso(d: &DateTime<Tz>) -> String {
    use chrono::Timelike;
    let us = d.nanosecond() / 1000;
    let base = d.format("%Y-%m-%dT%H:%M:%S").to_string();
    let off = d.format("%:z").to_string();
    if us != 0 { format!("{base}.{us:06}{off}") } else { format!("{base}{off}") }
}

/// Zeitstempel: Server rendert Berlin-Zeit als Fallback, der Browser ersetzt sie durch die Ortszeit (Markup).
pub fn ts(v: &Value) -> String {
    let t = num(v);
    if !v.is_true() || t == 0.0 {
        return "–".into();
    }
    match dt(t) {
        Some(d) => format!(
            "<time data-localtime=\"{}\" data-fmt=\"datetime\" datetime=\"{}\">{}</time>",
            t as i64,
            iso(&d),
            d.format("%d.%m.%Y %H:%M")
        ),
        None => "–".into(),
    }
}

pub fn tsplain(v: &Value) -> String {
    let t = num(v);
    if !v.is_true() || t == 0.0 {
        return "–".into();
    }
    dt(t).map(|d| d.format("%d.%m.%Y %H:%M").to_string()).unwrap_or_else(|| "–".into())
}

/// Relative Zeit, Deutsch (Standard, rückwärtskompatibel für Tests).
pub fn ago_at(v: &Value, now: f64) -> String { ago_at_lang(v, now, false) }
/// Relative Zeit sprachabhängig („vor 5 Min.“ / „5 min ago“).
pub fn ago_at_lang(v: &Value, now: f64, en: bool) -> String {
    let t = num(v);
    if !v.is_true() || t == 0.0 {
        return if en { "never".into() } else { "nie".into() };
    }
    let d = now - t;
    if d < 60.0 {
        if en { "just now".into() } else { "gerade eben".into() }
    } else if d < 3600.0 {
        let n = (d / 60.0).floor() as i64;
        if en { format!("{n} min ago") } else { format!("vor {n} Min.") }
    } else if d < 86400.0 {
        let n = (d / 3600.0).floor() as i64;
        if en { format!("{n} h ago") } else { format!("vor {n} Std.") }
    } else {
        let n = (d / 86400.0).floor() as i64;
        if en { if n == 1 { "1 day ago".into() } else { format!("{n} days ago") } } else { format!("vor {n} Tagen") }
    }
}

pub fn ago(v: &Value) -> String { ago_lang(v, false) }
pub fn ago_lang(v: &Value, en: bool) -> String { ago_at_lang(v, db::now(), en) }

pub const MONTHS_EN: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// „2026-03“ → „Mär 2026“ (DE) bzw. „Mar 2026“ (EN)
pub fn month_lang(m: &Value, en: bool) -> String {
    let s = m.to_string();
    let names = if en { &MONTHS_EN } else { &MONTHS_DE };
    match s.split_once('-') {
        Some((y, mo)) => match mo.trim().parse::<usize>() {
            Ok(i) if (1..=12).contains(&i) => format!("{} {y}", names[i - 1]),
            _ => s,
        },
        None => s,
    }
}

/// „2026-03“ → „Mär 2026“
pub fn month(m: &Value) -> String {
    month_lang(m, false)
}

pub fn ms(v: &Value) -> String {
    if super::pyfmt::is_nullish(v) { "--".into() } else { format!("{}s", fixed(num(v) / 1000.0, 2)) }
}

pub fn tps(v: &Value) -> String {
    let x = num(v);
    if !v.is_true() || x == 0.0 {
        return "--".into();
    }
    format!("{} tok/s", if x >= 100.0 { fixed(x, 0) } else { fixed(x, 1) })
}

pub fn pct(v: &Value) -> String {
    if super::pyfmt::is_nullish(v) { "--".into() } else { format!("{}%", fixed(num(v) * 100.0, 2)) }
}

/// `$3 · $0.30 · $15.00` – Punkt als Dezimaltrenner.
pub fn usd(v: f64, digits: usize) -> String {
    if v == 0.0 {
        return "$0".into();
    }
    if v.abs() < 0.01 {
        return format!("${}", trim_num(&fixed(v, 6)));
    }
    let integer = v.fract() == 0.0;
    if digits == 0 || integer {
        return if integer { format!("${}", commas(v, 0)) } else { format!("${}", commas(v, 2)) };
    }
    format!("${}", commas(v, digits))
}

/// Preis pro 1M ohne Rundungsfehler: $0.625, $0.0625, $1.25, $10.
pub fn price(v: &Value) -> String {
    let v = num(v);
    if v == 0.0 {
        return "$0".into();
    }
    let mut s = trim_num(&fixed(v, 6));
    if let Some((_, f)) = s.split_once('.')
        && f.len() == 1 {
            s.push('0');
        }
    format!("${s}")
}

/// Preis pro 1M wie im Katalog: $0.035/M, $0.26/M, $3/M.
pub fn pm(v: &Value) -> String {
    let v = num(v);
    if v == 0.0 {
        return "$0".into();
    }
    if v >= 1.0 {
        return format!("${}", commas(v, 2));
    }
    let mut s = if v >= 0.01 { fixed(v, 3).trim_end_matches('0').to_string() } else { fixed(v, 5).trim_end_matches('0').to_string() };
    if s.split_once('.').map(|(_, f)| f.len()).unwrap_or(0) < 2 {
        s = fixed(v, 2);
    }
    format!("${s}")
}

/// 1.05M · 200K
pub fn ctxs(v: &Value) -> String {
    if !v.is_true() {
        return "–".into();
    }
    let x = num(v);
    if x >= 1_000_000.0 {
        return format!("{}M", trim_num(&fixed(x / 1_000_000.0, 2)));
    }
    if x >= 1000.0 {
        return format!("{}K", fixed(x / 1000.0, 0));
    }
    if v.is_integer() { v.as_i64().map(|i| i.to_string()).unwrap_or_default() } else if v.kind() == ValueKind::Number { repr_float(x) } else { v.to_string() }
}

pub fn tok(v: &Value) -> String {
    short(v)
}

pub fn date_f(t: f64) -> String {
    if t == 0.0 {
        return "–".into();
    }
    use chrono::Datelike;
    match dt(t) {
        Some(d) => format!("{}. {} {}", d.day(), MONTHS_DE[d.month0() as usize], d.year()),
        None => "–".into(),
    }
}

/// „5. Dez 2026“ (DE) – Standard (rückwärtskompatibel für Tests).
pub fn date(v: &Value) -> String { date_lang(v, false) }
/// „5. Dez 2026“ (DE) / „Dec 5, 2026“ (EN) – Sprachvariante.
pub fn date_lang(v: &Value, en: bool) -> String {
    if !v.is_true() { return "–".into() }
    date_f_lang(num(v), en)
}
pub fn date_f_lang(t: f64, en: bool) -> String {
    if t == 0.0 { return "–".into() }
    use chrono::Datelike;
    match dt(t) {
        Some(d) => {
            if en {
                format!("{} {}, {}", MONTHS_EN[d.month0() as usize], d.day(), d.year())
            } else {
                format!("{}. {} {}", d.day(), MONTHS_DE[d.month0() as usize], d.year())
            }
        }
        None => "–".into(),
    }
}

/// Datum eines Modells: Release (Katalog) > Aufnahme ins System (dann so beschriftet).
pub fn mdate(m: &Value) -> String { mdate_lang(m, false) }
pub fn mdate_lang(m: &Value, en: bool) -> String {
    let rel = m.get_attr("released_at").unwrap_or(Value::UNDEFINED);
    if rel.is_true() {
        return rel.to_string();
    }
    let d = date_lang(&m.get_attr("created_at").unwrap_or(Value::UNDEFINED), en);
    if en { format!("added {d}") } else { format!("hinzugefügt {d}") }
}

pub fn isodate(v: &Value) -> String {
    let t = num(v);
    if !v.is_true() || t == 0.0 {
        return String::new();
    }
    chrono::DateTime::from_timestamp(t.floor() as i64, 0).map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default()
}

/// Medienpreis für die Anzeige: auf 4 Nachkommastellen AUFgerundet (nie günstiger anzeigen als berechnet).
pub fn mprice(v: &Value) -> String {
    let x = match v.kind() {
        ValueKind::Number | ValueKind::Bool => num(v),
        ValueKind::String => match v.as_str().and_then(|s| s.trim().parse::<f64>().ok()) {
            Some(x) => x,
            None => return "–".into(),
        },
        _ => return "–".into(),
    };
    if x <= 0.0 {
        return "$0".into();
    }
    let nd: i32 = if x >= 0.001 { 4 } else { 6 };
    let p = 10f64.powi(nd);
    let y = round_py(x * p, 6).ceil() / p;
    let mut t = fixed(y, nd as usize).trim_end_matches('0').to_string();
    if t.split_once('.').map(|(_, f)| f.len()).unwrap_or(0) < 2 {
        t = fixed(y, 2);
    }
    format!("${t}")
}

/// Aktivität: verbrauchte Medien-Einheiten lesbar (2 Bilder, 5 s Video, 120 Zeichen …).
pub fn media_units_text(kind: &Value, n: &Value) -> String {
    media_units_text_lang(kind, n, false)
}

/// Wie [`media_units_text`], auf Englisch mit `en` (2 images, 5 s video, 120 characters …).
pub fn media_units_text_lang(kind: &Value, n: &Value, en: bool) -> String {
    let v = match n.kind() {
        ValueKind::Number | ValueKind::Bool => num(n),
        ValueKind::String => match n.as_str().and_then(|s| s.trim().parse::<f64>().ok()) {
            Some(x) => x,
            None => return "–".into(),
        },
        ValueKind::None | ValueKind::Undefined => 0.0,
        _ => return "–".into(),
    };
    let g = if v.fract() != 0.0 { super::pyfmt::g(v) } else { format!("{}", v as i64) };
    match kind.as_str().unwrap_or("") {
        "image" if en => format!("{g} image{}", if v != 1.0 { "s" } else { "" }),
        "image" => format!("{g} Bild{}", if v != 1.0 { "er" } else { "" }),
        "video" if en => format!("{g} s video"),
        "video" => format!("{g} s Video"),
        "speech" if en => format!("{g} characters"),
        "speech" => format!("{g} Zeichen"),
        "transcription" if en => format!("{} s audio", fixed(v, 0)),
        "transcription" => format!("{} s Audio", fixed(v, 0)),
        "rerank" if en => format!("{g} docs"),
        "rerank" => format!("{g} Dok."),
        _ => g,
    }
}

pub fn sort_mods(mods: &Value) -> Vec<String> {
    let mut v: Vec<String> = match mods.try_iter() {
        Ok(it) => it.map(|m| m.to_string()).filter(|m| !m.is_empty() && m != "none").collect(),
        Err(_) => vec![],
    };
    v.sort_by_key(|m| MOD_ORDER.iter().position(|x| x == m).unwrap_or(99));
    v
}

pub fn delta(v: &Value) -> String {
    if super::pyfmt::is_nullish(v) {
        return String::new();
    }
    if v.as_str() == Some("new") {
        return "<span class=\"pill acc\">neu</span>".into();
    }
    let p = round_half_even(num(v) * 100.0);
    if p > 0 {
        format!("<span class=\"delta up\">↑{p}%</span>")
    } else if p < 0 {
        format!("<span class=\"delta down\">↓{}%</span>", p.abs())
    } else {
        "<span class=\"delta flat\">0%</span>".into()
    }
}

/// markupsafe.escape: & < > ' "
pub fn escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '\'' => o.push_str("&#39;"),
            '"' => o.push_str("&#34;"),
            c => o.push(c),
        }
    }
    o
}

pub fn dayname(i: &Value) -> Result<String, minijinja::Error> {
    let n = super::pyfmt::int_of(i);
    ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"]
        .get(usize::try_from(n).unwrap_or(99))
        .map(|s| s.to_string())
        .ok_or_else(|| minijinja::Error::new(minijinja::ErrorKind::InvalidOperation, "dayname: Index außerhalb"))
}

/// Gekürzte OpenRouter-Beschreibung bis zum letzten vollständigen Satz.
pub fn clean_desc(s: &str) -> String {
    let s = s.trim();
    if s.ends_with("...") || s.ends_with('…') {
        let body: Vec<char> = s.trim_end_matches(['.', '…', ' ']).chars().collect();
        let find = |pat: [char; 2]| body.windows(2).rposition(|w| w == pat).map(|i| i as i64).unwrap_or(-1);
        let cut = find(['.', ' ']).max(find(['!', ' '])).max(find(['?', ' ']));
        if cut > 40 {
            return body[..(cut as usize + 1)].iter().collect();
        }
        return format!("{} …", body.iter().collect::<String>());
    }
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(x: f64) -> Value {
        Value::from(x)
    }

    #[test]
    fn german_and_usd() {
        assert_eq!(de(1234567.891, 2), "1.234.567,89");
        assert_eq!(de(-0.0, 2), "0,00");
        assert_eq!(de(-0.001, 2), "0,00");
        assert_eq!(de(-1.5, 2), "-1,50");
        assert_eq!(usd(3.0, 2), "$3");
        assert_eq!(usd(0.3, 2), "$0.30");
        assert_eq!(usd(15.0, 2), "$15");
        assert_eq!(usd(1234.5, 2), "$1,234.50");
        assert_eq!(usd(0.00123, 2), "$0.00123");
        assert_eq!(usd(0.0, 2), "$0");
    }

    #[test]
    fn price_formats() {
        assert_eq!(price(&f(0.625)), "$0.625");
        assert_eq!(price(&f(1.25)), "$1.25");
        assert_eq!(price(&f(10.0)), "$10");
        assert_eq!(price(&f(0.5)), "$0.50");
        assert_eq!(pm(&f(0.035)), "$0.035");
        assert_eq!(pm(&f(0.26)), "$0.26");
        assert_eq!(pm(&f(3.0)), "$3.00");
        assert_eq!(pm(&f(0.1)), "$0.10");
        assert_eq!(pm(&f(0.0005)), "$0.0005");
        assert_eq!(mprice(&f(0.04)), "$0.04");
        assert_eq!(mprice(&f(0.12345)), "$0.1235");
        assert_eq!(mprice(&f(0.0000123)), "$0.000013");
        assert_eq!(mprice(&Value::from("x")), "–");
    }

    #[test]
    fn short_ctx() {
        assert_eq!(short(&f(1500.0)), "1.5K");
        assert_eq!(short(&f(2_000_000.0)), "2M");
        assert_eq!(short(&f(999.0)), "999");
        assert_eq!(ctxs(&f(1_050_000.0)), "1.05M");
        assert_eq!(ctxs(&f(200_000.0)), "200K");
        assert_eq!(ctxs(&Value::from(512)), "512");
        assert_eq!(ctx(&Value::from(0)), "–");
        assert_eq!(int(&f(1234567.9)), "1,234,567");
    }

    #[test]
    fn misc() {
        assert_eq!(ms(&f(1234.0)), "1.23s");
        assert_eq!(ms(&Value::from(())), "--");
        assert_eq!(tps(&f(150.4)), "150 tok/s");
        assert_eq!(tps(&f(42.46)), "42.5 tok/s");
        assert_eq!(pct(&f(0.1234)), "12.34%");
        assert_eq!(month(&Value::from("2026-03")), "Mär 2026");
        assert_eq!(delta(&f(0.123)), "<span class=\"delta up\">↑12%</span>");
        assert_eq!(delta(&f(-0.5)), "<span class=\"delta down\">↓50%</span>");
        assert_eq!(round_half_even(0.5), 0);
        assert_eq!(round_half_even(1.5), 2);
        assert_eq!(round_half_even(2.5), 2);
        assert_eq!(media_units_text(&Value::from("image"), &f(2.0)), "2 Bilder");
        assert_eq!(media_units_text(&Value::from("image"), &f(1.0)), "1 Bild");
        assert_eq!(media_units_text_lang(&Value::from("image"), &f(2.0), true), "2 images");
        assert_eq!(media_units_text_lang(&Value::from("speech"), &f(120.0), true), "120 characters");
        assert_eq!(media_units_text(&Value::from("video"), &f(5.5)), "5.5 s Video");
        assert_eq!(escape("a<b>&'\""), "a&lt;b&gt;&amp;&#39;&#34;");
        assert_eq!(clean_desc("Short text..."), "Short text …");
        assert_eq!(
            clean_desc("Das ist ein langer erster Satz mit genug Zeichen drin. Und dann ein abgeschnittener Satz der..."),
            "Das ist ein langer erster Satz mit genug Zeichen drin."
        );
        assert_eq!(clean_desc("  ok  "), "ok");
    }

    #[test]
    fn dates_berlin() {
        // 2026-12-05 03:56:24 +01:00
        let t = f(1_796_439_384.0);
        assert!(tsplain(&t).ends_with("03:56"), "{}", tsplain(&t));
        assert!(date(&t).starts_with("5. Dez 2026"));
        assert!(ts(&t).contains("datetime=\"2026-12-05T03:56:24+01:00\""));
        assert_eq!(isodate(&t), "2026-12-05");
    }
}
