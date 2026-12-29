//! Port von app/ui.py: Templates (minijinja), Filter/Globals, Sessions, render/go.
pub mod fmt;
pub mod globals;
pub mod i18n;
pub mod icons;
pub mod logo;
pub mod msgs;
pub mod pyfmt;
pub mod req;
pub mod session;

use std::collections::BTreeMap;
use std::sync::LazyLock;

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use minijinja::value::ValueKind;
use minijinja::{AutoEscape, Environment, Error, ErrorKind, Output, State, UndefinedBehavior, Value};

use crate::assets::Templates;
use crate::db::{self, Row, RowExt};
use crate::security::Session;

pub use fmt::clean_desc;
pub use logo::{alogo_html, icon};
pub use req::ReqInfo;
pub use session::{
    COOKIE, client_ip, current, email_ok, go, hit, need_user, public_base, quote, quote_plus, redirect, safe_next, secure_cookies,
    throttled, throttled_default, via_proxy,
};

/// Wie Jinja2: None → „None“, Bool → „True“/„False“, Float wie `repr`; Strings werden wie markupsafe escaped
/// (`'`→`&#39;`, `"`→`&#34;`), „safe“-Werte nicht.
fn formatter(out: &mut Output, state: &mut State, v: &Value) -> Result<(), Error> {
    if v.is_undefined() {
        return Ok(());
    }
    let s = match v.kind() {
        ValueKind::None => "None".to_string(),
        ValueKind::Bool => if v.is_true() { "True".into() } else { "False".into() },
        ValueKind::Number if !v.is_integer() => pyfmt::repr_float(pyfmt::num(v)),
        _ => v.to_string(),
    };
    let html = matches!(state.auto_escape(), AutoEscape::Html);
    if html && !v.is_safe() {
        // EN-Seiten: deutsche Laufzeit-Meldungen aus Rust (Banner, Notizen, Labels) über den Katalog übersetzen
        if v.kind() == ValueKind::String
            && state.lookup("lang").is_some_and(|l| l.as_str() == Some("en"))
            && let Some(en) = msgs::output_en(&s)
        {
            return out.write_str(&fmt::escape(&en)).map_err(Error::from);
        }
        out.write_str(&fmt::escape(&s)).map_err(Error::from)
    } else {
        out.write_str(&s).map_err(Error::from)
    }
}

/// pycompat + `list.index` (Python), das minijinja-contrib nicht kennt.
fn unknown_method(state: &mut State, v: &Value, method: &str, args: &[Value]) -> Result<Value, Error> {
    if v.kind() == ValueKind::Seq && method == "index"
        && let (Some(what), Ok(it)) = (args.first(), v.try_iter()) {
            for (i, x) in it.enumerate() {
                if x == *what {
                    return Ok(Value::from(i));
                }
            }
            return Err(Error::new(ErrorKind::InvalidOperation, "ValueError: Wert nicht in Liste"));
        }
    minijinja_contrib::pycompat::unknown_method_callback(state, v, method, args)
}

fn build_env() -> Environment<'static> {
    let mut env = Environment::new();
    env.set_undefined_behavior(UndefinedBehavior::Lenient);
    env.set_auto_escape_callback(|name| if name.ends_with(".html") { AutoEscape::Html } else { AutoEscape::None });
    env.set_formatter(formatter);
    env.set_unknown_method_callback(unknown_method);
    env.set_loader(|name| {
        Ok(Templates::get(name).map(|f| {
            let src = String::from_utf8_lossy(&f.data).into_owned();
            if name == "_macros.html" { isolate_macros(&src) } else { src }
        }))
    });
    globals::register(&mut env);
    env
}

static ENV: LazyLock<Environment<'static>> = LazyLock::new(build_env);

pub fn env() -> &'static Environment<'static> {
    &ENV
}

/// Jinja2: `{% from "_macros.html" import … %}` (ohne `with context`) sieht nur Globals + Argumente – `site` und `me`
/// sind dort undefiniert (Titel „… über “ leer, kein Anpinnen-Stern). minijinja reicht den Kontext immer durch →
/// die beiden freien Variablen in den Makros werden hier wie „undefined“ festgeschrieben.
fn isolate_macros(src: &str) -> String {
    src.replace("{{ site }}", "").replace("{% if me %}", "{% if false %}")
}

/// Alle eingebetteten Templates kompilieren (nicht rendern) → Liste (Name, Fehlertext) der fehlgeschlagenen.
pub fn compile_all() -> Vec<(String, String)> {
    let mut bad = Vec::new();
    for name in Templates::iter() {
        if let Err(e) = env().get_template(&name) {
            bad.push((name.to_string(), format!("{e:#}")));
        }
    }
    bad
}

pub fn json_value(j: serde_json::Value) -> Value {
    globals::from_json(j)
}

/// Template rendern (ohne HTTP) – für Tests und Fragmente.
pub fn render_str(tpl: &str, ctx: BTreeMap<String, Value>) -> Result<String, Error> {
    env().get_template(tpl)?.render(Value::from(ctx))
}

/// `ui.render(request, tpl, user, sess, status, **ctx)` mit JSON-Kontext.
pub fn render(req: &ReqInfo, tpl: &str, user: Option<&Row>, sess: Option<&Session>, status: u16, ctx: Row) -> Response {
    let c: BTreeMap<String, Value> = ctx.into_iter().map(|(k, v)| (k, json_value(v))).collect();
    render_v(req, tpl, user, sess, status, c)
}

/// Wie `render`, aber mit fertigen minijinja-Werten (z. B. dicts mit Tupel-Schlüsseln).
/// Ohne `user`/`sess` wird die Session aus dem Cookie geladen (wie Python bei user=None und sess=None).
pub fn render_v(req: &ReqInfo, tpl: &str, user: Option<&Row>, sess: Option<&Session>, status: u16, mut ctx: BTreeMap<String, Value>) -> Response {
    let cur;
    let (user, sess) = if user.is_none() && sess.is_none() {
        cur = current(req);
        (cur.as_ref().map(|c| &c.0), cur.as_ref().map(|c| &c.1))
    } else {
        (user, sess)
    };
    let site = crate::brand::site_name();
    let mut hdrs = serde_json::Map::new();
    for (k, v) in req.headers.iter() {
        if let Ok(s) = v.to_str() {
            hdrs.insert(k.as_str().to_string(), s.into());
        }
    }
    let request = serde_json::json!({"scope": {}, "path": req.path, "headers": hdrs});
    let set = |c: &mut BTreeMap<String, Value>, k: &str, v: Value| {
        c.insert(k.to_string(), v);
    };
    let lang = i18n::detect_lang(&req.headers);
    set(&mut ctx, "lang", Value::from(lang));
    set(&mut ctx, "is_en", Value::from(lang == "en"));
    set(&mut ctx, "request", json_value(request));
    set(&mut ctx, "me", user.map(|u| globals::from_row(u.clone())).unwrap_or(Value::from(())));
    // Einzeln schaltbare Funktionen (core::features): mods.teams / mods.departments / mods.sso
    let mods: serde_json::Map<String, serde_json::Value> = crate::core::features::Module::ALL
        .iter()
        .map(|m| (m.id().to_string(), serde_json::Value::Bool(crate::core::features::module_on(*m))))
        .collect();
    set(&mut ctx, "mods", json_value(serde_json::Value::Object(mods)));
    set(&mut ctx, "strict_cost_privacy", Value::from(crate::ext::org::strict_cost_privacy()));
    // Einheitliche Abrechnungs-Prädikate für alle Templates:
    // personal_billing = private Rechnungen/Gebühren/MwSt sind erlaubt (keine Kostenstellen-Abrechnung).
    // costs_visible = einzelne Nutzerkosten dürfen in Admin-Listen gezeigt werden (kein Kosten-Datenschutz).
    // codes_on = Einlösecodes eingeschaltet und nutzbar.
    set(&mut ctx, "personal_billing", Value::from(crate::core::features::personal_billing()));
    set(&mut ctx, "codes_on", Value::from(crate::core::features::codes_enabled()));
    set(&mut ctx, "costs_visible", Value::from(!crate::ext::org::strict_cost_privacy()));
    set(&mut ctx, "query_string", Value::from(req.raw_query.clone()));
    set(&mut ctx, "org_nav", Value::from(user.is_some_and(crate::ext::org::has_scope)));
    set(&mut ctx, "csrf", Value::from(sess.map(|s| s.csrf.clone()).unwrap_or_default()));
    // Meldungen der Seite selbst gehen vor, sonst gilt die aus der Weiterleitung (`?msg=` / `?err=`).
    for (k, q) in [("msg", "msg"), ("errmsg", "err")] {
        if !ctx.contains_key(k) {
            set(&mut ctx, k, req.query_param(q).map(Value::from).unwrap_or(Value::from(())));
        }
    }
    set(&mut ctx, "site", Value::from(site));
    set(&mut ctx, "now_month", Value::from(crate::core::month_of(None)));
    set(&mut ctx, "path", Value::from(req.path.clone()));
    set(&mut ctx, "now_ts", Value::from(db::now()));
    set(&mut ctx, "base_url", Value::from(public_base(req)));
    if req.path.starts_with("/admin") && user.map(|u| u.str("role") == "admin").unwrap_or(false) && !ctx.contains_key("broke") {
        let rows = db::q("SELECT name, label, funds_info, funds_checked FROM providers WHERE funds_ok=0 AND enabled=1", &[]);
        set(&mut ctx, "broke", json_value(serde_json::Value::Array(rows.into_iter().map(serde_json::Value::Object).collect())));
    }
    match render_str(tpl, ctx) {
        Ok(html) => {
            let mut r = (StatusCode::from_u16(status).unwrap_or(StatusCode::OK), html).into_response();
            r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
            r
        }
        Err(e) => {
            tracing::error!("Template {tpl}: {e:#}");
            (StatusCode::INTERNAL_SERVER_ERROR, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], "Internal Server Error").into_response()
        }
    }
}
