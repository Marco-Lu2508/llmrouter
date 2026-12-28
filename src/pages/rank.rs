//! /rankings, /models/<alt>, /compare.
use axum::extract::Path;
use axum::response::Response;
use serde_json::{Value as J, json};

use super::{cache, redirect_code};
use crate::db;
use crate::ui::{self, ReqInfo, current};
use crate::stats;

fn q<'a>(req: &'a ReqInfo, k: &str) -> Option<&'a str> {
    req.query.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
}

/// GET /rankings
pub async fn rankings(req: ReqInfo) -> Response {
    let cur = current(&req);
    let (u, s) = (cur.as_ref().map(|c| &c.0), cur.as_ref().map(|c| &c.1));
    let view = q(&req, "view").unwrap_or("top");
    let range = q(&req, "range").unwrap_or("week");
    let by = q(&req, "by").unwrap_or("model");
    let by_n = if matches!(by, "model" | "author" | "provider" | "app") { by } else { "model" };
    let updated = db::q1("SELECT MAX(ts) t FROM usage", &[]).map(|r| r.get("t").cloned().unwrap_or(J::Null)).unwrap_or(J::Null);
    let ctx = super::ctx_of(vec![
        ("view", json!(view)),
        ("range", json!(range)),
        ("by", json!(by)),
        ("weekly", stats::weekly_stack(12, by_n, 9)),
        ("lb", J::Array(stats::leaderboard(range, 20))),
        ("share", J::Array(stats::market_share(30))),
        ("fastest", J::Array(stats::fastest(7, 15))),
        // App-Namen (X-Title) frei wählbar → nur für angemeldete Nutzer zeigen
        ("apps", J::Array(if u.is_some() { stats::top_apps(7, 20, None) } else { vec![] })),
        ("tools", J::Array(stats::tool_usage(7, 15))),
        ("updated", updated),
    ]);
    ui::render(&req, "rankings.html", u, s, 200, ctx)
}

fn slug_ok(s: &str) -> bool {
    let Some((a, b)) = s.split_once('/') else { return false };
    let ok = |x: &str, extra: &str| !x.is_empty() && x.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c) || extra.contains(c));
    ok(a, "") && ok(b, ":/")
}

/// GET /models/ (leerer Rest) → wie `model_legacy("")`.
pub async fn model_legacy_empty() -> Response {
    model_legacy(Path(String::new())).await
}

/// GET /models/{slug:path} – alte URLs → /<autor>/<modell>
pub async fn model_legacy(Path(slug): Path<String>) -> Response {
    let mut slug = slug;
    for t in ["/providers", "/activity", "/api", "/uptime", "/apps"] {
        if slug.ends_with(t) {
            slug.truncate(slug.len() - t.len());
        }
    }
    let slug = slug.trim_start_matches(['/', '\\']).to_string();
    if !slug_ok(&slug) {
        return redirect_code("/models", 302);
    }
    redirect_code(&format!("/{slug}"), 301)
}

/// GET /compare
pub async fn compare(req: ReqInfo) -> Response {
    let cur = current(&req);
    let (u, s) = (cur.as_ref().map(|c| &c.0), cur.as_ref().map(|c| &c.1));
    let host = crate::proxy::prepare::request_host_of(&req.headers);
    let cat = cache::catalog_for_host(u, &host);
    let mut picked: Vec<J> = Vec::new();
    for (k, v) in &req.query {
        if k == "m"
            && let Some(r) = cat.by_slug(v)
        {
            picked.push(J::Object(r.clone()));
        }
    }
    picked.truncate(4);
    let tok = |r: &J| r.get("tokens7").and_then(J::as_f64).unwrap_or(0.0);
    if picked.is_empty() {
        let mut v: Vec<J> = cat.rows.iter().cloned().map(J::Object).collect();
        v.sort_by(|a, b| tok(b).partial_cmp(&tok(a)).unwrap_or(std::cmp::Ordering::Equal));
        v.truncate(2);
        picked = v;
    }
    let name = |r: &J| r.get("name").and_then(J::as_str).unwrap_or("").to_lowercase();
    let mut all: Vec<J> = cat.rows.iter().cloned().map(J::Object).collect();
    all.sort_by_key(name);
    let ctx = super::ctx_of(vec![("picked", J::Array(picked)), ("all", J::Array(all))]);
    ui::render(&req, "compare.html", u, s, 200, ctx)
}
