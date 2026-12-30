//! FinOps, Multi-Tenant-Hierarchie & Governance:
//! - Projects unterhalb von Teams (`/api/v1/projects`)
//! - Access Groups (`/api/v1/access-groups`)
//! - Tag-basierte Budgets (`X-LR-Tags` / `metadata.tags`)
//! - Pro-Modell-Budgets & Pro-Modell-RPM (`model_budgets`)
//! - Temporäre Budget-Erhöhungen (`temp_budget_boosts`, automatischer Ablauf)
//! - Programmatische Spend-Reports (`/api/v1/reports/spend`)
//! - User-Gruppen mit Preis-Multiplikatoren (`user_groups`)
//! - Enforced Required Params (`required_params_check`)

use axum::Json;
use axum::extract::{Query, Request};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use rusqlite::TransactionBehavior;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::core::gate::Use;
use crate::db::{self, RowExt};
use crate::proxy::handle::authenticate_use;
use crate::proxy::util::Rq;

use super::admin_auth::is_admin_key;
use super::ledger::{self, Hold};

/// Gültiger Tag nach Normalisierung (kleingeschrieben).
pub fn valid_tag(t: &str) -> bool {
    !t.is_empty() && t.len() <= 48 && t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.'))
}

/// Extrahiert Request-Tags aus `X-LR-Tags` und `metadata.tags` (max. 16 Tags, je <= 48 Zeichen).
pub fn extract_tags(headers: &HeaderMap, body: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |raw: &str| {
        let t = raw.trim().to_ascii_lowercase();
        if valid_tag(&t) && !out.contains(&t) && out.len() < 16 {
            out.push(t);
        }
    };
    if let Some(h) = headers.get("x-lr-tags").and_then(|v| v.to_str().ok()) {
        for part in h.split(',') {
            push(part);
        }
    }
    if let Some(arr) = body.get("metadata").and_then(|m| m.get("tags")).and_then(Value::as_array) {
        for x in arr {
            if let Some(s) = x.as_str() {
                push(s);
            }
        }
    }
    out
}

/// Prüft erzwungene Pflicht-Parameter (`required_params` Setting, z. B. `"user,metadata.cost_center,x-lr-tags"`).
pub fn check_required_params(headers: &HeaderMap, body: &Value) -> Result<(), String> {
    let cfg = db::get_setting("required_params");
    if cfg.trim().is_empty() {
        return Ok(());
    }
    for raw in cfg.split(',') {
        let p = raw.trim();
        if p.is_empty() {
            continue;
        }
        if p.eq_ignore_ascii_case("x-lr-tags") {
            if extract_tags(headers, body).is_empty() {
                return Err("Pflicht-Parameter 'X-LR-Tags' / metadata.tags fehlt".into());
            }
            continue;
        }
        if let Some(rest) = p.strip_prefix("metadata.") {
            let ok = body
                .get("metadata")
                .and_then(|m| m.get(rest))
                .is_some_and(|v| match v {
                    Value::String(s) => !s.trim().is_empty(),
                    Value::Null => false,
                    _ => true,
                });
            if !ok {
                return Err(format!("Pflicht-Parameter 'metadata.{rest}' fehlt"));
            }
            continue;
        }
        let ok = body.get(p).is_some_and(|v| match v {
            Value::String(s) => !s.trim().is_empty(),
            Value::Null => false,
            _ => true,
        });
        if !ok {
            return Err(format!("Pflicht-Parameter '{p}' fehlt"));
        }
    }
    Ok(())
}

/// Liefert den aktuellen temporären Budget-Bonus (noch nicht abgelaufen) für `scope` (z. B. `key:7` oder `user:1`).
pub fn active_boost(scope: &str, now: f64) -> f64 {
    db::q1(
        "SELECT COALESCE(SUM(extra_cost), 0) AS s FROM temp_budget_boosts WHERE scope=? AND expires_at > ?",
        &[&scope, &now],
    )
    .map(|r| r.f64("s").max(0.0))
    .unwrap_or(0.0)
}

/// Prüft Tag- und Pro-Modell-Budgets (Tagesfenster UTC). `boost` erhöht das **Limit** (nie die Ausgaben!).
pub fn check_tag_and_model_budgets(key_id: i64, model_slug: &str, tags: &[String], est_cost: f64, boost: f64, now: f64) -> Result<(), (u16, String)> {
    hold_tag_and_model(&mut Hold::default(), key_id, model_slug, tags, Est { cost: est_cost, capped: true }, boost, now)
}

fn hold_tag_and_model(hold: &mut Hold, key_id: i64, model_slug: &str, tags: &[String], est: Est, boost: f64, now: f64) -> Result<(), (u16, String)> {
    let day_start = now - (now % 86400.0);
    let boost = ledger::clean(boost);
    // Pro-Modell-Budget für diesen Key.
    let lim = db::q1("SELECT max_daily_cost FROM model_budgets WHERE key_id=? AND model_slug=?", &[&key_id, &model_slug])
        .map(|b| b.f64("max_daily_cost"))
        .unwrap_or(0.0);
    if lim > 0.0 {
        let others = hold.add(format!("model:{key_id}:{model_slug}"), est.cost);
        let live = db::q1(
            "SELECT COALESCE(SUM(cost), 0) AS s FROM usage WHERE key_id=? AND model=? AND ts >= ?",
            &[&key_id, &model_slug, &day_start],
        );
        let carry = db::q1(
            "SELECT carry_cost AS s FROM model_budget_carry WHERE key_id=? AND model_slug=? AND day_start >= ?",
            &[&key_id, &model_slug, &day_start],
        );
        let spent: f64 = [live, carry].iter().flatten().map(|r| r.f64("s")).sum();
        within(spent, others, est, lim + boost, &format!("Pro-Modell-Tagesbudget für '{model_slug}'"))?;
    }
    for tag in tags {
        let lim = db::q1("SELECT max_daily_cost FROM tag_budgets WHERE tag=?", &[tag]).map(|b| b.f64("max_daily_cost")).unwrap_or(0.0);
        if lim <= 0.0 {
            continue;
        }
        let others = hold.add(format!("tag:{tag}"), est.cost);
        let spent = db::q1("SELECT spent_today FROM tag_budgets WHERE tag=? AND day_ts >= ?", &[tag, &day_start]).map(|r| r.f64("spent_today")).unwrap_or(0.0);
        within(spent, others, est, lim + boost, &format!("Tag-Tagesbudget für '{tag}'"))?;
    }
    Ok(())
}

/// Geschätzte Obergrenze eines Requests.
#[derive(Clone, Copy)]
pub struct Est {
    pub cost: f64,
    /// Hat der Request seine Ausgabe selbst begrenzt? Sonst steht in `cost` das Maximum des Modells – bei 128k
    /// Ausgabe-Tokens schnell mehrere Dollar, die fast nie anfallen.
    pub capped: bool,
}

impl Est {
    pub fn of(cost: f64, body: &Value) -> Est {
        Est { cost, capped: crate::core::limits::caps_output(body) }
    }
}

/// Passt der Request noch ins Budget? `others` = Reservierungen parallel laufender Requests.
///
/// Wie bei Konto- und Key-Limits (`core::limits`): Ohne eigenes `max_tokens` darf ein einzelner Request starten, solange
/// das Budget nicht erreicht ist – sonst sperrte ein kleines Budget ab dem ersten Request. Parallele Requests und
/// solche mit eigener Grenze müssen mit ihrer Schätzung hineinpassen.
fn within(spent: f64, others: f64, est: Est, lim: f64, what: &str) -> Result<(), (u16, String)> {
    if spent >= lim {
        return Err((402, format!("{what} erreicht ({spent:.4}/{lim:.2} USD)")));
    }
    if (est.capped || others > 0.0) && spent + others + est.cost > lim {
        return Err((402, format!("{what} reicht nicht ({spent:.4}/{lim:.2} USD, laufende Requests {others:.4}, dieser bis {:.4}) – ein kleineres max_tokens senkt die Schätzung", est.cost)));
    }
    Ok(())
}

/// Reserviert die geschätzten Kosten auf allen Budgets, die für den Request gelten (Modell, Tags, Projekt, Abo), oder
/// lehnt ihn ab. Der Halter gehört per `hold_budgets` an den Request.
pub fn reserve_budgets(user_id: i64, key_id: i64, model_slug: &str, tags: &[String], project_id: i64, est: Est, now: f64) -> Result<Hold, (u16, String)> {
    let mut hold = Hold::default();
    let est = Est { cost: ledger::clean(est.cost), ..est };
    let boost = active_boost(&format!("user:{user_id}"), now) + active_boost(&format!("key:{key_id}"), now);
    hold_tag_and_model(&mut hold, key_id, model_slug, tags, est, boost, now)?;
    if project_id > 0
        && let Some(lim) = db::q1("SELECT budget_monthly FROM projects WHERE id=?", &[&project_id]).and_then(|p| p.opt_f64("budget_monthly")).filter(|b| b.is_finite())
    {
        let others = hold.add(format!("project:{project_id}"), est.cost);
        within(project_spent(project_id), others, est, lim, "Projekt-Monatsbudget")?;
    }
    // Abo: Wie bisher darf der letzte Request das Kontingent anbrechen – aber nicht mehrere gleichzeitig.
    if let Some(sub) = super::subscriptions_api::current(user_id).filter(|s| s.quota > 0.0) {
        let others = hold.add(format!("sub:{user_id}"), est.cost);
        if super::subscriptions_api::current(user_id).map_or(sub.used, |s| s.used) + others >= sub.quota {
            return Err((402, format!("Abo-Kontingent durch laufende Requests ausgeschöpft ({})", sub.plan)));
        }
    }
    Ok(hold)
}

/// Reserviert die Kosten eines schon angenommenen Batches auf seinen Budgets, ohne sie noch einmal zu prüfen (Neustart).
pub fn hold_unchecked(user_id: i64, key_id: i64, by_model: &std::collections::HashMap<String, f64>, tags: &[String], project_id: i64) -> Hold {
    let mut hold = Hold::default();
    for (slug, cost) in by_model {
        hold.add(format!("model:{key_id}:{slug}"), *cost);
    }
    let total: f64 = by_model.values().sum();
    for tag in tags {
        hold.add(format!("tag:{tag}"), total);
    }
    if project_id > 0 {
        hold.add(format!("project:{project_id}"), total);
    }
    hold.add(format!("sub:{user_id}"), total);
    hold
}

/// Ausgaben eines Projekts im laufenden Monat.
fn project_spent(project_id: i64) -> f64 {
    let month = chrono::Utc::now().format("%Y-%m").to_string();
    db::q1("SELECT spent FROM project_spend WHERE project_id=? AND month=?", &[&project_id, &month]).map(|r| r.f64("spent")).unwrap_or(0.0)
}

/// Verbucht Tag-Ausgaben nach abgeschlossenem Request.
pub fn record_tag_spend(tags: &[String], cost: f64, now: f64) {
    if !cost.is_finite() || cost <= 0.0 {
        return;
    }
    let day_start = now - (now % 86400.0);
    for tag in tags {
        db::ex(
            "UPDATE tag_budgets SET spent_today = CASE WHEN day_ts >= ? THEN spent_today + ? ELSE ? END, day_ts = ? WHERE tag=?",
            &[&day_start, &cost, &cost, &day_start, tag],
        );
    }
}

/// Preis-Multiplikator einer User-Gruppe (`default` = 1.0).
pub fn group_ratio(group_name: &str) -> f64 {
    if group_name.trim().is_empty() {
        return 1.0;
    }
    db::q1("SELECT ratio FROM user_groups WHERE name=?", &[&group_name])
        .map(|r| r.f64("ratio"))
        .filter(|x| x.is_finite() && *x > 0.0 && *x <= 100.0)
        .unwrap_or(1.0)
}

/// GET /api/v1/projects — listet eigene und Team-Projekte (Admin sieht alle).
pub async fn list_projects(req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, "openai", Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let rows = if is_admin_key(&k, &user) {
        db::q("SELECT id, team_id, name, budget_monthly, allowed_models, created_at FROM projects ORDER BY id DESC", &[])
    } else {
        db::q(
            "SELECT p.id, p.team_id, p.name, p.budget_monthly, p.allowed_models, p.created_at \
             FROM projects p WHERE p.owner_user_id=? OR p.team_id IN (SELECT team_id FROM team_members WHERE user_id=?) ORDER BY p.id DESC",
            &[&user.i64("id"), &user.i64("id")],
        )
    };
    let data: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.i64("id"),
                "team_id": r.opt_i64("team_id"),
                "name": r.str("name"),
                "budget_monthly": r.opt_f64("budget_monthly"),
                "allowed_models": r.opt_str("allowed_models").unwrap_or(""),
                "created_at": r.f64("created_at"),
            })
        })
        .collect();
    (StatusCode::OK, Json(json!({"data": data}))).into_response()
}

/// POST /api/v1/projects — legt ein neues Projekt an.
pub async fn create_project(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, "openai", Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if super::ephemeral::is_ephemeral_key_row(&k) {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Ephemeral Keys dürfen keine Projekte anlegen"}}))).into_response();
    }
    let bytes = match axum::body::to_bytes(body, 32 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": {"message": "Body zu groß"}}))).into_response(),
    };
    let v: Value = match serde_json::from_slice::<Value>(&bytes) {
        Ok(v) if v.is_object() => v,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültiges JSON"}}))).into_response(),
    };
    let name = v.get("name").and_then(Value::as_str).unwrap_or("").trim();
    if name.is_empty() || name.len() > 80 {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "name muss 1..=80 Zeichen lang sein"}}))).into_response();
    }
    let team_id = v.get("team_id").and_then(Value::as_i64);
    if let Some(tid) = team_id
        && user.str("role") != "admin"
        && db::q1("SELECT 1 FROM team_members WHERE team_id=? AND user_id=?", &[&tid, &user.i64("id")]).is_none()
    {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Kein Zugriff auf dieses Team"}}))).into_response();
    }
    let budget = v.get("budget_monthly").and_then(Value::as_f64).filter(|x| x.is_finite() && *x >= 0.0);
    let models = v
        .get("allowed_models")
        .map(|m| m.to_string())
        .unwrap_or_default();
    let id = match (|| -> Result<i64, (StatusCode, &'static str)> {
        let mut conn = db::conn().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
        let cnt: i64 = tx.query_row("SELECT COUNT(*) FROM projects WHERE owner_user_id=?", [user.i64("id")], |r| r.get(0)).unwrap_or(0);
        if cnt >= 50 && user.str("role") != "admin" {
            return Err((StatusCode::TOO_MANY_REQUESTS, "Maximal 50 Projekte pro Nutzer"));
        }
        tx.execute(
            "INSERT INTO projects(team_id, owner_user_id, name, budget_monthly, allowed_models, created_at) VALUES(?,?,?,?,?,?)",
            rusqlite::params![team_id, user.i64("id"), name, budget, models, db::now()],
        )
        .map_err(|_| (StatusCode::BAD_REQUEST, "Projekt konnte nicht angelegt werden"))?;
        let nid = tx.last_insert_rowid();
        tx.commit().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
        Ok(nid)
    })() {
        Ok(id) => id,
        Err((st, m)) => return (st, Json(json!({"error": {"message": m}}))).into_response(),
    };
    (StatusCode::CREATED, Json(json!({"id": id, "name": name, "team_id": team_id, "budget_monthly": budget}))).into_response()
}

/// Prüft optionales `x-lr-project`-Header gegen `projects.allowed_models` und `budget_monthly`
/// und gibt die exakt autorisierte `project_id` zurück (verhindert Cross-Tenant-Namenskollisionen).
pub fn check_project_access(user_id: i64, is_admin: bool, project_ref: &str, model_slug: &str) -> Result<Option<i64>, (u16, String)> {
    let pr = project_ref.trim();
    if pr.is_empty() {
        return Ok(None);
    }
    let row = if let Ok(id) = pr.parse::<i64>() {
        db::q1("SELECT * FROM projects WHERE id=?", &[&id])
    } else if is_admin {
        db::q1("SELECT * FROM projects WHERE name=?", &[&pr])
    } else {
        db::q1(
            "SELECT * FROM projects WHERE name=? AND (owner_user_id=? OR team_id IN (SELECT team_id FROM team_members WHERE user_id=?)) ORDER BY CASE WHEN owner_user_id=? THEN 0 ELSE 1 END, id DESC LIMIT 1",
            &[&pr, &user_id, &user_id, &user_id],
        )
    };
    // Fremde Projekte sehen aus wie nicht vorhandene, sonst ließen sich IDs durchprobieren.
    let missing = || (404, format!("Projekt '{pr}' nicht gefunden"));
    let Some(p) = row else {
        return Err(missing());
    };
    let pid = p.i64("id");
    if !is_admin && p.i64("owner_user_id") != user_id {
        let tid = p.opt_i64("team_id").unwrap_or(-1);
        if tid <= 0 || db::q1("SELECT 1 FROM team_members WHERE team_id=? AND user_id=?", &[&tid, &user_id]).is_none() {
            return Err(missing());
        }
    }
    let am_raw = p.opt_str("allowed_models").unwrap_or("").trim();
    if !am_raw.is_empty()
        && let Ok(allow) = serde_json::from_str::<Vec<String>>(am_raw)
        && !allow.is_empty()
        && !allow.iter().any(|pat| crate::autorouter::glob_match(pat, model_slug))
    {
        return Err((403, format!("Modell '{model_slug}' ist im Projekt '{pr}' nicht erlaubt")));
    }
    if let Some(budget) = p.opt_f64("budget_monthly").filter(|b| b.is_finite() && *b >= 0.0) {
        let spent = project_spent(pid);
        if spent >= budget {
            return Err((402, format!("Projekt-Monatsbudget für '{pr}' erreicht ({spent:.4}/{budget:.2} USD)")));
        }
    }
    Ok(Some(pid))
}

/// Verbucht Kosten atomar auf einem Projekt (`project_spend`, deckt alle Team-Mitglieder!).
pub fn record_project_spend(project_id: i64, cost: f64) {
    if project_id <= 0 || !cost.is_finite() || cost <= 0.0 {
        return;
    }
    let month = chrono::Utc::now().format("%Y-%m").to_string();
    db::ex(
        "INSERT INTO project_spend(project_id, month, spent) VALUES(?,?,?) \
         ON CONFLICT(project_id, month) DO UPDATE SET spent = spent + excluded.spent",
        &[&project_id, &month, &cost],
    );
}

#[derive(Deserialize)]
pub struct SpendQuery {
    pub group_by: Option<String>,
    pub days: Option<f64>,
}

/// GET /api/v1/reports/spend?group_by=model|key&days=30 — aggregierter FinOps-Spend-Report.
pub async fn spend_report(Query(q): Query<SpendQuery>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, "openai", Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let days = q.days.filter(|x| x.is_finite()).unwrap_or(30.0).clamp(1.0, 366.0);
    let since = db::now() - days * 86400.0;
    let is_admin = is_admin_key(&k, &user);
    let uid = user.i64("id");
    let group_by = q.group_by.as_deref().unwrap_or("model");
    if crate::core::features::hide_user_costs() && group_by == "key" {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Key-bezogene Kosten sind durch Datenschutz-Einstellung deaktiviert"}}))).into_response();
    }
    let sql = match (group_by, is_admin) {
        ("key", true) => "SELECT COALESCE(k.name, 'key:' || u.key_id) AS grp, COUNT(*) AS reqs, COALESCE(SUM(u.cost), 0) AS cost, COALESCE(SUM(u.prompt_tokens), 0) AS tok_in, COALESCE(SUM(u.completion_tokens), 0) AS tok_out FROM usage u LEFT JOIN api_keys k ON k.id=u.key_id WHERE u.ts >= ? GROUP BY u.key_id ORDER BY cost DESC LIMIT 200",
        ("key", false) => "SELECT COALESCE(k.name, 'key:' || u.key_id) AS grp, COUNT(*) AS reqs, COALESCE(SUM(u.cost), 0) AS cost, COALESCE(SUM(u.prompt_tokens), 0) AS tok_in, COALESCE(SUM(u.completion_tokens), 0) AS tok_out FROM usage u LEFT JOIN api_keys k ON k.id=u.key_id WHERE u.ts >= ? AND u.user_id=? GROUP BY u.key_id ORDER BY cost DESC LIMIT 200",
        (_, true) => "SELECT COALESCE(u.model, 'unknown') AS grp, COUNT(*) AS reqs, COALESCE(SUM(u.cost), 0) AS cost, COALESCE(SUM(u.prompt_tokens), 0) AS tok_in, COALESCE(SUM(u.completion_tokens), 0) AS tok_out FROM usage u WHERE u.ts >= ? GROUP BY u.model ORDER BY cost DESC LIMIT 200",
        (_, false) => "SELECT COALESCE(u.model, 'unknown') AS grp, COUNT(*) AS reqs, COALESCE(SUM(u.cost), 0) AS cost, COALESCE(SUM(u.prompt_tokens), 0) AS tok_in, COALESCE(SUM(u.completion_tokens), 0) AS tok_out FROM usage u WHERE u.ts >= ? AND u.user_id=? GROUP BY u.model ORDER BY cost DESC LIMIT 200",
    };
    let rows = if is_admin { db::q(sql, &[&since]) } else { db::q(sql, &[&since, &uid]) };
    let mut total_cost = 0.0;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let c = r.f64("cost");
            total_cost += c;
            json!({
                "group": r.str("grp"),
                "requests": r.i64("reqs"),
                "cost_usd": c,
                "tokens_in": r.i64("tok_in"),
                "tokens_out": r.i64("tok_out"),
            })
        })
        .collect();
    (StatusCode::OK, Json(json!({"group_by": group_by, "days": days, "total_cost_usd": total_cost, "items": items}))).into_response()
}
