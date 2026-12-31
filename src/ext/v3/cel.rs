//! Sichere, nicht-Turing-vollständige Expression-Engine für Routing-Regeln & Formel-Preise.
//!
//! Bewusst ohne `eval`, ohne Schleifen, ohne Rekursion ohne Tiefenlimit (`MAX_DEPTH = 32`, nur echte Verschachtelung)
//! und mit hartem Schrittlimit (`MAX_STEPS = 256`). Fail-Closed bei jedem Parse-/Typfehler.
//!
//! Unterstützt:
//! - Boolean: `&&`, `||`, `!`, Klammern
//! - Vergleiche: `==`, `!=`, `<`, `<=`, `>`, `>=`
//! - Arithmetik (für Formel-Preise): `+`, `-`, `*`, `/`
//! - String-Prüfungen: `contains`, `startswith`, `endswith`
//! - Kontext-Variablen als Identifier (`model`, `team`, `tag`, `geo`, `prompt_chars`, `hour_utc`, `ctx`, `cached`, `in_tok`, `out_tok`, ...)

use std::collections::HashMap;

const MAX_EXPR_LEN: usize = 1024;
/// Begrenzt nur echte Verschachtelung (Klammern, Unär-Operatoren) – nicht jede Präzedenzebene,
/// sonst sprengt schon `(((a == 1)))` das Limit. 32 Ebenen reichen für echte Regeln bei weitem.
const MAX_DEPTH: usize = 32;
const MAX_STEPS: usize = 256;

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Bool(bool),
    Num(f64),
    Str(String),
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Plus,
    Minus,
    Star,
    Slash,
    Kw(&'static str),
    Ident(String),
    Str(String),
    Num(f64),
    Bool(bool),
}

fn tokenize(src: &str) -> Result<Vec<Tok>, String> {
    if src.len() > MAX_EXPR_LEN {
        return Err("Ausdruck zu lang (max. 1024 Zeichen)".into());
    }
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if out.len() >= MAX_STEPS {
            return Err("Zu viele Tokens".into());
        }
        match b {
            b'(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            b'+' => {
                out.push(Tok::Plus);
                i += 1;
            }
            b'-' => {
                out.push(Tok::Minus);
                i += 1;
            }
            b'*' => {
                out.push(Tok::Star);
                i += 1;
            }
            b'/' => {
                out.push(Tok::Slash);
                i += 1;
            }
            b'&' if bytes.get(i + 1) == Some(&b'&') => {
                out.push(Tok::And);
                i += 2;
            }
            b'|' if bytes.get(i + 1) == Some(&b'|') => {
                out.push(Tok::Or);
                i += 2;
            }
            b'=' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Tok::Eq);
                i += 2;
            }
            b'!' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Tok::Ne);
                i += 2;
            }
            b'!' => {
                out.push(Tok::Not);
                i += 1;
            }
            b'<' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Tok::Le);
                i += 2;
            }
            b'<' => {
                out.push(Tok::Lt);
                i += 1;
            }
            b'>' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Tok::Ge);
                i += 2;
            }
            b'>' => {
                out.push(Tok::Gt);
                i += 1;
            }
            b'"' | b'\'' => {
                let q = b;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        // Vollständiges UTF-8-Zeichen nach '\' lesen (kein Char-Boundary-Panic bei z. B. "\ä"!).
                        let ch = src[i + 1..].chars().next().ok_or("UTF-8-Fehler")?;
                        s.push(ch);
                        i += 1 + ch.len_utf8();
                    } else if bytes[i] == q {
                        i += 1;
                        closed = true;
                        break;
                    } else {
                        let ch = src[i..].chars().next().ok_or("UTF-8-Fehler")?;
                        s.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err("Unbeendetes String-Literal".into());
                }
                out.push(Tok::Str(s));
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                    i += 1;
                }
                let n: f64 = src[start..i].parse().map_err(|_| "Ungültige Zahl")?;
                if !n.is_finite() {
                    return Err("Nicht-endliche Zahl verboten".into());
                }
                out.push(Tok::Num(n));
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.') {
                    i += 1;
                }
                let id = &src[start..i];
                match id {
                    "true" => out.push(Tok::Bool(true)),
                    "false" => out.push(Tok::Bool(false)),
                    "contains" => out.push(Tok::Kw("contains")),
                    "startswith" => out.push(Tok::Kw("startswith")),
                    "endswith" => out.push(Tok::Kw("endswith")),
                    _ => out.push(Tok::Ident(id.to_string())),
                }
            }
            _ => return Err(format!("Unerlaubtes Zeichen im Ausdruck: '{}'", src[i..].chars().next().unwrap_or('?'))),
        }
    }
    Ok(out)
}

struct Parser<'a> {
    toks: Vec<Tok>,
    pos: usize,
    steps: usize,
    ctx: &'a HashMap<String, Val>,
}

impl<'a> Parser<'a> {
    fn step(&mut self) -> Result<(), String> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return Err("Ausdruck überschreitet Schrittlimit".into());
        }
        Ok(())
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn eat(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    // `skip`: rechte Seite einer entschiedenen &&/||-Kette nur syntaktisch prüfen, nicht auswerten.
    // `depth` zählt ausschließlich echte Verschachtelung (Klammern, Unär-Operatoren).

    fn parse_or(&mut self, depth: usize, skip: bool) -> Result<Val, String> {
        self.step()?;
        let mut lhs = self.parse_and(depth, skip)?;
        while matches!(self.peek(), Some(Tok::Or)) {
            self.eat();
            let rhs_skip = skip || matches!(lhs, Val::Bool(true));
            let rhs = self.parse_and(depth, rhs_skip)?;
            lhs = if rhs_skip { lhs } else { Val::Bool(as_bool(&lhs)? || as_bool(&rhs)?) };
        }
        Ok(lhs)
    }

    fn parse_and(&mut self, depth: usize, skip: bool) -> Result<Val, String> {
        self.step()?;
        let mut lhs = self.parse_cmp(depth, skip)?;
        while matches!(self.peek(), Some(Tok::And)) {
            self.eat();
            let rhs_skip = skip || matches!(lhs, Val::Bool(false));
            let rhs = self.parse_cmp(depth, rhs_skip)?;
            lhs = if rhs_skip { lhs } else { Val::Bool(as_bool(&lhs)? && as_bool(&rhs)?) };
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self, depth: usize, skip: bool) -> Result<Val, String> {
        self.step()?;
        let lhs = self.parse_add(depth, skip)?;
        let op = self.peek().cloned();
        let known = matches!(op, Some(Tok::Eq | Tok::Ne | Tok::Lt | Tok::Le | Tok::Gt | Tok::Ge) | Some(Tok::Kw("contains" | "startswith" | "endswith")));
        if !known {
            return Ok(lhs);
        }
        self.eat();
        let rhs = self.parse_add(depth, skip)?;
        if skip {
            return Ok(Val::Bool(false)); // nur Syntax geprüft, Ergebnis vom Aufrufer verworfen
        }
        Ok(match op.unwrap() {
            Tok::Eq => Val::Bool(val_eq(&lhs, &rhs)),
            Tok::Ne => Val::Bool(!val_eq(&lhs, &rhs)),
            Tok::Lt => Val::Bool(as_num(&lhs)? < as_num(&rhs)?),
            Tok::Le => Val::Bool(as_num(&lhs)? <= as_num(&rhs)?),
            Tok::Gt => Val::Bool(as_num(&lhs)? > as_num(&rhs)?),
            Tok::Ge => Val::Bool(as_num(&lhs)? >= as_num(&rhs)?),
            Tok::Kw("contains") => Val::Bool(as_str(&lhs)?.contains(as_str(&rhs)?)),
            Tok::Kw("startswith") => Val::Bool(as_str(&lhs)?.starts_with(as_str(&rhs)?)),
            Tok::Kw("endswith") => Val::Bool(as_str(&lhs)?.ends_with(as_str(&rhs)?)),
            _ => return Err("unbekannter Vergleich".into()),
        })
    }

    fn parse_add(&mut self, depth: usize, skip: bool) -> Result<Val, String> {
        self.step()?;
        let mut lhs = self.parse_mul(depth, skip)?;
        while let Some(op) = self.peek().filter(|t| matches!(t, Tok::Plus | Tok::Minus)).cloned() {
            self.eat();
            let rhs = self.parse_mul(depth, skip)?;
            if skip {
                lhs = Val::Num(0.0); // Platzhalter, Ergebnis wird verworfen
                continue;
            }
            let res = if matches!(op, Tok::Plus) { as_num(&lhs)? + as_num(&rhs)? } else { as_num(&lhs)? - as_num(&rhs)? };
            if !res.is_finite() {
                return Err("Überlauf bei Addition/Subtraktion".into());
            }
            lhs = Val::Num(res);
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self, depth: usize, skip: bool) -> Result<Val, String> {
        self.step()?;
        let mut lhs = self.parse_unary(depth, skip)?;
        while let Some(op) = self.peek().filter(|t| matches!(t, Tok::Star | Tok::Slash)).cloned() {
            self.eat();
            let rhs = self.parse_unary(depth, skip)?;
            if skip {
                lhs = Val::Num(0.0);
                continue;
            }
            let rn = as_num(&rhs)?;
            let res = if matches!(op, Tok::Star) {
                as_num(&lhs)? * rn
            } else {
                if rn == 0.0 {
                    return Err("Division durch 0".into());
                }
                as_num(&lhs)? / rn
            };
            if !res.is_finite() {
                return Err("Überlauf bei Multiplikation/Division".into());
            }
            lhs = Val::Num(res);
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self, depth: usize, skip: bool) -> Result<Val, String> {
        self.step()?;
        if depth > MAX_DEPTH {
            return Err("Maximale Ausdruckstiefe überschritten".into());
        }
        match self.peek() {
            Some(Tok::Not) => {
                self.eat();
                let v = self.parse_unary(depth + 1, skip)?;
                Ok(if skip { Val::Bool(false) } else { Val::Bool(!as_bool(&v)?) })
            }
            Some(Tok::Minus) => {
                self.eat();
                let v = self.parse_unary(depth + 1, skip)?;
                Ok(if skip { Val::Num(0.0) } else { Val::Num(-as_num(&v)?) })
            }
            Some(Tok::LParen) => {
                self.eat();
                let v = self.parse_or(depth + 1, skip)?;
                if !matches!(self.eat(), Some(Tok::RParen)) {
                    return Err("Schließende Klammer ')' fehlt".into());
                }
                Ok(v)
            }
            Some(Tok::Bool(b)) => {
                let b = *b;
                self.eat();
                Ok(Val::Bool(b))
            }
            Some(Tok::Num(n)) => {
                let n = *n;
                self.eat();
                Ok(Val::Num(n))
            }
            Some(Tok::Str(s)) => {
                let s = s.clone();
                self.eat();
                Ok(Val::Str(s))
            }
            Some(Tok::Ident(name)) => {
                let name = name.clone();
                self.eat();
                if skip {
                    Ok(Val::Num(0.0)) // nur Syntax: unbekannte Variablen werden hier nicht zum Fehler
                } else {
                    self.ctx.get(&name).cloned().ok_or_else(|| format!("Unbekannte Variable: '{name}'"))
                }
            }
            _ => Err("Unerwartetes Token im Ausdruck".into()),
        }
    }
}

fn as_bool(v: &Val) -> Result<bool, String> {
    match v {
        Val::Bool(b) => Ok(*b),
        _ => Err("Boolescher Wert erwartet".into()),
    }
}

fn as_num(v: &Val) -> Result<f64, String> {
    match v {
        Val::Num(n) if n.is_finite() => Ok(*n),
        _ => Err("Endliche Zahl erwartet".into()),
    }
}

fn as_str(v: &Val) -> Result<&str, String> {
    match v {
        Val::Str(s) => Ok(s.as_str()),
        _ => Err("String erwartet".into()),
    }
}

fn val_eq(a: &Val, b: &Val) -> bool {
    match (a, b) {
        (Val::Bool(x), Val::Bool(y)) => x == y,
        (Val::Num(x), Val::Num(y)) => (x - y).abs() < 1e-12,
        (Val::Str(x), Val::Str(y)) => x == y,
        _ => false,
    }
}

/// Wertet einen Ausdruck gegen `ctx` aus (Fail-Closed).
pub fn eval(expr: &str, ctx: &HashMap<String, Val>) -> Result<Val, String> {
    let toks = tokenize(expr)?;
    if toks.is_empty() {
        return Err("Leerer Ausdruck".into());
    }
    let mut p = Parser { toks, pos: 0, steps: 0, ctx };
    let val = p.parse_or(0, false)?;
    if p.pos != p.toks.len() {
        return Err("Unerwartete Zeichen am Ende des Ausdrucks".into());
    }
    Ok(val)
}

/// Prüft eine Routing-Regel und liefert `Ok(true/false)` (Fail-Closed bei Fehler).
pub fn eval_bool(expr: &str, ctx: &HashMap<String, Val>) -> Result<bool, String> {
    as_bool(&eval(expr, ctx)?)
}

/// Alle Variablen, die Request-Regeln (`cel_rules`) zur Verfügung stehen. Einzige Quelle für den Live-Pfad,
/// `/v1/simulate` und die Prüfung beim Anlegen – sonst gilt eine Regel an einer Stelle und bricht an der anderen.
#[derive(Debug, Clone, Default)]
pub struct RequestVars<'a> {
    pub model: &'a str,
    pub user_id: i64,
    pub key_id: i64,
    pub est_cost: f64,
    pub role: &'a str,
    pub geo: &'a str,
    pub tag: &'a str,
    pub prompt_chars: usize,
}

impl RequestVars<'_> {
    pub fn ctx(&self) -> HashMap<String, Val> {
        let est = if self.est_cost.is_finite() { self.est_cost.max(0.0) } else { 0.0 };
        HashMap::from([
            ("model".into(), Val::Str(self.model.to_string())),
            ("user_id".into(), Val::Num(self.user_id as f64)),
            ("key_id".into(), Val::Num(self.key_id as f64)),
            ("est_cost".into(), Val::Num(est)),
            // Alias: das UI hat lange `cost > 10.0` als Beispiel gezeigt.
            ("cost".into(), Val::Num(est)),
            ("role".into(), Val::Str(self.role.to_string())),
            ("geo".into(), Val::Str(self.geo.to_string())),
            ("tag".into(), Val::Str(self.tag.to_string())),
            ("prompt_chars".into(), Val::Num(self.prompt_chars as f64)),
        ])
    }
}

/// Prüft eine Request-Regel vor dem Speichern: Syntax, Variablennamen, Typen und Ergebnis (Boolean).
/// Zweiter Durchlauf mit Nullwerten, damit z. B. `prompt_chars / est_cost > 5` nicht erst live scheitert.
pub fn validate_rule(expr: &str) -> Result<(), String> {
    let full = RequestVars { model: "openai/gpt-5", user_id: 1, key_id: 1, est_cost: 0.01, role: "user", geo: "eu", tag: "prod", prompt_chars: 100 };
    eval_bool(expr, &full.ctx())?;
    eval_bool(expr, &RequestVars { user_id: 1, key_id: 1, ..Default::default() }.ctx())?;
    Ok(())
}

/// Wertet einen Preis-Ausdruck aus und lehnt negative oder nicht-endliche Werte ab.
pub fn eval_price(expr: &str, ctx: &HashMap<String, Val>) -> Result<f64, String> {
    let n = as_num(&eval(expr, ctx)?)?;
    if !n.is_finite() || n < 0.0 {
        return Err("Preis-Ausdruck ergab negativen oder ungültigen Wert".into());
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_circuit_and_depth() {
        let ctx: std::collections::HashMap<String, Val> = [("num".into(), Val::Num(10.0)), ("denom".into(), Val::Num(0.0)), ("a".into(), Val::Num(1.0))]
            .into_iter()
            .collect();
        // Rechte Seite wird nicht ausgewertet, wenn die linke schon entscheidet (kein Div-durch-0, keine unbekannte Variable).
        assert!(!eval_bool("denom != 0 && num / denom > 1", &ctx).unwrap());
        assert!(eval_bool("denom == 0 || num / denom > 1", &ctx).unwrap());
        assert!(eval_bool("true || unbekannt == 1", &ctx).unwrap());
        // Ohne Short-Circuit bleibt es fail-closed.
        assert!(eval_bool("num / denom > 1", &ctx).is_err());
        assert!(eval_bool("denom == 0 && num / denom > 1", &ctx).is_err());
        // Syntax der übersprungenen Seite wird trotzdem geprüft.
        assert!(eval_bool("true || (unbekannt ==", &ctx).is_err());
        assert!(eval_bool("false && )", &ctx).is_err());
        // Tiefe zählt nur Klammern/Unär: viele Klammern um einen Vergleich sind ok, tiefe Unär-Kette nicht.
        assert!(eval_bool("((((((((((a == 1))))))))))", &ctx).unwrap());
        let deep = format!("{}a{}", "!".repeat(40), " == 1");
        assert!(eval_bool(&deep, &ctx).is_err());
    }

    #[test]
    fn rule_validation() {
        for ok in ["est_cost > 10", "cost > 10.0", "model == 'a/b' && geo == 'eu'", "tag startswith 'pr' || role != 'admin'", "prompt_chars / 4 > 1000"] {
            assert!(validate_rule(ok).is_ok(), "{ok}: {:?}", validate_rule(ok));
        }
        for bad in ["", "model = 'x'", "modell == 'x'", "model == 'x", "est_cost", "model > 3", "prompt_chars / est_cost > 5", "(est_cost > 1"] {
            assert!(validate_rule(bad).is_err(), "{bad} hätte abgelehnt werden müssen");
        }
    }
}
