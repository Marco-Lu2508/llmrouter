//! SCIM-Filter- und PATCH-Pfad-Parser (RFC 7643/7644, Teilmenge):
//! `attr eq "wert"`, `attr[unter eq "wert"].blatt eq "wert"`, Terme per `and` verbunden.
//! Bewusst streng: `or`, kaputte Anführungszeichen oder Reste sind Fehler – der Aufrufer
//! antwortet 400 (invalidFilter bzw. invalidPath). So wird aus einem Filter nie stillschweigend
//! eine andere, weitere Abfrage.

/// Ein Filter-Term (`attr[.blatt][[unter-attr op wert]] op wert`).
#[derive(Clone, Debug)]
pub struct Cond {
    /// Haupattribut, klein geschrieben, ohne URN-Präfix.
    pub attr: String,
    /// Blatt nach dem Punkt (z. B. `value` bei `emails.value`), klein.
    pub leaf: Option<String>,
    /// Bedingung in eckigen Klammern (z. B. `type eq "work"`).
    pub sub: Option<Box<Cond>>,
    /// Operator, klein (unterstützt wird ausgewertet nur `eq`).
    pub op: String,
    pub value: String,
}

/// Ein Pfad aus einer PATCH-Operation (`path`-Feld), z. B. `members[value eq "3"]`.
#[derive(Clone, Debug)]
pub struct PathExpr {
    pub attr: String,
    pub leaf: Option<String>,
    pub sub: Option<Box<Cond>>,
}

/// Attributname normalisieren: klein; bei URNs (…:User:department) nur das letzte Segment.
pub fn norm_attr(a: &str) -> String {
    let a = a.trim().to_lowercase();
    if a.starts_with("urn:")
        && let Some((_, last)) = a.rsplit_once(':')
        && !last.is_empty()
    {
        return last.to_string();
    }
    a
}

/// (attr, leaf, sub) eines Attributpfads.
type AttrPath = (String, Option<String>, Option<Box<Cond>>);

struct P {
    c: Vec<char>,
    i: usize,
}

impl P {
    fn new(s: &str) -> P {
        P { c: s.chars().collect(), i: 0 }
    }
    fn ws(&mut self) {
        while self.i < self.c.len() && self.c[self.i].is_whitespace() {
            self.i += 1;
        }
    }
    fn eof(&self) -> bool {
        self.i >= self.c.len()
    }
    fn peek(&self) -> Option<char> {
        self.c.get(self.i).copied()
    }
    /// Wort bis Whitespace oder einem Stoppzeichen lesen.
    fn word(&mut self, stop: &str) -> String {
        let mut out = String::new();
        while self.i < self.c.len() {
            let ch = self.c[self.i];
            if ch.is_whitespace() || stop.contains(ch) {
                break;
            }
            out.push(ch);
            self.i += 1;
        }
        out
    }
    /// `"…"` lesen; `\"` und `\\` werden zu `"` bzw. `\`.
    fn quoted(&mut self) -> Result<String, ()> {
        if self.peek() != Some('"') {
            return Err(());
        }
        self.i += 1;
        let mut out = String::new();
        loop {
            let ch = self.c.get(self.i).copied().ok_or(())?;
            self.i += 1;
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    let n = self.c.get(self.i).copied().ok_or(())?;
                    self.i += 1;
                    out.push(n);
                }
                _ => out.push(ch),
            }
        }
    }
    fn value(&mut self) -> Result<String, ()> {
        if self.peek() == Some('"') {
            self.quoted()
        } else {
            let v = self.word("]");
            if v.is_empty() {
                Err(())
            } else {
                Ok(v)
            }
        }
    }
}

/// `[unter-attr op wert]`-Pfad bis zum Blatt: → (attr, leaf, sub).
fn parse_attr_path(p: &mut P) -> Result<AttrPath, ()> {
    p.ws();
    let base = p.word("[");
    if base.is_empty() {
        return Err(());
    }
    let mut sub: Option<Box<Cond>> = None;
    let mut leaf: Option<String> = None;
    if p.peek() == Some('[') {
        p.i += 1;
        let mut inner = String::new();
        let mut inq = false;
        let mut esc = false;
        loop {
            let ch = p.c.get(p.i).copied().ok_or(())?;
            p.i += 1;
            if esc {
                inner.push(ch);
                esc = false;
                continue;
            }
            if inq && ch == '\\' {
                inner.push(ch);
                esc = true;
                continue;
            }
            if ch == '"' {
                inq = !inq;
                inner.push(ch);
                continue;
            }
            if ch == ']' && !inq {
                break;
            }
            if ch == '[' && !inq {
                return Err(()); // verschachtelte Filter gibt es in SCIM nicht
            }
            inner.push(ch);
        }
        sub = Some(Box::new(parse_sub(&inner)?));
        if p.peek() == Some('.') {
            p.i += 1;
            let l = p.word("");
            if l.is_empty() {
                return Err(());
            }
            leaf = Some(l);
        }
    }
    // `emails.value` / `name.givenName`: am ersten Punkt trennen (wenn kein Blatt aus `…].blatt` da ist).
    // URN-Pfade (`urn:…:2.0:User:department`) enthalten Punkte im Präfix – sie nicht trennen,
    // `norm_attr` nimmt dort das letzte Segment als Attribut.
    let (attr, leaf) = match (base.split_once('.'), &leaf) {
        (Some((a, l)), None) if !base.to_lowercase().starts_with("urn:") => {
            if l.is_empty() {
                return Err(());
            }
            (a.to_string(), Some(l.to_string()))
        }
        _ => (base.clone(), leaf),
    };
    Ok((norm_attr(&attr), leaf.map(|l| l.to_lowercase()), sub))
}

fn parse_sub(s: &str) -> Result<Cond, ()> {
    if s.len() > 4096 {
        return Err(());
    }
    let mut p = P::new(s);
    let (attr, leaf, sub) = parse_attr_path(&mut p)?;
    if sub.is_some() {
        // Verschachtelter Sub-Filter (Tiefe > 1) gibt es in SCIM nicht – als Fehler, statt tief zu rekursieren.
        return Err(());
    }
    p.ws();
    let op = p.word("");
    if op.is_empty() {
        return Err(());
    }
    p.ws();
    let v = p.value()?;
    p.ws();
    if !p.eof() {
        return Err(());
    }
    Ok(Cond { attr, leaf, sub: None, op: op.to_lowercase(), value: v })
}

fn parse_term(p: &mut P) -> Result<Cond, ()> {
    let (attr, leaf, sub) = parse_attr_path(p)?;
    p.ws();
    let op = p.word("");
    if op.is_empty() {
        return Err(());
    }
    p.ws();
    if p.eof() {
        return Err(());
    }
    let v = p.value()?;
    Ok(Cond { attr, leaf, sub, op: op.to_lowercase(), value: v })
}

/// `filter`-Parameter parsen. Fehler → ungültiger Filter (400/invalidFilter).
/// Grenzen (M19): höchstens 4096 Bytes, höchstens 16 Terme, Verschachtelungstiefe (Sub-Filter) höchstens 2 –
/// ein riesiger Filter darf weder RAM noch eine Schleife über alle Nutzer füttern.
#[allow(clippy::result_unit_err)]
pub fn parse_filter(s: &str) -> Result<Vec<Cond>, ()> {
    if s.len() > 4096 {
        return Err(());
    }
    let mut p = P::new(s);
    let mut out = Vec::new();
    loop {
        p.ws();
        if p.eof() {
            return Err(());
        }
        if out.len() >= 16 {
            return Err(());
        }
        out.push(parse_term(&mut p)?);
        p.ws();
        if p.eof() {
            break;
        }
        let w = p.word("");
        if !w.eq_ignore_ascii_case("and") {
            return Err(());
        }
        p.ws();
        if p.eof() {
            return Err(());
        }
    }
    Ok(out)
}

/// `path` einer PATCH-Operation parsen. Fehler → ungültiger Pfad (400/invalidPath).
#[allow(clippy::result_unit_err)]
pub fn parse_path(s: &str) -> Result<PathExpr, ()> {
    if s.len() > 4096 {
        return Err(());
    }
    let mut p = P::new(s);
    let (attr, leaf, sub) = parse_attr_path(&mut p)?;
    p.ws();
    if !p.eof() {
        return Err(());
    }
    Ok(PathExpr { attr, leaf, sub })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_simple_and_and() {
        let c = parse_filter("userName eq \"a@b.de\"").expect("ok");
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].attr.as_str(), c[0].op.as_str(), c[0].value.as_str()), ("username", "eq", "a@b.de"));
        let c = parse_filter("externalId EQ \"x-1\" and id eq \"7\"").expect("ok");
        assert_eq!(c.len(), 2);
        assert_eq!(c[1].value, "7");
    }

    #[test]
    fn filter_rejects_or_and_broken_quotes() {
        assert!(parse_filter("userName eq \"a\" or userName eq \"b\"").is_err());
        assert!(parse_filter("userName eq \"a").is_err());
        assert!(parse_filter("").is_err());
        assert!(parse_filter("userName eq").is_err());
        assert!(parse_filter("userName eq \"a\" and").is_err());
    }

    #[test]
    fn path_forms() {
        let p = parse_path("emails[type eq \"work\"].value").expect("ok");
        assert_eq!(p.attr, "emails");
        assert_eq!(p.leaf.as_deref(), Some("value"));
        let sub = p.sub.expect("sub");
        assert_eq!((sub.attr.as_str(), sub.value.as_str()), ("type", "work"));
        let p = parse_path("members[value eq \"42\"]").expect("ok");
        assert_eq!(p.attr, "members");
        assert_eq!(p.sub.expect("sub").value, "42");
        let p = parse_path("urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department").expect("ok");
        assert_eq!(p.attr, "department");
        let p = parse_path("urn:ietf:params:scim:schemas:core:2.0:User:emails[type eq \"work\"].value").expect("ok");
        assert_eq!((p.attr.as_str(), p.leaf.as_deref()), ("emails", Some("value")));
        let p = parse_path("name.givenName").expect("ok");
        assert_eq!((p.attr.as_str(), p.leaf.as_deref()), ("name", Some("givenname")));
        assert!(parse_path("").is_err());
        assert!(parse_path("emails[broken").is_err());
    }
}
