//! Exakte Dezimalzahlen (wie Python `decimal.Decimal` in openrouter.py / media.py): Wert = m / 10^s.
//! Nur was der Port braucht: Parsen (Python-Syntax), Multiplikation, Aufrunden (ROUND_CEILING) auf k Stellen.

/// Dezimalzahl mit i128-Mantisse. `s` = Anzahl Nachkommastellen.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Dec {
    pub m: i128,
    pub s: u32,
}

const MAX_SCALE: u32 = 36;

impl Dec {
    pub fn new(m: i128, s: u32) -> Dec {
        Dec { m, s }
    }

    /// Python `Decimal(str(x))` für Zahlen aus Strings/JSON: Vorzeichen, Ziffern, Punkt, Exponent (e/E).
    /// Ungültig, nicht endlich (inf/nan) oder zu groß → None.
    pub fn parse(src: &str) -> Option<Dec> {
        let t = src.trim();
        let (body, exp) = match t.find(['e', 'E']) {
            Some(i) => (&t[..i], t[i + 1..].parse::<i32>().ok()?),
            None => (t, 0),
        };
        let (neg, digits) = match body.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, body.strip_prefix('+').unwrap_or(body)),
        };
        let (ip, fp) = digits.split_once('.').unwrap_or((digits, ""));
        if ip.is_empty() && fp.is_empty() {
            return None;
        }
        if !ip.bytes().all(|b| b.is_ascii_digit()) || !fp.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let all = format!("{ip}{fp}");
        let mut m: i128 = if all.is_empty() { 0 } else { all.parse().ok()? };
        let mut s = fp.len() as i64 - exp as i64;
        if s < 0 {
            m = m.checked_mul(10i128.checked_pow((-s) as u32)?)?;
            s = 0;
        }
        if s > MAX_SCALE as i64 {
            return None;
        }
        Some(Dec { m: if neg { -m } else { m }, s: s as u32 })
    }

    /// Aus einem f64 wie Python `Decimal(str(x))` (kürzeste Darstellung).
    pub fn from_f64(x: f64) -> Option<Dec> {
        if !x.is_finite() {
            return None;
        }
        Dec::parse(&format!("{x}"))
    }

    pub fn is_pos(&self) -> bool {
        self.m > 0
    }

    pub fn is_zero(&self) -> bool {
        self.m == 0
    }

    /// Exaktes Produkt.
    pub fn times(self, o: Dec) -> Option<Dec> {
        let m = self.m.checked_mul(o.m)?;
        let s = self.s + o.s;
        if s > MAX_SCALE {
            return None;
        }
        Some(Dec { m, s })
    }

    /// Mit 10^k multiplizieren (k ≥ 0), exakt.
    pub fn scale_by_pow10(self, k: u32) -> Option<Dec> {
        self.times(Dec::new(10i128.checked_pow(k)?, 0))
    }

    /// `quantize(10^-places, ROUND_CEILING)` → als f64 (korrekt gerundet über die Dezimaldarstellung).
    pub fn ceil_to_f64(self, places: u32) -> f64 {
        let m = if self.s <= places {
            self.m * 10i128.pow(places - self.s)
        } else {
            let d = 10i128.pow(self.s - places);
            // ceil = floor + 1 bei Rest ≠ 0 (gilt für beide Vorzeichen).
            let q = self.m.div_euclid(d);
            if self.m.rem_euclid(d) != 0 { q + 1 } else { q }
        };
        // m / 10^places als String → f64 (korrekt gerundet, wie float(Decimal))
        format!("{m}e-{places}").parse::<f64>().unwrap_or(0.0)
    }
}

impl Dec {
    /// Wert als f64 (Python `float(Decimal)`, korrekt gerundet über die Dezimaldarstellung).
    pub fn to_f64(self) -> f64 {
        format!("{}e-{}", self.m, self.s).parse::<f64>().unwrap_or(0.0)
    }

    /// Durch 10^k teilen (exakt, nur Skala wächst). Python `Decimal / 100` für k = 2.
    pub fn div_pow10(self, k: u32) -> Option<Dec> {
        let s = self.s + k;
        if s > MAX_SCALE { None } else { Some(Dec { m: self.m, s }) }
    }

    /// Exakter Vergleich (Skalen angleichen). Überlauf → Gleichheit (nur bei absurden Werten).
    pub fn cmp_val(&self, o: &Dec) -> std::cmp::Ordering {
        let s = self.s.max(o.s);
        let a = self.m.checked_mul(10i128.checked_pow(s - self.s).unwrap_or(0));
        let b = o.m.checked_mul(10i128.checked_pow(s - o.s).unwrap_or(0));
        match (a, b) {
            (Some(a), Some(b)) => a.cmp(&b),
            _ => std::cmp::Ordering::Equal,
        }
    }

    /// Vergleich zweier Brüche a/b ? c/d (b, d ≠ 0), exakt. Vorzeichen von b·d wird berücksichtigt.
    pub fn ratio_cmp(a: Dec, b: Dec, c: Dec, d: Dec) -> Option<std::cmp::Ordering> {
        let lhs = a.times(d)?;
        let rhs = c.times(b)?;
        let sign = (b.m.signum() * d.m.signum()) as i32;
        let o = lhs.cmp_val(&rhs);
        Some(if sign < 0 { o.reverse() } else { o })
    }

    /// ceil(a/b) auf `places` Nachkommastellen (ROUND_CEILING), als Dec mit s = places. None bei Überlauf/b = 0.
    pub fn ceil_quot(a: Dec, b: Dec, places: u32) -> Option<Dec> {
        if b.m == 0 {
            return None;
        }
        // a/b = (am/bm) · 10^(bs−as); gesucht: ceil(a/b · 10^places)
        let k = b.s as i64 - a.s as i64 + places as i64;
        let (mut n, mut d) = if k >= 0 {
            (a.m.checked_mul(10i128.checked_pow(k as u32)?)?, b.m)
        } else {
            (a.m, b.m.checked_mul(10i128.checked_pow((-k) as u32)?)?)
        };
        if d < 0 {
            n = -n;
            d = -d;
        }
        let q = n.div_euclid(d);
        let q = if n.rem_euclid(d) != 0 { q + 1 } else { q };
        Some(Dec::new(q, places))
    }
}

/// Faktor 1 + Gebühr/100, exakt (Python `factor()` mit Decimal(str(fee))).
pub fn factor_of(fee_pct: f64) -> Dec {
    let fee = Dec::from_f64(fee_pct).unwrap_or(Dec::new(55, 1));
    // 1 + fee/100 = (100 + fee) / 100
    let hundred = Dec::new(100, 0);
    let sum_m = hundred.m * 10i128.pow(fee.s) + fee.m;
    Dec::new(sum_m, fee.s + 2)
}
