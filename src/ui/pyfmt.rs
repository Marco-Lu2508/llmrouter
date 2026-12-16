//! Python-kompatible Zahlenformatierung (f-Strings, `%`-Format, repr) – Rundung wie CPython (exakter Dezimalwert, half-even).
use minijinja::Value;
use minijinja::value::ValueKind;

pub fn fixed(v: f64, digits: usize) -> String {
    if v.is_nan() {
        return "nan".into();
    }
    if v.is_infinite() {
        return if v > 0.0 { "inf".into() } else { "-inf".into() };
    }
    format!("{:.*}", digits, v)
}

/// Tausendertrenner „,“ im ganzzahligen Teil (f"{v:,.2f}").
pub fn commas_str(s: &str) -> String {
    let (sign, rest) = match s.strip_prefix('-') {
        Some(r) => ("-", r),
        None => ("", s),
    };
    let (int, frac) = match rest.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (rest, None),
    };
    if !int.chars().all(|c| c.is_ascii_digit()) {
        return s.to_string();
    }
    let mut out = String::new();
    for (i, c) in int.chars().enumerate() {
        if i > 0 && (int.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    match frac {
        Some(f) => format!("{sign}{out}.{f}"),
        None => format!("{sign}{out}"),
    }
}

/// f"{v:,.{digits}f}"
pub fn commas(v: f64, digits: usize) -> String {
    commas_str(&fixed(v, digits))
}

pub fn rstrip_zeros(s: &str) -> String {
    s.trim_end_matches('0').to_string()
}

/// `.rstrip("0").rstrip(".")`
pub fn trim_num(s: &str) -> String {
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// Python `round(v, nd)` (float).
pub fn round_py(v: f64, nd: usize) -> f64 {
    if !v.is_finite() {
        return v;
    }
    format!("{:.*}", nd, v).parse().unwrap_or(v)
}

/// `%g` / f"{v:g}" (6 signifikante Stellen).
pub fn g(v: f64) -> String {
    gp(v, 6)
}

pub fn gp(v: f64, prec: usize) -> String {
    if v.is_nan() {
        return "nan".into();
    }
    if v.is_infinite() {
        return if v > 0.0 { "inf".into() } else { "-inf".into() };
    }
    if v == 0.0 {
        return if v.is_sign_negative() { "-0".into() } else { "0".into() };
    }
    let p = prec.max(1);
    let sci = format!("{:.*e}", p - 1, v);
    let (mant, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let x: i32 = exp.parse().unwrap_or(0);
    if x < -4 || x >= p as i32 {
        let m = if mant.contains('.') { trim_num(mant) } else { mant.to_string() };
        format!("{m}e{}{:02}", if x < 0 { '-' } else { '+' }, x.abs())
    } else {
        let dec = (p as i32 - 1 - x).max(0) as usize;
        let f = format!("{:.*}", dec, v);
        if f.contains('.') { trim_num(&f) } else { f }
    }
}

/// `repr(float)`
pub fn repr_float(v: f64) -> String {
    if v.is_nan() {
        return "nan".into();
    }
    if v.is_infinite() {
        return if v > 0.0 { "inf".into() } else { "-inf".into() };
    }
    if v == 0.0 {
        return if v.is_sign_negative() { "-0.0".into() } else { "0.0".into() };
    }
    let sign = if v < 0.0 { "-" } else { "" };
    let s = format!("{:e}", v.abs());
    let (mant, exp) = s.split_once('e').unwrap_or((&s, "0"));
    let x: i32 = exp.parse().unwrap_or(0);
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    if (-4..16).contains(&x) {
        if x >= 0 {
            let xi = x as usize;
            let int: String = if digits.len() > xi + 1 { digits[..xi + 1].to_string() } else { format!("{digits}{}", "0".repeat(xi + 1 - digits.len())) };
            let frac = if digits.len() > xi + 1 { digits[xi + 1..].to_string() } else { "0".to_string() };
            format!("{sign}{int}.{frac}")
        } else {
            format!("{sign}0.{}{digits}", "0".repeat((-x - 1) as usize))
        }
    } else {
        let m = if digits.len() > 1 { format!("{}.{}", &digits[..1], &digits[1..]) } else { digits.clone() };
        format!("{sign}{m}e{}{:02}", if x < 0 { '-' } else { '+' }, x.abs())
    }
}

/// `float(v or 0)` für Template-Werte.
pub fn num(v: &Value) -> f64 {
    match v.kind() {
        ValueKind::Number => {
            if v.is_integer() { v.as_i64().map(|i| i as f64).unwrap_or(0.0) } else { f64::try_from(v.clone()).unwrap_or(0.0) }
        }
        ValueKind::Bool => {
            if v.is_true() { 1.0 } else { 0.0 }
        }
        ValueKind::String => v.as_str().and_then(|s| s.trim().parse().ok()).unwrap_or(0.0),
        _ => 0.0,
    }
}

/// `int(v or 0)` (schneidet Nachkommastellen ab).
pub fn int_of(v: &Value) -> i64 {
    match v.kind() {
        ValueKind::Number if v.is_integer() => v.as_i64().unwrap_or(0),
        ValueKind::String => v.as_str().and_then(|s| s.trim().parse::<i64>().ok().or_else(|| s.trim().parse::<f64>().ok().map(|f| f as i64))).unwrap_or(0),
        _ => num(v) as i64,
    }
}

/// `v is None` bzw. undefined
pub fn is_nullish(v: &Value) -> bool {
    v.is_none() || v.is_undefined()
}

/// printf-Stil wie Pythons `fmt % args` (d, i, f, F, g, s, %) mit Flags `0 - + space`, Breite, Präzision.
pub fn printf(fmt: &str, args: &[Value]) -> Result<String, String> {
    let mut out = String::new();
    let mut it = fmt.chars().peekable();
    let mut ai = 0usize;
    while let Some(c) = it.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let (mut zero, mut left, mut plus, mut space) = (false, false, false, false);
        while let Some(&f) = it.peek() {
            match f {
                '0' => zero = true,
                '-' => left = true,
                '+' => plus = true,
                ' ' => space = true,
                '#' => {}
                _ => break,
            }
            it.next();
        }
        let mut width = String::new();
        while let Some(&d) = it.peek() {
            if d.is_ascii_digit() { width.push(d); it.next(); } else { break; }
        }
        let mut prec: Option<usize> = None;
        if it.peek() == Some(&'.') {
            it.next();
            let mut p = String::new();
            while let Some(&d) = it.peek() {
                if d.is_ascii_digit() { p.push(d); it.next(); } else { break; }
            }
            prec = Some(p.parse().unwrap_or(0));
        }
        let Some(conv) = it.next() else { return Err("unvollständiges Format".into()) };
        if conv == '%' {
            out.push('%');
            continue;
        }
        let arg = args.get(ai).ok_or("zu wenige Argumente für Format")?;
        ai += 1;
        let body = match conv {
            'd' | 'i' => int_of(arg).to_string(),
            'f' | 'F' => fixed(num(arg), prec.unwrap_or(6)),
            'g' | 'G' => gp(num(arg), prec.unwrap_or(6)),
            's' => {
                let s = arg.to_string();
                match prec { Some(p) => s.chars().take(p).collect(), None => s }
            }
            _ => return Err(format!("nicht unterstütztes Format %{conv}")),
        };
        let numeric = matches!(conv, 'd' | 'i' | 'f' | 'F' | 'g' | 'G');
        let body = if numeric && !body.starts_with('-') {
            if plus { format!("+{body}") } else if space { format!(" {body}") } else { body }
        } else {
            body
        };
        let w: usize = width.parse().unwrap_or(0);
        let len = body.chars().count();
        if len >= w {
            out.push_str(&body);
        } else if left {
            out.push_str(&body);
            out.push_str(&" ".repeat(w - len));
        } else if zero && numeric {
            let (sign, digits) = match body.chars().next() {
                Some(s @ ('-' | '+' | ' ')) => (s.to_string(), body[1..].to_string()),
                _ => (String::new(), body.clone()),
            };
            out.push_str(&sign);
            out.push_str(&"0".repeat(w - len));
            out.push_str(&digits);
        } else {
            out.push_str(&" ".repeat(w - len));
            out.push_str(&body);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn g_and_repr() {
        assert_eq!(g(0.5), "0.5");
        assert_eq!(g(1234567.0), "1.23457e+06");
        assert_eq!(g(0.00001234), "1.234e-05");
        assert_eq!(g(100000.0), "100000");
        assert_eq!(g(95.0), "95");
        assert_eq!(repr_float(3.0), "3.0");
        assert_eq!(repr_float(0.1), "0.1");
        assert_eq!(repr_float(1e16), "1e+16");
        assert_eq!(repr_float(0.00001), "1e-05");
        assert_eq!(repr_float(123456.789), "123456.789");
    }

    #[test]
    fn commas_and_round() {
        assert_eq!(commas(1234567.891, 2), "1,234,567.89");
        assert_eq!(commas(-1234.5, 0), "-1,234");
        assert_eq!(round_py(2.675, 2), 2.67);
        assert_eq!(fixed(2.5, 0), "2");
    }

    #[test]
    fn printf_basic() {
        let a = |v: f64| Value::from(v);
        assert_eq!(printf("%02d:%02d", &[Value::from(5), Value::from(7)]).unwrap(), "05:07");
        assert_eq!(printf("$%.2f", &[a(2.5678)]).unwrap(), "$2.57");
        assert_eq!(printf("%g", &[a(0.25)]).unwrap(), "0.25");
        assert_eq!(printf("%d", &[a(3.9)]).unwrap(), "3");
    }
}
