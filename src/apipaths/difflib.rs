//! Minimaler Nachbau von Pythons `difflib.get_close_matches` (SequenceMatcher ohne Junk, Strings < 200 Zeichen):
//! `ratio = 2·M / T` mit M = Summe der rekursiv längsten gemeinsamen Blöcke (früheste Position bei Gleichstand).

#[allow(clippy::needless_range_loop)]
fn longest(a: &[char], b: &[char], alo: usize, ahi: usize, blo: usize, bhi: usize) -> (usize, usize, usize) {
    let (mut besti, mut bestj, mut bestk) = (alo, blo, 0usize);
    let mut prev = vec![0usize; b.len() + 1];
    for i in alo..ahi {
        let mut cur = vec![0usize; b.len() + 1];
        for j in blo..bhi {
            if a[i] == b[j] {
                let k = prev[j] + 1; // prev[j] = Länge, die an (i-1, j-1) endet (Index um 1 verschoben)
                cur[j + 1] = k;
                if k > bestk {
                    besti = i + 1 - k;
                    bestj = j + 1 - k;
                    bestk = k;
                }
            }
        }
        prev = cur;
    }
    (besti, bestj, bestk)
}

fn matched(a: &[char], b: &[char], alo: usize, ahi: usize, blo: usize, bhi: usize) -> usize {
    if alo >= ahi || blo >= bhi {
        return 0;
    }
    let (i, j, k) = longest(a, b, alo, ahi, blo, bhi);
    if k == 0 {
        return 0;
    }
    k + matched(a, b, alo, i, blo, j) + matched(a, b, i + k, ahi, j + k, bhi)
}

/// `SequenceMatcher(None, a, b).ratio()`
pub fn ratio(a: &str, b: &str) -> f64 {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let total = a.len() + b.len();
    if total == 0 {
        return 1.0;
    }
    2.0 * matched(&a, &b, 0, a.len(), 0, b.len()) as f64 / total as f64
}

/// `get_close_matches(word, possibilities, n=1, cutoff)`: bester Treffer; bei gleichem Wert der größere String
/// (Python: `nlargest` über `(score, x)`).
pub fn close_match<'a>(word: &str, possibilities: &[&'a str], cutoff: f64) -> Option<&'a str> {
    let mut best: Option<(f64, &'a str)> = None;
    for x in possibilities {
        let s = ratio(x, word); // seq1 = x, seq2 = word
        if s < cutoff {
            continue;
        }
        let better = match best {
            None => true,
            Some((bs, bx)) => s > bs || (s == bs && *x > bx),
        };
        if better {
            best = Some((s, x));
        }
    }
    best.map(|b| b.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratios_like_python() {
        // difflib.SequenceMatcher(None, "abcd", "bcde").ratio() == 0.75
        assert!((ratio("abcd", "bcde") - 0.75).abs() < 1e-9);
        assert_eq!(ratio("", ""), 1.0);
        assert_eq!(close_match("/v1/chat/completion", &["/v1/chat/completions", "/v1/models"], 0.75), Some("/v1/chat/completions"));
        assert_eq!(close_match("/v1/gibtsnicht", &["/v1/chat/completions", "/v1/models"], 0.75), None);
    }
}
