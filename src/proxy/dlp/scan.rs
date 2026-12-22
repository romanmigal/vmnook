//! Detectors operate on decoded text. Replacements only refer to original UTF-8 boundaries.
use super::{Denial, Profile};
use regex::Regex;
use std::collections::BTreeMap;

pub(super) struct Rules {
    deny: Vec<(&'static str, Regex)>,
    credential_key: Regex,
    identifier: Regex,
    email: Regex,
    phone: Regex,
}

const MAX_HITS: usize = 256;

// Match the same key names in assignments and decoded JSON. A secret may
// have an environment prefix such as DB_ or PROVIDER_.
const CREDENTIAL_KEY: &str = concat!(
    r"(?i)(?:\b|_)(?:(?:api|private|secret)[_ -]*key|",
    r"(?:(?:api|auth|access|refresh|bot)[_ -]*)?token|",
    r"(?:client[_ -]*)?secret|pass[_ -]*(?:word|wd)|authorization|",
    r"\x{43f}\x{430}\x{440}\x{43e}\x{43b}\x{44c}|\x{442}\x{43e}\x{43a}\x{435}\x{43d})"
);

// Check unlabeled, compact identifiers. A label or an explicit document
// format is sufficient to block even if the check digit is wrong.
fn identifier_kind(s: &str) -> Option<&'static str> {
    let digits = s.as_bytes();
    let sum = |weights: &[u32]| {
        digits
            .iter()
            .zip(weights)
            .map(|(&n, &w)| u32::from(n - b'0') * w)
            .sum::<u32>()
    };
    let inn = |weights: &[u32]| sum(weights) % 11 % 10 == u32::from(digits[weights.len()] - b'0');
    match digits.len() {
        10 if inn(&[2, 4, 10, 3, 5, 9, 4, 6, 8]) => Some("inn_ru"),
        12 if inn(&[7, 2, 4, 10, 3, 5, 9, 4, 6, 8]) && inn(&[3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8]) => {
            Some("inn_ru")
        }
        11 if &digits[..9] > b"001001998".as_slice()
            && sum(&[9, 8, 7, 6, 5, 4, 3, 2, 1]) % 101 % 100
                == u32::from(digits[9] - b'0') * 10 + u32::from(digits[10] - b'0') =>
        {
            Some("snils_ru")
        }
        _ => None,
    }
}

#[derive(Default)]
pub(super) struct Changes {
    pub counts: BTreeMap<&'static str, usize>,
    hits: usize,
}

impl Rules {
    pub fn new(terms: &[String]) -> Result<Self, String> {
        let compile =
            |s: &str| Regex::new(s).map_err(|_| "invalid or oversized DLP pattern".to_owned());
        let assignment = format!(r#"{CREDENTIAL_KEY}["']?\s*[:=]\s*["']?[^\s"',;}}]+"#);
        let mut deny = Vec::new();
        for (code, pattern) in [
            (
                "credential",
                r"(?i)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|\b(?:sk-[a-z0-9_-]{16,}|gh[pousr]_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|AKIA[A-Z0-9]{16}|eyJ[a-z0-9_-]{9,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{8,})\b",
            ),
            (
                "credential",
                r"(?i)\b(?:bearer\s+[a-z0-9._~+/-]{8,}|[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]+@)",
            ),
            ("credential", assignment.as_str()),
            (
                "passport_ru",
                r"(?i)(?:\b\x{43f}\x{430}\x{441}\x{43f}\x{43e}\x{440}\x{442}\w*|\bpassport)[\s:№#-]{0,12}(?:\x{441}\x{435}\x{440}\x{438}\x{44f}[\s:№#-]{0,12})?[0-9]{2}\s?[0-9]{2}[\s:№#-]{0,12}(?:\x{43d}\x{43e}\x{43c}\x{435}\x{440}[\s:№#-]{0,12})?[0-9]{6}\b|\b[0-9]{2}\s[0-9]{2}\s[0-9]{6}\b|\b[0-9]{4} [0-9]{6}\b",
            ),
            (
                "inn_ru",
                r"(?i)\b(?:\x{438}\x{43d}\x{43d}|inn)[\s:№#=-]{0,12}(?:[0-9]{10}|[0-9]{12})\b",
            ),
            (
                "snils_ru",
                r"(?i)\b(?:\x{441}\x{43d}\x{438}\x{43b}\x{441}|snils)[\s:№#=-]{0,12}[0-9]{11}\b|\b[0-9]{3}-[0-9]{3}-[0-9]{3}[ -]?[0-9]{2}\b",
            ),
            ("payment_card", r"\b[0-9](?:[\s-]?[0-9]){12,18}\b"),
        ] {
            deny.push((code, compile(pattern)?));
        }
        if !terms.is_empty() {
            if terms.len() > 256 || terms.iter().any(|t| t.trim().is_empty() || t.len() > 128) {
                return Err("invalid DLP dictionary".into());
            }
            let terms: Vec<_> = terms.iter().map(|t| regex::escape(t)).collect();
            deny.push(("dictionary", compile(&format!("(?i){}", terms.join("|")))?));
        }
        Ok(Self {
            deny,
            credential_key: compile(&format!(r"{CREDENTIAL_KEY}\z"))?,
            identifier: compile(r"\b[0-9]{10,12}\b")?,
            email: compile(r"(?i)[\pL\pN._%+'-]+@[\pL\pN-]+(?:\.[\pL\pN-]+)+")?,
            phone: compile(
                &r"(?:\+7|\b[78])SEP\(?[0-9]{3}\)?SEP[0-9]{3}SEP[0-9]{2}SEP[0-9]{2}\b"
                    .replace("SEP", r"[\s.\x{2010}-\x{2015}\x{2212}-]?"),
            )?,
        })
    }

    pub(super) fn credential_key(&self, key: &str) -> bool {
        self.credential_key.is_match(key.trim())
            || (key.contains(['-', '_', ' '])
                && self
                    .credential_key
                    .is_match(&key.replace(['-', '_', ' '], "")))
    }

    pub fn inspect(
        &self,
        profile: &Profile,
        text: &str,
        source: &'static str,
        changes: &mut Changes,
    ) -> Result<Option<String>, Denial> {
        // Do not guess offsets when formatting controls or alternate digits can
        // change the meaning of an identifier. Keep the original text intact.
        let ambiguous = |c: char| {
            (!c.is_ascii() && c.is_numeric() && !matches!(c, '\u{b2}' | '\u{b3}'))
                || matches!(c, '\u{00ad}'|'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'
                  |'\u{2060}'..='\u{206f}'|'\u{feff}'|'\u{ff01}'..='\u{ff5e}')
                || (c.is_control() && !c.is_ascii_whitespace())
        };
        if text.chars().any(ambiguous) {
            return Err(Denial::block("ambiguous_text", source));
        }
        let normalized;
        let plain = if text.chars().any(|c| c.is_whitespace() && !c.is_ascii()) {
            normalized = text.replace(|c: char| !c.is_ascii() && c.is_whitespace(), " ");
            &normalized
        } else {
            text
        };
        for (code, re) in &self.deny {
            if re.is_match(plain) || (text != plain && re.is_match(text)) {
                return Err(Denial::block(code, source));
            }
        }
        for found in self.identifier.find_iter(text) {
            if let Some(kind) = identifier_kind(found.as_str()) {
                return Err(Denial::block(kind, source));
            }
        }
        let mut spans = Vec::new();
        for (rule, re, replacement) in [
            ("email", &self.email, "[EMAIL]"),
            ("phone_ru", &self.phone, "[PHONE]"),
        ] {
            for found in re.find_iter(text) {
                if !profile.can_mask(rule, source) {
                    return Err(Denial::block(rule, source));
                }
                if changes.hits >= MAX_HITS {
                    return Err(Denial::block("too_many_matches", source));
                }
                changes.hits += 1;
                *changes.counts.entry(rule).or_default() += 1;
                spans.push((found.start(), found.end(), replacement));
            }
        }
        if spans.is_empty() {
            return Ok(None);
        }
        spans.sort_unstable();
        let mut clean = String::with_capacity(text.len());
        let mut pos = 0;
        for (start, end, marker) in spans {
            if start < pos {
                return Err(Denial::block("overlap", source));
            }
            clean.push_str(&text[pos..start]);
            clean.push_str(marker);
            pos = end;
        }
        clean.push_str(&text[pos..]);
        Ok(Some(clean))
    }
}
