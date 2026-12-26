use anyhow::{Result, ensure};

/// Parsed Array-of-Bytes pattern where `None` denotes a wildcard byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AobPattern {
    pub bytes: Vec<Option<u8>>,
}

impl AobPattern {
    /// Parses space-separated hex tokens like `"7F 45 4C 46 ?? ?? 01"` or `"7F454C46??01"`.
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        ensure!(!trimmed.is_empty(), "AOB pattern must not be empty");

        let mut bytes = Vec::new();
        if trimmed.contains(|c: char| c.is_ascii_whitespace()) {
            for token in trimmed.split_ascii_whitespace() {
                if token == "?" || token == "??" || token == "**" {
                    bytes.push(None);
                } else {
                    ensure!(token.len() == 2, "invalid AOB token: '{token}'");
                    let val = u8::from_str_radix(token, 16)
                        .map_err(|_| anyhow::anyhow!("invalid hex byte in AOB token: '{token}'"))?;
                    bytes.push(Some(val));
                }
            }
        } else {
            ensure!(trimmed.len() % 2 == 0, "compact AOB pattern must have even length");
            let chars: Vec<char> = trimmed.chars().collect();
            for pair in chars.chunks_exact(2) {
                if pair[0] == '?' && pair[1] == '?' {
                    bytes.push(None);
                } else {
                    let s: String = pair.iter().collect();
                    let val = u8::from_str_radix(&s, 16)
                        .map_err(|_| anyhow::anyhow!("invalid hex byte in AOB pattern: '{s}'"))?;
                    bytes.push(Some(val));
                }
            }
        }

        ensure!(!bytes.is_empty(), "AOB pattern must contain at least one byte");
        ensure!(
            bytes.len() <= 1024,
            "AOB pattern too long ({} bytes, max 1024)",
            bytes.len()
        );
        Ok(Self { bytes })
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    #[inline]
    pub fn matches_slice(&self, window: &[u8]) -> bool {
        window.len() == self.bytes.len()
            && self
                .bytes
                .iter()
                .zip(window.iter())
                .all(|(pat, &b)| match pat {
                    Some(expected) => b == *expected,
                    None => true,
                })
    }

    pub fn format(&self) -> String {
        self.bytes
            .iter()
            .map(|b| match b {
                Some(v) => format!("{v:02X}"),
                None => "??".to_owned(),
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Finds up to `limit` matching byte offsets in `haystack`.
pub fn find_matches(haystack: &[u8], pattern: &AobPattern, limit: usize) -> Vec<usize> {
    if limit == 0 || pattern.is_empty() || haystack.len() < pattern.len() {
        return Vec::new();
    }
    let pat_len = pattern.len();
    let end = haystack.len() - pat_len;
    let mut hits = Vec::new();

    // Anchor on the first concrete byte for a fast skip scan.
    let anchor = pattern
        .bytes
        .iter()
        .enumerate()
        .find_map(|(i, b)| b.map(|v| (i, v)));

    let mut i = 0usize;
    while i <= end && hits.len() < limit {
        if let Some((offset, val)) = anchor {
            if haystack[i + offset] != val {
                i += 1;
                continue;
            }
        }
        if pattern.matches_slice(&haystack[i..i + pat_len]) {
            hits.push(i);
        }
        i += 1;
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_spaced_and_compact_patterns() {
        let p1 = AobPattern::parse("7f 45 ?? 46 ? 01").unwrap();
        let p2 = AobPattern::parse("7F45??46??01").unwrap();
        assert_eq!(p1, p2);
        assert_eq!(p1.format(), "7F 45 ?? 46 ?? 01");
    }

    #[test]
    fn finds_wildcard_matches() {
        let pat = AobPattern::parse("DE AD ?? EF").unwrap();
        let data = [0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0xDE, 0xAD, 0x00, 0xEF];
        assert_eq!(find_matches(&data, &pat, 10), vec![1, 6]);
        assert_eq!(find_matches(&data, &pat, 1), vec![1]);
    }
}
