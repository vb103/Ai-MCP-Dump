use crate::types::ValueKind;
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};

/// Upper bound on addresses kept in a value-scan session.
pub const MAX_SCAN_CANDIDATES: usize = 200_000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanCompare {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Between,
    Changed,
    Unchanged,
}

impl ScanCompare {
    /// `changed` / `unchanged` compare against the value read by the previous scan.
    pub fn needs_target(self) -> bool {
        !matches!(self, Self::Changed | Self::Unchanged)
    }

    pub fn needs_target2(self) -> bool {
        matches!(self, Self::Between)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::Lt => "lt",
            Self::Le => "le",
            Self::Gt => "gt",
            Self::Ge => "ge",
            Self::Between => "between",
            Self::Changed => "changed",
            Self::Unchanged => "unchanged",
        }
    }
}

impl std::fmt::Display for ScanCompare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parses a scan operand (`"100"`, `"-3"`, `"1.5"`, `"0x1000"`) into the little-endian bytes
/// of `kind`. Hex is accepted for integer kinds.
pub fn parse_scan_operand(kind: ValueKind, text: &str) -> Result<Vec<u8>> {
    let trimmed = text.trim();
    ensure!(!trimmed.is_empty(), "scan value must not be empty");
    let size = kind
        .scan_size()
        .ok_or_else(|| anyhow!("{kind} values cannot be scanned"))?;

    if matches!(kind, ValueKind::F32 | ValueKind::F64) {
        let value: f64 = trimmed
            .parse()
            .map_err(|_| anyhow!("invalid {kind} value '{trimmed}'"))?;
        return Ok(match kind {
            ValueKind::F32 => {
                let narrowed = value as f32;
                ensure!(
                    narrowed.is_finite(),
                    "{kind} value {trimmed} is out of range"
                );
                narrowed.to_le_bytes().to_vec()
            }
            _ => {
                ensure!(value.is_finite(), "{kind} value {trimmed} is out of range");
                value.to_le_bytes().to_vec()
            }
        });
    }

    let (negative, rest) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    let magnitude: u128 = match rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        Some(hex) => {
            ensure!(!negative, "hex scan value '{trimmed}' must not be negative");
            u128::from_str_radix(hex, 16).map_err(|_| anyhow!("invalid hex value '{trimmed}'"))?
        }
        None => rest
            .parse()
            .map_err(|_| anyhow!("invalid {kind} value '{trimmed}'"))?,
    };
    let max = (1u128 << (size * 8)) - 1;
    ensure!(
        magnitude <= max,
        "value {trimmed} is out of range for {kind}"
    );

    if matches!(
        kind,
        ValueKind::I8 | ValueKind::I16 | ValueKind::I32 | ValueKind::I64
    ) {
        let limit = if negative { (max >> 1) + 1 } else { max >> 1 };
        ensure!(
            magnitude <= limit,
            "value {trimmed} is out of range for {kind}"
        );
        let signed = if negative {
            (magnitude as i128).wrapping_neg()
        } else {
            magnitude as i128
        };
        Ok(signed.to_le_bytes()[..size].to_vec())
    } else {
        ensure!(!negative, "{kind} value {trimmed} must not be negative");
        Ok((magnitude as u64).to_le_bytes()[..size].to_vec())
    }
}

/// Evaluates `compare` against the little-endian bytes of one candidate.
pub fn scan_match(
    kind: ValueKind,
    compare: ScanCompare,
    current: &[u8],
    target: &[u8],
    target2: &[u8],
) -> bool {
    let Some(size) = kind.scan_size() else {
        return false;
    };
    if current.len() < size || target.len() < size {
        return false;
    }
    if compare == ScanCompare::Between && target2.len() < size {
        return false;
    }
    let (current, target) = (&current[..size], &target[..size]);
    let target2 = &target2[..size.min(target2.len())];
    let Some(c) = decode_num(kind, current) else {
        return false;
    };
    let Some(a) = decode_num(kind, target) else {
        return false;
    };
    let Some(b) = decode_num(kind, target2) else {
        return false;
    };
    match (c, a, b) {
        (Num::Int(c), Num::Int(a), Num::Int(b)) => ordered(c, a, b, compare),
        (Num::Float(c), Num::Float(a), Num::Float(b)) => ordered(c, a, b, compare),
        _ => false,
    }
}

#[derive(Clone, Copy)]
enum Num {
    Int(i128),
    Float(f64),
}

/// Decodes up to 8 little-endian bytes in the signedness of `kind`.
fn decode_num(kind: ValueKind, bytes: &[u8]) -> Option<Num> {
    if bytes.len() > 8 {
        return None;
    }
    let mut word = [0u8; 8];
    word[..bytes.len()].copy_from_slice(bytes);
    let raw = u64::from_le_bytes(word);
    Some(match kind {
        ValueKind::I8 => Num::Int((raw as u8) as i8 as i128),
        ValueKind::U8 => Num::Int((raw as u8) as i128),
        ValueKind::I16 => Num::Int((raw as u16) as i16 as i128),
        ValueKind::U16 => Num::Int((raw as u16) as i128),
        ValueKind::I32 => Num::Int((raw as u32) as i32 as i128),
        ValueKind::U32 => Num::Int((raw as u32) as i128),
        ValueKind::I64 => Num::Int((raw as i64) as i128),
        ValueKind::U64 | ValueKind::Ptr => Num::Int(raw as i128),
        ValueKind::F32 => Num::Float(f32::from_bits(raw as u32) as f64),
        ValueKind::F64 => Num::Float(f64::from_bits(raw)),
        _ => return None,
    })
}

fn ordered<T: PartialOrd>(current: T, a: T, b: T, compare: ScanCompare) -> bool {
    match compare {
        ScanCompare::Eq => current == a,
        ScanCompare::Ne => current != a,
        ScanCompare::Lt => current < a,
        ScanCompare::Le => current <= a,
        ScanCompare::Gt => current > a,
        ScanCompare::Ge => current >= a,
        ScanCompare::Between => current >= a && current <= b,
        ScanCompare::Changed | ScanCompare::Unchanged => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_operands_per_kind() {
        assert_eq!(
            parse_scan_operand(ValueKind::U32, "100").unwrap(),
            100u32.to_le_bytes()
        );
        assert_eq!(
            parse_scan_operand(ValueKind::U32, "0x1000").unwrap(),
            0x1000u32.to_le_bytes()
        );
        assert_eq!(
            parse_scan_operand(ValueKind::I16, "-3").unwrap(),
            (-3i16).to_le_bytes()
        );
        assert_eq!(
            parse_scan_operand(ValueKind::U64, "0xFFFFFFFFFFFFFFFF").unwrap(),
            u64::MAX.to_le_bytes()
        );
        assert_eq!(
            parse_scan_operand(ValueKind::F32, "1.5").unwrap(),
            1.5f32.to_le_bytes()
        );
        assert_eq!(
            parse_scan_operand(ValueKind::F64, "-0.25").unwrap(),
            (-0.25f64).to_le_bytes()
        );

        assert_eq!(
            parse_scan_operand(ValueKind::I8, "-128").unwrap(),
            (-128i8).to_le_bytes()
        );
        assert_eq!(
            parse_scan_operand(ValueKind::I8, "127").unwrap(),
            127i8.to_le_bytes()
        );
        assert!(parse_scan_operand(ValueKind::U8, "300").is_err());
        assert!(parse_scan_operand(ValueKind::I8, "-129").is_err());
        assert!(parse_scan_operand(ValueKind::I8, "128").is_err());
        assert!(parse_scan_operand(ValueKind::U8, "-1").is_err());
        assert!(parse_scan_operand(ValueKind::F32, "1e40").is_err());
        assert!(parse_scan_operand(ValueKind::F64, "nan").is_err());
        assert!(parse_scan_operand(ValueKind::U32, "-1").is_err());
        assert!(parse_scan_operand(ValueKind::I32, "1.5").is_err());
        assert!(parse_scan_operand(ValueKind::F32, "abc").is_err());
        assert!(parse_scan_operand(ValueKind::Utf8, "x").is_err());
    }

    #[test]
    fn matches_signed_unsigned_and_float_ranges() {
        let neg_one = (-1i32).to_le_bytes();
        let big = 0xFFFF_FFFFu32.to_le_bytes();
        assert!(scan_match(
            ValueKind::I32,
            ScanCompare::Eq,
            &neg_one,
            &neg_one,
            &[]
        ));
        assert!(scan_match(
            ValueKind::I32,
            ScanCompare::Lt,
            &neg_one,
            &0i32.to_le_bytes(),
            &[]
        ));
        assert!(!scan_match(
            ValueKind::U32,
            ScanCompare::Lt,
            &big,
            &0u32.to_le_bytes(),
            &[]
        ));
        assert!(scan_match(
            ValueKind::U32,
            ScanCompare::Between,
            &big,
            &0u32.to_le_bytes(),
            &big
        ));
        assert!(!scan_match(
            ValueKind::U32,
            ScanCompare::Between,
            &big,
            &0u32.to_le_bytes(),
            &1u32.to_le_bytes()
        ));
        assert!(scan_match(
            ValueKind::I64,
            ScanCompare::Gt,
            &(-1i64).to_le_bytes(),
            &(-2i64).to_le_bytes(),
            &[]
        ));
        assert!(!scan_match(
            ValueKind::I64,
            ScanCompare::Gt,
            &(-3i64).to_le_bytes(),
            &(-2i64).to_le_bytes(),
            &[]
        ));
        assert!(!scan_match(
            ValueKind::I8,
            ScanCompare::Gt,
            &[0xFF],
            &[0x7F],
            &[]
        ));

        let f = 2.5f32.to_le_bytes();
        assert!(scan_match(ValueKind::F32, ScanCompare::Eq, &f, &f, &[]));
        assert!(scan_match(
            ValueKind::F32,
            ScanCompare::Ge,
            &f,
            &1.0f32.to_le_bytes(),
            &[]
        ));
        assert!(!scan_match(ValueKind::F32, ScanCompare::Lt, &f, &f, &[]));
        // Floats compare by value, so -0.0 and 0.0 match while NaN matches nothing.
        assert!(scan_match(
            ValueKind::F64,
            ScanCompare::Eq,
            &0.0f64.to_le_bytes(),
            &(-0.0f64).to_le_bytes(),
            &[]
        ));
        assert!(!scan_match(
            ValueKind::F64,
            ScanCompare::Eq,
            &f64::NAN.to_le_bytes(),
            &f64::NAN.to_le_bytes(),
            &[]
        ));
        assert!(scan_match(
            ValueKind::Ptr,
            ScanCompare::Eq,
            &0x70a0_0000_1000u64.to_le_bytes(),
            &0x70a0_0000_1000u64.to_le_bytes(),
            &[]
        ));
    }
}
