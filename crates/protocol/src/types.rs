use crate::{
    maps::{MapEntry, ModuleSummary},
    scan::ScanCompare,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub const DEFAULT_STATE_DIR: &str = "/data/adb/aimcpdump";
pub const DEFAULT_SOCKET_PATH: &str = "/data/adb/aimcpdump/agent.sock";
pub const DEFAULT_DUMP_DIR: &str = "/data/adb/aimcpdump/dumps";
pub const MAX_READ_BYTES: usize = 64 * 1024;
pub const MAX_WRITE_BYTES: usize = 16 * 1024;
pub const MAX_PULL_CHUNK_BYTES: usize = 256 * 1024;
pub const MAX_AOB_MATCHES: usize = 512;
pub const MAX_SCAN_HITS: usize = 1000;
pub const MAX_BATCH_VALUES: usize = 256;
pub const MAX_CHAIN_DEPTH: usize = 64;

/// Parses a hex address string (with or without `0x` prefix).
pub fn parse_hex_addr(s: &str) -> Result<u64> {
    let trimmed = s.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    ensure!(!hex.is_empty(), "address must not be empty");
    u64::from_str_radix(hex, 16).map_err(|_| anyhow::anyhow!("invalid hex address: '{trimmed}'"))
}

pub fn format_hex_addr(addr: u64) -> String {
    format!("0x{addr:x}")
}

/// Encodes bytes as uppercase hex separated by single spaces (e.g. `"7F 45 4C 46"`).
pub fn format_hex_spaced(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02X}");
    }
    out
}

/// Decodes hex bytes allowing optional whitespace and `0x` prefixes.
pub fn parse_hex_bytes(input: &str) -> Result<Vec<u8>> {
    let cleaned: String = input
        .replace("0x", "")
        .replace("0X", "")
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    ensure!(!cleaned.is_empty(), "hex byte string must not be empty");
    ensure!(
        cleaned.len() % 2 == 0,
        "hex byte string must have even length"
    );
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for i in (0..cleaned.len()).step_by(2) {
        let byte = u8::from_str_radix(&cleaned[i..i + 2], 16)
            .map_err(|_| anyhow::anyhow!("invalid hex byte at offset {i}"))?;
        out.push(byte);
    }
    Ok(out)
}

/// Produces a printable ASCII preview (non-printable bytes replaced by `.`).
pub fn format_ascii_preview(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ValueKind {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
    Ptr,
    Utf8,
    Utf16,
    FVector3f,
    FVector3d,
}

impl ValueKind {
    /// Fixed byte width for value scans; `None` for kinds that cannot be scanned.
    pub fn scan_size(self) -> Option<usize> {
        match self {
            Self::I8 | Self::U8 => Some(1),
            Self::I16 | Self::U16 => Some(2),
            Self::I32 | Self::U32 | Self::F32 => Some(4),
            Self::I64 | Self::U64 | Self::F64 | Self::Ptr => Some(8),
            _ => None,
        }
    }

    pub fn byte_size(self, max_len: usize) -> usize {
        match self {
            Self::I8 | Self::U8 => 1,
            Self::I16 | Self::U16 => 2,
            Self::I32 | Self::U32 | Self::F32 => 4,
            Self::I64 | Self::U64 | Self::F64 | Self::Ptr => 8,
            Self::FVector3f => 12,
            Self::FVector3d => 24,
            Self::Utf8 | Self::Utf16 => max_len.clamp(1, 4096),
        }
    }

    pub fn decode(self, bytes: &[u8]) -> Result<serde_json::Value> {
        use serde_json::json;
        match self {
            Self::I8 => Ok(json!(i8::from_le_bytes(slice::<1>(bytes)?))),
            Self::U8 => Ok(json!(
                bytes
                    .first()
                    .copied()
                    .ok_or_else(|| anyhow::anyhow!("short read"))?
            )),
            Self::I16 => Ok(json!(i16::from_le_bytes(slice::<2>(bytes)?))),
            Self::U16 => Ok(json!(u16::from_le_bytes(slice::<2>(bytes)?))),
            Self::I32 => Ok(json!(i32::from_le_bytes(slice::<4>(bytes)?))),
            Self::U32 => Ok(json!(u32::from_le_bytes(slice::<4>(bytes)?))),
            Self::I64 => Ok(json!(i64::from_le_bytes(slice::<8>(bytes)?))),
            Self::U64 => Ok(json!(u64::from_le_bytes(slice::<8>(bytes)?))),
            Self::F32 => Ok(json!(f32::from_le_bytes(slice::<4>(bytes)?))),
            Self::F64 => Ok(json!(f64::from_le_bytes(slice::<8>(bytes)?))),
            Self::Ptr => Ok(json!(format_hex_addr(u64::from_le_bytes(slice::<8>(
                bytes
            )?)))),
            Self::FVector3f => {
                let x = f32::from_le_bytes(slice::<4>(&bytes[0..])?);
                let y = f32::from_le_bytes(slice::<4>(&bytes[4..])?);
                let z = f32::from_le_bytes(slice::<4>(&bytes[8..])?);
                Ok(json!({ "x": x, "y": y, "z": z }))
            }
            Self::FVector3d => {
                let x = f64::from_le_bytes(slice::<8>(&bytes[0..])?);
                let y = f64::from_le_bytes(slice::<8>(&bytes[8..])?);
                let z = f64::from_le_bytes(slice::<8>(&bytes[16..])?);
                Ok(json!({ "x": x, "y": y, "z": z }))
            }
            Self::Utf8 => {
                let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                Ok(json!(String::from_utf8_lossy(&bytes[..end]).into_owned()))
            }
            Self::Utf16 => {
                let mut units = Vec::with_capacity(bytes.len() / 2);
                for chunk in bytes.chunks_exact(2) {
                    let u = u16::from_le_bytes([chunk[0], chunk[1]]);
                    if u == 0 {
                        break;
                    }
                    units.push(u);
                }
                Ok(json!(String::from_utf16_lossy(&units)))
            }
        }
    }
}

impl std::fmt::Display for ValueKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::I8 => "i8",
            Self::U8 => "u8",
            Self::I16 => "i16",
            Self::U16 => "u16",
            Self::I32 => "i32",
            Self::U32 => "u32",
            Self::I64 => "i64",
            Self::U64 => "u64",
            Self::F32 => "f32",
            Self::F64 => "f64",
            Self::Ptr => "ptr",
            Self::Utf8 => "utf8",
            Self::Utf16 => "utf16",
            Self::FVector3f => "fvector3f",
            Self::FVector3d => "fvector3d",
        })
    }
}

fn slice<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    ensure!(
        bytes.len() >= N,
        "insufficient bytes: need {N}, got {}",
        bytes.len()
    );
    let mut arr = [0u8; N];
    arr.copy_from_slice(&bytes[..N]);
    Ok(arr)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub cmdline: String,
    pub uid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KsuStatus {
    pub available: bool,
    pub version: Option<u32>,
    pub uapi_version: Option<u32>,
    pub no_new_privs_probe: Option<bool>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentStatus {
    pub version: String,
    pub arch: String,
    pub os: String,
    pub uid: u32,
    pub priv_sep_active: bool,
    pub ksu: KsuStatus,
    pub active_pid: Option<u32>,
    pub active_name: Option<String>,
    pub dump_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AobHit {
    pub address: String,
    pub module: String,
    pub offset: String,
    pub perms: String,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DumpSegmentMeta {
    pub start: String,
    pub end: String,
    pub file_offset: String,
    pub size: u64,
    pub perms: String,
    pub readable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DumpMetadata {
    pub pid: u32,
    pub process_name: String,
    pub label: String,
    pub base_address: String,
    pub end_address: String,
    pub total_size: u64,
    pub device_path: String,
    pub unreadable_regions: usize,
    pub segments: Vec<DumpSegmentMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanHit {
    pub address: String,
    pub module: String,
    pub perms: String,
    pub value: serde_json::Value,
    pub raw_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchValue {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One pointer read on a chain: where it was read and the pointer value found there.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainStep {
    pub address: String,
    pub pointer: String,
}

/// A pointer-chain offset, given either as a JSON integer or as text (`"0x10"`, `"-8"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ChainOffset {
    Int(i64),
    Text(String),
}

impl ChainOffset {
    pub fn parse(&self) -> Result<i64> {
        match self {
            Self::Int(v) => Ok(*v),
            Self::Text(s) => parse_offset(s),
        }
    }
}

pub fn parse_offset(s: &str) -> Result<i64> {
    let trimmed = s.trim();
    let (negative, rest) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    ensure!(!rest.is_empty(), "offset must not be empty");
    let magnitude: u64 = match rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16)
            .map_err(|_| anyhow::anyhow!("invalid hex offset '{trimmed}'"))?,
        None => rest
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid offset '{trimmed}'"))?,
    };
    ensure!(
        magnitude <= i64::MAX as u64,
        "offset {trimmed} is out of range"
    );
    Ok(if negative {
        -(magnitude as i64)
    } else {
        magnitude as i64
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DumpEntry {
    pub name: String,
    pub size: u64,
    pub modified_epoch: u64,
    pub metadata: Option<DumpMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RpcRequest {
    Ping,
    Auth {
        token: String,
    },
    Status,
    Stop,
    ListProcesses {
        filter: Option<String>,
        #[serde(default)]
        package: Option<String>,
        #[serde(default)]
        uid: Option<u32>,
        limit: Option<usize>,
    },
    SelectProcess {
        pid: Option<u32>,
        name: Option<String>,
    },
    ListMaps {
        pid: Option<u32>,
        filter: Option<String>,
        perms: Option<String>,
        offset: Option<usize>,
        limit: Option<usize>,
        summarize: Option<bool>,
    },
    ReadMemory {
        pid: Option<u32>,
        address: String,
        size: usize,
    },
    ReadValue {
        pid: Option<u32>,
        address: String,
        kind: ValueKind,
        max_len: Option<usize>,
    },
    ReadValues {
        pid: Option<u32>,
        addresses: Vec<String>,
        kind: ValueKind,
        max_len: Option<usize>,
    },
    ReadPointerChain {
        pid: Option<u32>,
        base: Option<String>,
        module: Option<String>,
        module_offset: Option<ChainOffset>,
        offsets: Vec<ChainOffset>,
        kind: ValueKind,
        max_len: Option<usize>,
    },
    WriteMemory {
        pid: Option<u32>,
        address: String,
        data_hex: String,
    },
    ScanAob {
        pid: Option<u32>,
        pattern: String,
        module: Option<String>,
        perms: Option<String>,
        start: Option<String>,
        end: Option<String>,
        limit: Option<usize>,
    },
    ScanValue {
        pid: Option<u32>,
        kind: Option<ValueKind>,
        compare: ScanCompare,
        value: Option<String>,
        value2: Option<String>,
        module: Option<String>,
        perms: Option<String>,
        start: Option<String>,
        end: Option<String>,
        session: Option<String>,
        aligned: Option<bool>,
        limit: Option<usize>,
    },
    DumpModule {
        pid: Option<u32>,
        module: Option<String>,
        start: Option<String>,
        end: Option<String>,
        output_name: Option<String>,
    },
    ReadDumpChunk {
        device_path: String,
        offset: u64,
        size: usize,
    },
    ListDumps,
    DeleteDump {
        name: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RpcPayload {
    Pong,
    AuthOk,
    Status(AgentStatus),
    Ack {
        message: String,
    },
    Processes {
        processes: Vec<ProcessInfo>,
        total: usize,
    },
    Selected {
        process: ProcessInfo,
        module_count: usize,
    },
    Maps {
        pid: u32,
        total: usize,
        offset: usize,
        entries: Vec<MapEntry>,
        modules: Option<Vec<ModuleSummary>>,
    },
    Memory {
        pid: u32,
        address: String,
        bytes_read: usize,
        hex: String,
        ascii: String,
        data_b64: String,
    },
    Value {
        pid: u32,
        address: String,
        value_kind: ValueKind,
        value: serde_json::Value,
        raw_hex: String,
    },
    Values {
        pid: u32,
        value_kind: ValueKind,
        values: Vec<BatchValue>,
    },
    PointerChain {
        pid: u32,
        base: String,
        base_module: Option<String>,
        steps: Vec<ChainStep>,
        address: String,
        value_kind: ValueKind,
        value: serde_json::Value,
        raw_hex: String,
    },
    WriteResult {
        pid: u32,
        address: String,
        bytes_written: usize,
    },
    ScanValues {
        pid: u32,
        session: String,
        value_kind: ValueKind,
        compare: ScanCompare,
        scanned_bytes: u64,
        total: usize,
        hits: Vec<ScanHit>,
        truncated: bool,
        capped: bool,
    },
    ScanHits {
        pid: u32,
        pattern: String,
        scanned_bytes: u64,
        hits: Vec<AobHit>,
        truncated: bool,
    },
    DumpResult(DumpMetadata),
    DumpChunk {
        offset: u64,
        bytes_read: usize,
        total_size: u64,
        eof: bool,
        data_b64: String,
    },
    Dumps {
        dump_dir: String,
        dumps: Vec<DumpEntry>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RpcResponse {
    Ok { payload: RpcPayload },
    Err { message: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_helpers_work() {
        assert_eq!(parse_hex_addr("0x7f1234abcd").unwrap(), 0x7f1234abcd);
        assert_eq!(parse_hex_addr("7F1234").unwrap(), 0x7f1234);
        assert_eq!(
            parse_hex_bytes("0x7f 45 4c 46").unwrap(),
            vec![0x7f, 0x45, 0x4c, 0x46]
        );
        assert_eq!(format_hex_spaced(&[0x7f, 0x45, 0x0a]), "7F 45 0A");
        assert_eq!(
            format_ascii_preview(&[0x7f, b'E', b'L', b'F', 0x00]),
            ".ELF."
        );
    }

    #[test]
    fn parses_chain_offsets() {
        assert_eq!(parse_offset("0x10").unwrap(), 16);
        assert_eq!(parse_offset("-0x8").unwrap(), -8);
        assert_eq!(parse_offset("32").unwrap(), 32);
        assert_eq!(parse_offset("+4").unwrap(), 4);
        assert!(parse_offset("").is_err());
        assert!(parse_offset("xyz").is_err());
        assert!(parse_offset("0x").is_err());

        let from_json: ChainOffset = serde_json::from_value(serde_json::json!(-24)).unwrap();
        assert_eq!(from_json.parse().unwrap(), -24);
        let from_text: ChainOffset = serde_json::from_value(serde_json::json!("0x18")).unwrap();
        assert_eq!(from_text.parse().unwrap(), 24);
        assert!(serde_json::from_value::<ChainOffset>(serde_json::json!(1.5)).is_err());
    }

    #[test]
    fn value_decode_handles_scalars_and_vectors() {
        assert_eq!(
            ValueKind::U32.decode(&0x12345678u32.to_le_bytes()).unwrap(),
            serde_json::json!(0x12345678u32)
        );
        assert_eq!(
            ValueKind::Ptr
                .decode(&0x70a0001000u64.to_le_bytes())
                .unwrap(),
            serde_json::json!("0x70a0001000")
        );
        assert_eq!(
            ValueKind::Utf8.decode(b"hello\0garbage").unwrap(),
            serde_json::json!("hello")
        );
        let mut vec_bytes = Vec::new();
        for f in [1.0f32, 2.5f32, -3.0f32] {
            vec_bytes.extend_from_slice(&f.to_le_bytes());
        }
        assert_eq!(
            ValueKind::FVector3f.decode(&vec_bytes).unwrap(),
            serde_json::json!({ "x": 1.0, "y": 2.5, "z": -3.0 })
        );
    }
}
