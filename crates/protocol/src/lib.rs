pub mod base64;
pub mod discovery;
pub mod maps;
pub mod pattern;
pub mod scan;
pub mod types;
pub mod wire;

pub use discovery::{
    AgentConfig, DEFAULT_CONFIG_PATH, DEFAULT_DISCOVERY_PORT, DEFAULT_LAN_PORT, DISCOVERY_MAGIC,
    DISCOVERY_PROTOCOL_VERSION, DiscoveryBeacon, DiscoveryProbe, expand_subnet_hosts,
    ipv4_broadcast,
};
pub use maps::{MapEntry, ModuleSummary, parse_maps, resolve_base_address, summarize_modules};
pub use pattern::{AobPattern, find_matches};
pub use scan::{MAX_SCAN_CANDIDATES, ScanCompare, parse_scan_operand, scan_match};
pub use types::*;
pub use wire::{MAX_FRAME_BYTES, read_frame, write_frame};
