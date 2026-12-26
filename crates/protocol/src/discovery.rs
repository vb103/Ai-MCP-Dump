use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

pub const DEFAULT_LAN_PORT: u16 = 18790;
pub const DEFAULT_DISCOVERY_PORT: u16 = 18791;
pub const DISCOVERY_MAGIC: &str = "AIMCPDUMP_DISCOVER_V1";
pub const DISCOVERY_PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_CONFIG_PATH: &str = "/data/adb/aimcpdump/config.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    #[serde(default = "default_true")]
    pub lan_tcp: bool,
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,
    #[serde(default = "default_lan_port")]
    pub tcp_port: u16,
    #[serde(default = "default_true")]
    pub discovery: bool,
    #[serde(default = "default_discovery_port")]
    pub discovery_port: u16,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_bind_addr() -> String {
    "0.0.0.0".to_owned()
}

fn default_lan_port() -> u16 {
    DEFAULT_LAN_PORT
}

fn default_discovery_port() -> u16 {
    DEFAULT_DISCOVERY_PORT
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            lan_tcp: true,
            bind_addr: default_bind_addr(),
            tcp_port: DEFAULT_LAN_PORT,
            discovery: true,
            discovery_port: DEFAULT_DISCOVERY_PORT,
            device_name: None,
            token: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveryProbe {
    pub magic: String,
    pub version: u32,
}

impl DiscoveryProbe {
    pub fn new() -> Self {
        Self {
            magic: DISCOVERY_MAGIC.to_owned(),
            version: DISCOVERY_PROTOCOL_VERSION,
        }
    }

    pub fn is_valid(&self) -> bool {
        self.magic == DISCOVERY_MAGIC && self.version == DISCOVERY_PROTOCOL_VERSION
    }
}

impl Default for DiscoveryProbe {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveryBeacon {
    pub magic: String,
    pub version: u32,
    pub device_id: String,
    pub device_model: String,
    pub android_release: String,
    pub arch: String,
    pub agent_version: String,
    pub tcp_port: u16,
    pub ksu_available: bool,
    pub auth_required: bool,
    pub active_pid: Option<u32>,
    pub active_name: Option<String>,
}

impl DiscoveryBeacon {
    pub fn is_valid(&self) -> bool {
        self.magic == DISCOVERY_MAGIC && self.version == DISCOVERY_PROTOCOL_VERSION && self.tcp_port > 0
    }
}

/// Computes the directed IPv4 broadcast address given an IP and subnet mask.
pub fn ipv4_broadcast(ip: Ipv4Addr, mask: Ipv4Addr) -> Ipv4Addr {
    let ip_u = u32::from(ip);
    let mask_u = u32::from(mask);
    Ipv4Addr::from(ip_u | !mask_u)
}

/// Expands a `/24` CIDR (or base IPv4 address) into host addresses `.1`..=`.254`.
pub fn expand_subnet_hosts(subnet: &str) -> Option<Vec<Ipv4Addr>> {
    let trimmed = subnet.trim();
    let (ip_part, prefix_part) = match trimmed.split_once('/') {
        Some((ip, p)) => (ip, Some(p)),
        None => (trimmed, None),
    };
    let ip: Ipv4Addr = ip_part.parse().ok()?;
    let prefix: u32 = match prefix_part {
        Some(p) => p.parse().ok()?,
        None => 24,
    };
    if !(24..=30).contains(&prefix) {
        return None;
    }
    let mask = u32::MAX << (32 - prefix);
    let network = u32::from(ip) & mask;
    let broadcast = network | !mask;
    let mut hosts = Vec::with_capacity((broadcast - network).saturating_sub(1) as usize);
    for addr in (network + 1)..broadcast {
        hosts.push(Ipv4Addr::from(addr));
    }
    Some(hosts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_and_beacon_validate() {
        let probe = DiscoveryProbe::new();
        assert!(probe.is_valid());
        let raw = serde_json::to_vec(&probe).unwrap();
        let back: DiscoveryProbe = serde_json::from_slice(&raw).unwrap();
        assert_eq!(back, probe);

        let beacon = DiscoveryBeacon {
            magic: DISCOVERY_MAGIC.to_owned(),
            version: DISCOVERY_PROTOCOL_VERSION,
            device_id: "dev-1".to_owned(),
            device_model: "Pixel 8".to_owned(),
            android_release: "15".to_owned(),
            arch: "aarch64".to_owned(),
            agent_version: "0.1.0".to_owned(),
            tcp_port: DEFAULT_LAN_PORT,
            ksu_available: true,
            auth_required: false,
            active_pid: None,
            active_name: None,
        };
        assert!(beacon.is_valid());
    }

    #[test]
    fn computes_hotspot_broadcast_and_hosts() {
        let bcast = ipv4_broadcast(
            Ipv4Addr::new(192, 168, 137, 1),
            Ipv4Addr::new(255, 255, 255, 0),
        );
        assert_eq!(bcast, Ipv4Addr::new(192, 168, 137, 255));

        let hosts = expand_subnet_hosts("192.168.137.1/24").unwrap();
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts[0], Ipv4Addr::new(192, 168, 137, 1));
        assert_eq!(hosts[253], Ipv4Addr::new(192, 168, 137, 254));
        assert!(expand_subnet_hosts("10.0.0.0/8").is_none());
    }

    #[test]
    fn config_defaults_match_hotspot_scenario() {
        let cfg: AgentConfig = serde_json::from_str("{}").unwrap();
        assert!(cfg.lan_tcp);
        assert!(cfg.discovery);
        assert_eq!(cfg.bind_addr, "0.0.0.0");
        assert_eq!(cfg.tcp_port, DEFAULT_LAN_PORT);
        assert_eq!(cfg.discovery_port, DEFAULT_DISCOVERY_PORT);
        assert!(cfg.token.is_none());
    }
}
