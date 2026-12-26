use ai_dump_protocol::{
    DEFAULT_DISCOVERY_PORT, DiscoveryBeacon, DiscoveryProbe, expand_subnet_hosts, ipv4_broadcast,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    process::Command,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredDevice {
    pub device_id: String,
    pub device_model: String,
    pub ip: String,
    pub tcp_port: u16,
    pub endpoint: String,
    pub android_release: String,
    pub arch: String,
    pub agent_version: String,
    pub ksu_available: bool,
    pub auth_required: bool,
    pub active_pid: Option<u32>,
    pub active_name: Option<String>,
    pub last_seen_epoch: u64,
}

#[derive(Debug, Clone)]
pub struct DiscoveryOptions {
    pub discovery_port: u16,
    pub timeout: Duration,
    pub subnets: Vec<String>,
    pub scan_detected_subnets: bool,
    pub targets: Vec<Ipv4Addr>,
}

impl Default for DiscoveryOptions {
    fn default() -> Self {
        Self {
            discovery_port: DEFAULT_DISCOVERY_PORT,
            timeout: Duration::from_millis(800),
            subnets: Vec::new(),
            scan_detected_subnets: false,
            targets: Vec::new(),
        }
    }
}

pub fn discover_lan(opts: &DiscoveryOptions) -> Result<Vec<DiscoveredDevice>> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_broadcast(true)?;
    socket.set_read_timeout(Some(Duration::from_millis(120)))?;

    let probe_bytes = serde_json::to_vec(&DiscoveryProbe::new())?;
    let mut destinations: BTreeSet<Ipv4Addr> = BTreeSet::new();

    // Global broadcast + Windows Mobile Hotspot default subnet broadcast.
    destinations.insert(Ipv4Addr::BROADCAST);
    destinations.insert(Ipv4Addr::new(192, 168, 137, 255));

    let local_ifaces = detect_local_ipv4_interfaces();
    for (ip, mask) in &local_ifaces {
        destinations.insert(ipv4_broadcast(*ip, *mask));
    }

    for target in &opts.targets {
        destinations.insert(*target);
    }

    for subnet in &opts.subnets {
        if let Some(hosts) = expand_subnet_hosts(subnet) {
            for h in hosts {
                destinations.insert(h);
            }
        }
    }

    if opts.scan_detected_subnets {
        for (ip, _) in &local_ifaces {
            if ip.is_private() {
                if let Some(hosts) = expand_subnet_hosts(&format!("{ip}/24")) {
                    for h in hosts {
                        destinations.insert(h);
                    }
                }
            }
        }
    }

    for dest in &destinations {
        let addr = SocketAddr::V4(SocketAddrV4::new(*dest, opts.discovery_port));
        let _ = socket.send_to(&probe_bytes, addr);
    }

    let deadline = Instant::now() + opts.timeout;
    let mut buf = [0u8; 4096];
    let mut found: BTreeMap<(String, String, u16), DiscoveredDevice> = BTreeMap::new();
    let now_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    while Instant::now() < deadline {
        match socket.recv_from(&mut buf) {
            Ok((n, peer)) => {
                let Ok(beacon) = serde_json::from_slice::<DiscoveryBeacon>(&buf[..n]) else {
                    continue;
                };
                if !beacon.is_valid() {
                    continue;
                }
                let ip = peer.ip().to_string();
                let endpoint = format!("{ip}:{}", beacon.tcp_port);
                let key = (beacon.device_id.clone(), ip.clone(), beacon.tcp_port);
                found.insert(
                    key,
                    DiscoveredDevice {
                        device_id: beacon.device_id,
                        device_model: beacon.device_model,
                        ip,
                        tcp_port: beacon.tcp_port,
                        endpoint,
                        android_release: beacon.android_release,
                        arch: beacon.arch,
                        agent_version: beacon.agent_version,
                        ksu_available: beacon.ksu_available,
                        auth_required: beacon.auth_required,
                        active_pid: beacon.active_pid,
                        active_name: beacon.active_name,
                        last_seen_epoch: now_epoch,
                    },
                );
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => continue,
        }
    }

    let mut list: Vec<DiscoveredDevice> = found.into_values().collect();
    list.sort_by(|a, b| a.device_model.cmp(&b.device_model).then(a.ip.cmp(&b.ip)));
    Ok(list)
}

#[cfg(target_os = "windows")]
fn detect_local_ipv4_interfaces() -> Vec<(Ipv4Addr, Ipv4Addr)> {
    let Ok(out) = Command::new("ipconfig").output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    parse_windows_ipconfig(&text)
}

#[cfg(not(target_os = "windows"))]
fn detect_local_ipv4_interfaces() -> Vec<(Ipv4Addr, Ipv4Addr)> {
    let Ok(out) = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "scope", "global"])
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    parse_linux_ip_addr(&text)
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_windows_ipconfig(text: &str) -> Vec<(Ipv4Addr, Ipv4Addr)> {
    let mut results = Vec::new();
    let mut pending_ip: Option<Ipv4Addr> = None;
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some((_, val)) = line.split_once(':') {
            let trimmed = val.trim().trim_end_matches("(Preferred)").trim_end_matches("(首选)").trim();
            if lower.contains("ipv4") {
                pending_ip = trimmed.parse::<Ipv4Addr>().ok();
            } else if let Some(ip) = pending_ip {
                if let Ok(mask) = trimmed.parse::<Ipv4Addr>() {
                    if !ip.is_loopback() && mask.octets()[0] == 255 {
                        results.push((ip, mask));
                        pending_ip = None;
                    }
                }
            }
        }
    }
    results
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
fn parse_linux_ip_addr(text: &str) -> Vec<(Ipv4Addr, Ipv4Addr)> {
    let mut results = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_ascii_whitespace().collect();
        for pair in parts.windows(2) {
            if pair[0] == "inet" {
                if let Some((ip_s, p_s)) = pair[1].split_once('/') {
                    if let (Ok(ip), Ok(prefix)) = (ip_s.parse::<Ipv4Addr>(), p_s.parse::<u32>()) {
                        if !ip.is_loopback() && prefix <= 32 {
                            let mask = if prefix == 0 {
                                0
                            } else {
                                u32::MAX << (32 - prefix)
                            };
                            results.push((ip, Ipv4Addr::from(mask)));
                        }
                    }
                }
            }
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_hotspot_ipconfig() {
        let sample = "\
Wireless LAN adapter Local Area Connection* 10:

   IPv4 Address. . . . . . . . . . . : 192.168.137.1(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . :
";
        let ifaces = parse_windows_ipconfig(sample);
        assert_eq!(
            ifaces,
            vec![(
                Ipv4Addr::new(192, 168, 137, 1),
                Ipv4Addr::new(255, 255, 255, 0)
            )]
        );
    }

    #[test]
    fn parses_linux_ip_addr() {
        let sample = "3: wlan0    inet 192.168.137.42/24 brd 192.168.137.255 scope global wlan0\n";
        let ifaces = parse_linux_ip_addr(sample);
        assert_eq!(
            ifaces,
            vec![(
                Ipv4Addr::new(192, 168, 137, 42),
                Ipv4Addr::new(255, 255, 255, 0)
            )]
        );
    }
}
