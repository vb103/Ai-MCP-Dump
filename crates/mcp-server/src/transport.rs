use crate::discovery::{DiscoveredDevice, DiscoveryOptions, discover_lan};
use ai_dump_protocol::{
    DEFAULT_LAN_PORT, RpcPayload, RpcRequest, RpcResponse, read_frame, write_frame,
};
use anyhow::{Result, ensure};
use std::{
    net::TcpStream,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    time::Duration,
};

fn is_timeout(err: &anyhow::Error) -> bool {
    err.chain()
        .filter_map(|e| e.downcast_ref::<std::io::Error>())
        .any(|e| matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock))
}

#[derive(Debug, Clone)]
pub enum TransportConfig {
    Lan {
        discovery_port: u16,
        token: Option<String>,
        default_endpoint: Option<String>,
    },
    Tcp {
        addr: String,
        token: Option<String>,
    },
    AdbForward {
        adb_path: String,
        serial: Option<String>,
        remote_socket: String,
        local_port: u16,
    },
    AdbStdio {
        adb_path: String,
        serial: Option<String>,
        remote_bin: String,
        use_su: bool,
    },
}

impl TransportConfig {
    pub fn describe(&self) -> serde_json::Value {
        match self {
            Self::Lan {
                discovery_port,
                token,
                default_endpoint,
            } => serde_json::json!({
                "mode": "lan",
                "discovery_port": discovery_port,
                "has_token": token.is_some(),
                "default_endpoint": default_endpoint,
            }),
            Self::Tcp { addr, token } => serde_json::json!({
                "mode": "tcp",
                "endpoint": addr,
                "has_token": token.is_some(),
            }),
            Self::AdbForward {
                adb_path,
                serial,
                remote_socket,
                local_port,
            } => serde_json::json!({
                "mode": "adb-forward",
                "adb": adb_path,
                "serial": serial,
                "remote_socket": remote_socket,
                "local_endpoint": format!("127.0.0.1:{local_port}"),
            }),
            Self::AdbStdio {
                adb_path,
                serial,
                remote_bin,
                use_su,
            } => serde_json::json!({
                "mode": "adb-stdio",
                "adb": adb_path,
                "serial": serial,
                "remote_bin": remote_bin,
                "use_su": use_su,
            }),
        }
    }
}

enum Connection {
    Tcp(TcpStream),
    Child {
        child: Child,
        stdin: ChildStdin,
        stdout: ChildStdout,
    },
}

impl Connection {
    fn roundtrip(&mut self, req: &RpcRequest) -> Result<RpcResponse> {
        match self {
            Self::Tcp(stream) => {
                write_frame(stream, req)?;
                read_frame(stream)?
                    .ok_or_else(|| anyhow::anyhow!("agent closed TCP connection"))
            }
            Self::Child { stdin, stdout, .. } => {
                write_frame(stdin, req)?;
                read_frame(stdout)?.ok_or_else(|| {
                    anyhow::anyhow!(
                        "agent stdio stream closed (check adb/AltDusB connection and root access)"
                    )
                })
            }
        }
    }

    fn shutdown(&mut self) {
        if let Self::Child { child, .. } = self {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub struct AgentClient {
    config: TransportConfig,
    conn: Option<Connection>,
    default_discovery_port: u16,
    default_token: Option<String>,
    discovered: Vec<DiscoveredDevice>,
    active_device: Option<DiscoveredDevice>,
    active_override: Option<(String, Option<String>)>,
}

impl AgentClient {
    pub fn new(config: TransportConfig, discovery_port: u16, token: Option<String>) -> Self {
        let active_override = match &config {
            TransportConfig::Lan {
                default_endpoint: Some(ep),
                token: t,
                ..
            } => Some((ep.clone(), t.clone())),
            _ => None,
        };
        Self {
            config,
            conn: None,
            default_discovery_port: discovery_port,
            default_token: token,
            discovered: Vec::new(),
            active_device: None,
            active_override,
        }
    }

    pub fn config(&self) -> &TransportConfig {
        &self.config
    }

    pub fn default_discovery_port(&self) -> u16 {
        self.default_discovery_port
    }

    pub fn discovered_devices(&self) -> &[DiscoveredDevice] {
        &self.discovered
    }

    pub fn active_device(&self) -> Option<&DiscoveredDevice> {
        self.active_device.as_ref()
    }

    pub fn active_endpoint(&self) -> Option<&str> {
        self.active_override.as_ref().map(|(ep, _)| ep.as_str())
    }

    pub fn active_token(&self) -> Option<&str> {
        match &self.active_override {
            Some((_, token)) => token.as_deref(),
            None => self.default_token.as_deref(),
        }
    }

    pub fn discover(&mut self, opts: &DiscoveryOptions) -> Result<Vec<DiscoveredDevice>> {
        let devices = discover_lan(opts)?;
        self.discovered = devices.clone();
        Ok(devices)
    }

    /// Selects a device from the discovered registry or by direct `ip` / `ip:port`.
    pub fn select_device(
        &mut self,
        selector: &str,
        token_override: Option<String>,
        tcp_port_override: Option<u16>,
    ) -> Result<(String, Option<DiscoveredDevice>)> {
        let trimmed = selector.trim();
        ensure!(!trimmed.is_empty(), "device selector must not be empty");
        let needle = trimmed.to_ascii_lowercase();

        let matched = self
            .discovered
            .iter()
            .find(|d| {
                d.device_id.eq_ignore_ascii_case(trimmed)
                    || d.endpoint.eq_ignore_ascii_case(trimmed)
                    || d.ip == trimmed
            })
            .or_else(|| {
                self.discovered
                    .iter()
                    .find(|d| d.device_model.to_ascii_lowercase().contains(&needle))
            })
            .cloned();

        let endpoint = if let Some(ref dev) = matched {
            if let Some(port) = tcp_port_override {
                format!("{}:{port}", dev.ip)
            } else {
                dev.endpoint.clone()
            }
        } else if trimmed.contains(':') {
            trimmed.to_owned()
        } else if trimmed.parse::<std::net::Ipv4Addr>().is_ok() {
            format!("{trimmed}:{}", tcp_port_override.unwrap_or(DEFAULT_LAN_PORT))
        } else {
            anyhow::bail!(
                "no discovered device matched '{trimmed}'; call discover_devices first or pass an IP/IP:PORT"
            );
        };

        let token = token_override.or_else(|| self.default_token.clone());
        let mut connection = Self::connect_tcp(&endpoint, token.as_deref())?;
        match connection.roundtrip(&RpcRequest::Ping)? {
            RpcResponse::Ok { payload: RpcPayload::Pong } => {}
            RpcResponse::Err { message } => anyhow::bail!("{message}"),
            _ => anyhow::bail!("unexpected ping response"),
        }
        self.conn = Some(connection);
        self.active_override = Some((endpoint.clone(), token));
        self.active_device = matched.clone();
        Ok((endpoint, matched))
    }

    pub fn disconnect(&mut self) {
        if let Some(mut old) = self.conn.take() {
            old.shutdown();
        }
    }

    fn connect_tcp(addr: &str, token: Option<&str>) -> Result<Connection> {
        let sock_addr = addr
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid TCP endpoint '{addr}'"))?;
        let stream = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(5))?;
        let _ = stream.set_nodelay(true);
        // Large dump_module / scan_aob calls run for minutes on the device.
        let _ = stream.set_read_timeout(Some(Duration::from_secs(600)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
        let mut conn = Connection::Tcp(stream);
        if let Some(tok) = token.filter(|s| !s.is_empty()) {
            let resp = conn.roundtrip(&RpcRequest::Auth {
                token: tok.to_owned(),
            })?;
            match resp {
                RpcResponse::Ok { .. } => {}
                RpcResponse::Err { message } => anyhow::bail!("LAN auth failed: {message}"),
            }
        }
        Ok(conn)
    }

    fn connect(&mut self) -> Result<()> {
        self.disconnect();
        let conn = if let Some((ref endpoint, ref token)) = self.active_override {
            Self::connect_tcp(endpoint, token.as_deref())?
        } else {
            match &self.config {
                TransportConfig::Lan { .. } => {
                    anyhow::bail!(
                        "no LAN device selected; call discover_devices and select_device first"
                    );
                }
                TransportConfig::Tcp { addr, token } => {
                    Self::connect_tcp(addr, token.as_deref())?
                }
                TransportConfig::AdbForward {
                    adb_path,
                    serial,
                    remote_socket,
                    local_port,
                } => {
                    let mut cmd = Command::new(adb_path);
                    if let Some(s) = serial {
                        cmd.args(["-s", s]);
                    }
                    cmd.args([
                        "forward",
                        &format!("tcp:{local_port}"),
                        &format!("localfilesystem:{remote_socket}"),
                    ]);
                    let out = cmd.output()?;
                    ensure!(
                        out.status.success(),
                        "adb forward failed: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                    Self::connect_tcp(&format!("127.0.0.1:{local_port}"), None)?
                }
                TransportConfig::AdbStdio {
                    adb_path,
                    serial,
                    remote_bin,
                    use_su,
                } => {
                    let mut cmd = Command::new(adb_path);
                    if let Some(s) = serial {
                        cmd.args(["-s", s]);
                    }
                    let remote_cmd = if *use_su {
                        format!("su -c '{remote_bin} stdio'")
                    } else {
                        format!("{remote_bin} stdio")
                    };
                    cmd.args(["exec-out", &remote_cmd])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                    let mut child = cmd.spawn()?;
                    let stdin = child
                        .stdin
                        .take()
                        .ok_or_else(|| anyhow::anyhow!("failed to open adb stdin"))?;
                    let stdout = child
                        .stdout
                        .take()
                        .ok_or_else(|| anyhow::anyhow!("failed to open adb stdout"))?;
                    Connection::Child {
                        child,
                        stdin,
                        stdout,
                    }
                }
            }
        };
        self.conn = Some(conn);
        Ok(())
    }

    pub fn call(&mut self, req: &RpcRequest) -> Result<RpcPayload> {
        if self.conn.is_none() {
            self.connect()?;
        }
        let resp = match self.conn.as_mut().unwrap().roundtrip(req) {
            Ok(r) => r,
            Err(first_err) => {
                self.disconnect();
                // A stale connection (agent restarted, idle socket closed) fails fast with
                // EOF/reset; reconnect once. Timeouts mean the agent is still working, and
                // writes must not be replayed.
                if is_timeout(&first_err) || matches!(req, RpcRequest::WriteMemory { .. }) {
                    return Err(first_err);
                }
                self.connect()?;
                match self.conn.as_mut().unwrap().roundtrip(req) {
                    Ok(r) => r,
                    Err(err) => {
                        self.disconnect();
                        return Err(err);
                    }
                }
            }
        };
        match resp {
            RpcResponse::Ok { payload } => Ok(payload),
            RpcResponse::Err { message } => anyhow::bail!("{message}"),
        }
    }

    pub fn list_adb_devices(&self) -> Vec<String> {
        let adb = match &self.config {
            TransportConfig::AdbForward { adb_path, .. }
            | TransportConfig::AdbStdio { adb_path, .. } => adb_path.as_str(),
            TransportConfig::Tcp { .. } | TransportConfig::Lan { .. } => "adb",
        };
        let Ok(out) = Command::new(adb).arg("devices").output() else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect()
    }
}
