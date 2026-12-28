mod discovery;
mod elf;
mod tools;
mod transport;
mod web;

use ai_dump_protocol::{DEFAULT_DISCOVERY_PORT, DEFAULT_SOCKET_PATH};
use anyhow::Result;
use discovery::{DiscoveryOptions, discover_lan};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Write},
    net::Ipv4Addr,
    path::PathBuf,
    time::Duration,
};
use transport::{AgentClient, TransportConfig};

const PROTOCOL_VERSION: &str = "2024-11-05";
const DEFAULT_REMOTE_BIN: &str = "/data/adb/modules/aimcpdump/bin/ai-dump-agent";
const MAX_MCP_LINE_BYTES: usize = 4 * 1024 * 1024;

const INSTRUCTIONS: &str = "\
In LAN / PC hotspot mode, call discover_devices first to list online Android devices flashed with the Ai-MCP-Dump module, then call select_device to choose which device to inspect. \
Use dump_status to verify the active connection (LAN or AltDusB/ADB) and agent state. \
Call list_processes and select_process to attach a target PID, then inspect regions with list_maps (summarize=true for module bases). \
Use read_memory, read_value, read_values, read_pointer_chain, scan_aob, scan_value (pass the returned session to narrow the candidates with changed / unchanged / value comparisons), and dump_module (pull=true to save locally with mapping.json, fix_elf=true to rewrite the ELF program headers) for analysis. \
list_device_dumps and delete_device_dump manage images stored on the device. \
All memory addresses are hex strings (e.g. '0x70a0000000'). \
Confirm before calling write_memory.";

fn main() {
    if let Err(err) = run() {
        eprintln!("ai-dump-mcp error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.first().map(String::as_str) == Some("discover") {
        return run_discover_cli(&args[1..]);
    }
    if args.first().map(String::as_str) == Some("web") {
        return run_web_cli(&args[1..]);
    }

    let mut mode = "lan".to_owned();
    let mut tcp: Option<String> = None;
    let mut adb_path = std::env::var("REA_ADB_PATH").unwrap_or_else(|_| "adb".to_owned());
    let mut serial: Option<String> = None;
    let mut remote_bin = DEFAULT_REMOTE_BIN.to_owned();
    let mut remote_socket = DEFAULT_SOCKET_PATH.to_owned();
    let mut local_port: u16 = 18790;
    let mut discovery_port: u16 = DEFAULT_DISCOVERY_PORT;
    let mut token: Option<String> = None;
    let mut use_su = true;
    let mut artifacts_dir = PathBuf::from("artifacts");

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => mode = next_arg(&args, &mut i, "--mode")?,
            "--tcp" => tcp = Some(next_arg(&args, &mut i, "--tcp")?),
            "--adb" => adb_path = next_arg(&args, &mut i, "--adb")?,
            "--serial" | "-s" => serial = Some(next_arg(&args, &mut i, "--serial")?),
            "--remote-bin" => remote_bin = next_arg(&args, &mut i, "--remote-bin")?,
            "--remote-socket" => remote_socket = next_arg(&args, &mut i, "--remote-socket")?,
            "--local-port" => local_port = next_arg(&args, &mut i, "--local-port")?.parse()?,
            "--discovery-port" => {
                discovery_port = next_arg(&args, &mut i, "--discovery-port")?.parse()?
            }
            "--token" => {
                let t = next_arg(&args, &mut i, "--token")?;
                token = if t.is_empty() { None } else { Some(t) };
            }
            "--no-su" => use_su = false,
            "--artifacts" => artifacts_dir = PathBuf::from(next_arg(&args, &mut i, "--artifacts")?),
            "--help" | "-h" => {
                print_usage();
                return Ok(());
            }
            other => anyhow::bail!("unknown flag: {other}"),
        }
        i += 1;
    }

    let transport = match mode.as_str() {
        "lan" => TransportConfig::Lan {
            discovery_port,
            token: token.clone(),
            default_endpoint: tcp,
        },
        "tcp" => TransportConfig::Tcp {
            addr: tcp.unwrap_or_else(|| "127.0.0.1:18790".to_owned()),
            token: token.clone(),
        },
        "adb-forward" => TransportConfig::AdbForward {
            adb_path,
            serial,
            remote_socket,
            local_port,
        },
        "adb-stdio" => TransportConfig::AdbStdio {
            adb_path,
            serial,
            remote_bin,
            use_su,
        },
        other => anyhow::bail!(
            "unsupported mode '{other}' (expected lan, tcp, adb-forward, or adb-stdio)"
        ),
    };

    let mut client = AgentClient::new(transport, discovery_port, token);
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut line = String::new();

    // stdout is strictly reserved for MCP JSON-RPC frames.
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        if line.len() > MAX_MCP_LINE_BYTES {
            write_json(
                &mut writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": "MCP message too large" }
                }),
            )?;
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => handle_request(&req, &mut client, &artifacts_dir),
            Err(e) => Some(json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": format!("parse error: {e}") }
            })),
        };
        if let Some(reply) = resp {
            write_json(&mut writer, &reply)?;
        }
    }
    Ok(())
}

fn run_discover_cli(args: &[String]) -> Result<()> {
    let mut opts = DiscoveryOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--discovery-port" => {
                opts.discovery_port = next_arg(args, &mut i, "--discovery-port")?.parse()?;
            }
            "--timeout" => {
                let ms: u64 = next_arg(args, &mut i, "--timeout")?.parse()?;
                opts.timeout = Duration::from_millis(ms.clamp(100, 10_000));
            }
            "--subnet" => {
                opts.subnets.push(next_arg(args, &mut i, "--subnet")?);
            }
            "--scan-subnet" => {
                opts.scan_detected_subnets = true;
            }
            "--target" => {
                let ip: Ipv4Addr = next_arg(args, &mut i, "--target")?.parse()?;
                opts.targets.push(ip);
            }
            "--help" | "-h" => {
                eprintln!(
                    "Usage: ai-dump-mcp discover [--discovery-port PORT] [--timeout MS] [--subnet CIDR] [--scan-subnet] [--target IP]"
                );
                return Ok(());
            }
            other => anyhow::bail!("unknown discover flag: {other}"),
        }
        i += 1;
    }
    let devices = discover_lan(&opts)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "count": devices.len(),
            "discovery_port": opts.discovery_port,
            "devices": devices,
        }))?
    );
    Ok(())
}

fn run_web_cli(args: &[String]) -> Result<()> {
    let mut host = "127.0.0.1".to_owned();
    let mut port: u16 = 18788;
    let mut discovery_port: u16 = DEFAULT_DISCOVERY_PORT;
    let mut token: Option<String> = None;
    let mut tcp: Option<String> = None;
    let mut artifacts_dir = PathBuf::from("artifacts");
    let mut open_browser = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => host = next_arg(args, &mut i, "--host")?,
            "--port" => port = next_arg(args, &mut i, "--port")?.parse()?,
            "--discovery-port" => {
                discovery_port = next_arg(args, &mut i, "--discovery-port")?.parse()?;
            }
            "--token" => {
                let t = next_arg(args, &mut i, "--token")?;
                token = if t.is_empty() { None } else { Some(t) };
            }
            "--tcp" => tcp = Some(next_arg(args, &mut i, "--tcp")?),
            "--artifacts" => artifacts_dir = PathBuf::from(next_arg(args, &mut i, "--artifacts")?),
            "--open" => open_browser = true,
            "--help" | "-h" => {
                eprintln!(
                    "Usage: ai-dump-mcp web [--host 127.0.0.1] [--port 18788] [--discovery-port 18791] [--token TOKEN] [--tcp HOST:PORT] [--artifacts DIR] [--open]"
                );
                return Ok(());
            }
            other => anyhow::bail!("unknown web flag: {other}"),
        }
        i += 1;
    }

    let transport = TransportConfig::Lan {
        discovery_port,
        token: token.clone(),
        default_endpoint: tcp,
    };
    let client = AgentClient::new(transport, discovery_port, token);
    web::run_web_server(&host, port, client, artifacts_dir, open_browser)
}

fn handle_request(req: &Value, client: &mut AgentClient, artifacts_dir: &PathBuf) -> Option<Value> {
    let id = req.get("id")?;
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {
                "tools": {},
                "prompts": {}
            },
            "serverInfo": {
                "name": "ai-mcp-dump",
                "version": env!("CARGO_PKG_VERSION")
            },
            "instructions": INSTRUCTIONS
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools::list_tools() })),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match tools::call_tool(name, &args, client, artifacts_dir) {
                Ok(data) => Ok(json!({
                    "content": [{
                        "type": "text",
                        "text": serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string())
                    }],
                    "isError": false
                })),
                Err(err) => Ok(json!({
                    "content": [{
                        "type": "text",
                        "text": err.to_string()
                    }],
                    "isError": true
                })),
            }
        }
        "prompts/list" => Ok(json!({
            "prompts": [{
                "name": "inspect_and_dump",
                "description": "Guided workflow to discover/select a device, attach a process, scan AOB signatures, and dump modules",
                "arguments": [{
                    "name": "target",
                    "description": "Package name or process name to inspect",
                    "required": true
                }]
            }]
        })),
        "prompts/get" => {
            let pname = params.get("name").and_then(Value::as_str).unwrap_or("");
            if pname == "inspect_and_dump" {
                let target = params
                    .get("arguments")
                    .and_then(|a| a.get("target"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                Ok(json!({
                    "description": "Inspect and dump target process memory",
                    "messages": [{
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": format!("Target: {target}\n\n{INSTRUCTIONS}")
                        }
                    }]
                }))
            } else {
                Err((-32602, format!("unknown prompt: {pname}")))
            }
        }
        _ => Err((-32601, format!("method not found: {method}"))),
    };

    Some(match result {
        Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
        Err((code, msg)) => {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": msg } })
        }
    })
}

fn write_json<W: Write>(writer: &mut W, value: &Value) -> Result<()> {
    let encoded = serde_json::to_vec(value)?;
    writer.write_all(&encoded)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

fn next_arg(args: &[String], index: &mut usize, flag: &str) -> Result<String> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("missing value for {flag}"))
}

fn print_usage() {
    eprintln!(
        "\
ai-dump-mcp {} - MCP stdio server for Ai-MCP-Dump

Commands:
  web [--host 127.0.0.1] [--port 18788] [--discovery-port PORT] [--token TOKEN] [--tcp HOST:PORT] [--artifacts DIR] [--open]
  discover [--discovery-port PORT] [--timeout MS] [--subnet CIDR] [--scan-subnet] [--target IP]
  (default) start MCP stdio server

Flags:
  --mode <lan|adb-stdio|adb-forward|tcp>   Transport mode (default: lan)
  --discovery-port <PORT>                  UDP LAN discovery port (default: {DEFAULT_DISCOVERY_PORT})
  --token <TOKEN>                          Optional shared LAN auth token
  --tcp <HOST:PORT>                        Initial/direct TCP endpoint
  --adb <PATH>                             Path to adb binary (default: REA_ADB_PATH or 'adb')
  --serial, -s <SERIAL>                    Target AltDusB/ADB device serial
  --remote-bin <PATH>                      Agent binary on Android (default: {DEFAULT_REMOTE_BIN})
  --remote-socket <PATH>                   Agent Unix socket on Android (default: {DEFAULT_SOCKET_PATH})
  --local-port <PORT>                      Local forwarded TCP port (default: 18790)
  --no-su                                  Do not wrap remote stdio command in su -c (for adb root)
  --artifacts <DIR>                        Local directory for pulled dumps (default: artifacts)",
        env!("CARGO_PKG_VERSION")
    );
}
