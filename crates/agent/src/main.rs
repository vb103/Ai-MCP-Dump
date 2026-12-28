mod ksu;
mod memory;
mod server;
mod service;

use ai_dump_protocol::{
    AgentConfig, DEFAULT_CONFIG_PATH, DEFAULT_DUMP_DIR, DEFAULT_SOCKET_PATH, RpcRequest,
    RpcResponse, summarize_modules,
};
use anyhow::{Result, ensure};
use std::{fs, path::PathBuf};

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(());
    };
    let rest = &args[1..];

    match cmd {
        "daemon" => {
            let mut socket = PathBuf::from(DEFAULT_SOCKET_PATH);
            let mut config_path = PathBuf::from(DEFAULT_CONFIG_PATH);
            let mut dump_dir = PathBuf::from(DEFAULT_DUMP_DIR);
            let mut priv_sep = cfg!(target_os = "android");
            let mut tcp_override: Option<String> = None;
            let mut no_lan = false;
            let mut discovery_override: Option<bool> = None;
            let mut discovery_port_override: Option<u16> = None;
            let mut token_override: Option<String> = None;
            let mut name_override: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--socket" => {
                        socket = PathBuf::from(next_arg(rest, &mut i, "--socket")?);
                    }
                    "--config" => {
                        config_path = PathBuf::from(next_arg(rest, &mut i, "--config")?);
                    }
                    "--tcp" => {
                        tcp_override = Some(next_arg(rest, &mut i, "--tcp")?);
                    }
                    "--no-lan" => {
                        no_lan = true;
                    }
                    "--discovery" => {
                        discovery_override = Some(true);
                    }
                    "--no-discovery" => {
                        discovery_override = Some(false);
                    }
                    "--discovery-port" => {
                        discovery_port_override =
                            Some(next_arg(rest, &mut i, "--discovery-port")?.parse()?);
                    }
                    "--token" => {
                        token_override = Some(next_arg(rest, &mut i, "--token")?);
                    }
                    "--device-name" => {
                        name_override = Some(next_arg(rest, &mut i, "--device-name")?);
                    }
                    "--dump-dir" => {
                        dump_dir = PathBuf::from(next_arg(rest, &mut i, "--dump-dir")?);
                    }
                    "--no-priv-sep" => {
                        priv_sep = false;
                    }
                    "--priv-sep" => {
                        priv_sep = true;
                    }
                    other => anyhow::bail!("unknown daemon flag: {other}"),
                }
                i += 1;
            }
            let mut config = if config_path.exists() {
                let raw = fs::read_to_string(&config_path)?;
                serde_json::from_str::<AgentConfig>(&raw)?
            } else {
                AgentConfig::default()
            };
            if no_lan {
                config.lan_tcp = false;
            }
            if let Some(addr) = tcp_override {
                let (host, port_s) = addr
                    .rsplit_once(':')
                    .ok_or_else(|| anyhow::anyhow!("--tcp expects HOST:PORT, got '{addr}'"))?;
                config.bind_addr = host.to_owned();
                config.tcp_port = port_s.parse()?;
                config.lan_tcp = true;
            }
            if let Some(d) = discovery_override {
                config.discovery = d;
            }
            if let Some(p) = discovery_port_override {
                config.discovery_port = p;
            }
            if let Some(t) = token_override {
                config.token = if t.is_empty() { None } else { Some(t) };
            }
            if let Some(n) = name_override {
                config.device_name = if n.is_empty() { None } else { Some(n) };
            }
            server::run_daemon(&socket, config, dump_dir, priv_sep)
        }
        "worker" => server::run_worker(),
        "stdio" => {
            let mut dump_dir = PathBuf::from(DEFAULT_DUMP_DIR);
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--dump-dir" => {
                        dump_dir = PathBuf::from(next_arg(rest, &mut i, "--dump-dir")?);
                    }
                    other => anyhow::bail!("unknown stdio flag: {other}"),
                }
                i += 1;
            }
            server::run_stdio(dump_dir)
        }
        "ctl" => {
            let sub = rest.first().map(String::as_str).unwrap_or("status");
            let mut socket = PathBuf::from(DEFAULT_SOCKET_PATH);
            let mut i = 1;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--socket" => {
                        socket = PathBuf::from(next_arg(rest, &mut i, "--socket")?);
                    }
                    other => anyhow::bail!("unknown ctl flag: {other}"),
                }
                i += 1;
            }
            let req = match sub {
                "status" => RpcRequest::Status,
                "stop" => RpcRequest::Stop,
                "ping" => RpcRequest::Ping,
                other => anyhow::bail!("unknown ctl command: {other}"),
            };
            let resp = server::ctl_request(&socket, &req)?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            if matches!(resp, RpcResponse::Err { .. }) {
                std::process::exit(1);
            }
            Ok(())
        }
        "doctor" => ksu::doctor(),
        "probe-ksu" => ksu::prevent_escalation(),
        "list-procs" => {
            let filter = rest.first().map(String::as_str);
            let (procs, total) = memory::list_processes(filter, None, None, 500)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "total": total,
                    "processes": procs
                }))?
            );
            Ok(())
        }
        "maps" => {
            let pid: u32 = rest
                .first()
                .ok_or_else(|| anyhow::anyhow!("usage: ai-dump-agent maps <pid> [filter]"))?
                .parse()?;
            let filter = rest.get(1).map(|s| s.to_ascii_lowercase());
            let mut entries = memory::read_maps(pid)?;
            if let Some(f) = filter {
                entries.retain(|e| e.path.to_ascii_lowercase().contains(&f));
            }
            let modules = summarize_modules(&entries);
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "pid": pid,
                    "modules": modules,
                    "entries": entries
                }))?
            );
            Ok(())
        }
        "dump" => {
            ensure!(
                rest.len() >= 2,
                "usage: ai-dump-agent dump <pid> <module> [dump_dir]"
            );
            let pid: u32 = rest[0].parse()?;
            let module = &rest[1];
            let dump_dir =
                PathBuf::from(rest.get(2).map(String::as_str).unwrap_or(DEFAULT_DUMP_DIR));
            let info = memory::read_process_info(pid)?;
            let name = if !info.cmdline.is_empty() {
                info.cmdline
            } else {
                info.name
            };
            let meta = memory::dump_module_or_range(
                pid,
                &name,
                Some(module),
                None,
                None,
                &dump_dir,
                None,
            )?;
            println!("{}", serde_json::to_string_pretty(&meta)?);
            Ok(())
        }
        "--help" | "-h" | "help" => {
            print_usage();
            Ok(())
        }
        other => anyhow::bail!("unknown command '{other}'; run with --help"),
    }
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
ai-dump-agent {} - Android ARM64 memory inspection & dump daemon

Commands:
  daemon [--socket PATH] [--config PATH] [--tcp HOST:PORT] [--no-lan]
         [--discovery|--no-discovery] [--discovery-port PORT]
         [--token TOKEN] [--device-name NAME] [--dump-dir DIR] [--no-priv-sep]
  stdio  [--dump-dir DIR]
  ctl    <status|ping|stop> [--socket PATH]
  doctor
  list-procs [FILTER]
  maps <PID> [FILTER]
  dump <PID> <MODULE> [DUMP_DIR]",
        env!("CARGO_PKG_VERSION")
    );
}
