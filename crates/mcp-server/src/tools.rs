use crate::{discovery::DiscoveryOptions, elf, transport::AgentClient};
use ai_dump_protocol::{
    ChainOffset, DumpMetadata, MAX_BATCH_VALUES, MAX_PULL_CHUNK_BYTES, RpcPayload, RpcRequest,
    ScanCompare, ValueKind, base64,
};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::Write,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const VALUE_KINDS: &[&str] = &[
    "i8",
    "u8",
    "i16",
    "u16",
    "i32",
    "u32",
    "i64",
    "u64",
    "f32",
    "f64",
    "ptr",
    "utf8",
    "utf16",
    "fvector3f",
    "fvector3d",
];
const SCAN_KINDS: &[&str] = &[
    "i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "f32", "f64", "ptr",
];
const SCAN_COMPARES: &[&str] = &[
    "eq",
    "ne",
    "lt",
    "le",
    "gt",
    "ge",
    "between",
    "changed",
    "unchanged",
];

fn tool_def(
    name: &str,
    description: &str,
    properties: Value,
    required: &[&str],
    readonly: bool,
    destructive: bool,
) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false
        },
        "annotations": {
            "readOnlyHint": readonly,
            "destructiveHint": destructive,
            "openWorldHint": false
        }
    })
}

pub fn list_tools() -> Value {
    json!([
        tool_def(
            "discover_devices",
            "Discover Android devices flashed with the Ai-MCP-Dump KernelSU module on the local LAN / PC mobile hotspot via UDP broadcast (or optional subnet scan).",
            json!({
                "timeout_ms": { "type": "integer", "minimum": 100, "maximum": 5000, "description": "Discovery wait timeout in milliseconds (default 800)." },
                "discovery_port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "UDP discovery port (default 18791)." },
                "subnet": { "type": "string", "description": "Optional /24 CIDR to actively scan via unicast probes (e.g. '192.168.137.0/24')." },
                "scan_subnet": { "type": "boolean", "description": "Actively probe .1-.254 on detected private IPv4 subnets if broadcast is filtered." },
                "targets": { "type": "array", "items": { "type": "string" }, "description": "Optional explicit IPv4 addresses to probe." }
            }),
            &[],
            true,
            false
        ),
        tool_def(
            "select_device",
            "Switch the active target Android device for all subsequent tools. Accepts a discovered device_id, model substring, IP, or IP:PORT.",
            json!({
                "device": { "type": "string", "description": "device_id, model name substring, IP, or IP:PORT." },
                "token": { "type": "string", "description": "Optional LAN auth token for this device." },
                "tcp_port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "Override TCP port when passing an IP or device name." }
            }),
            &["device"],
            false,
            false
        ),
        tool_def(
            "dump_status",
            "Check MCP server, active LAN device or AltDusB/ADB transport state, discovered devices, KernelSU info, active target process, and local artifact directory.",
            json!({}),
            &[],
            true,
            false
        ),
        tool_def(
            "list_processes",
            "List running processes on the Android device via /proc. Optionally filter by substring match on name or cmdline, by exact package name, or by UID.",
            json!({
                "filter": { "type": "string", "description": "Case-insensitive substring filter on name or cmdline." },
                "package": { "type": "string", "description": "Exact package name (the cmdline up to its first ':' or space)." },
                "uid": { "type": "integer", "minimum": 0, "description": "Only processes owned by this UID (e.g. 0 for root, 1000 for system)." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum entries to return (default 200)." }
            }),
            &[],
            true,
            false
        ),
        tool_def(
            "select_process",
            "Select the active target process by PID or package/process name.",
            json!({
                "pid": { "type": "integer", "minimum": 1 },
                "name": { "type": "string", "description": "Process or package name substring." }
            }),
            &[],
            false,
            false
        ),
        tool_def(
            "list_maps",
            "Inspect /proc/<pid>/maps regions and optionally summarize loaded modules.",
            json!({
                "pid": { "type": "integer", "minimum": 1 },
                "filter": { "type": "string", "description": "Filter paths containing this substring (e.g. libUE4.so, libil2cpp.so)." },
                "perms": { "type": "string", "description": "Permission filter such as r, rx, rw." },
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 },
                "summarize": { "type": "boolean", "description": "Include grouped module ranges summary." }
            }),
            &[],
            true,
            false
        ),
        tool_def(
            "read_memory",
            "Read raw bytes from process virtual memory (max 65536 bytes). Addresses are hex strings (e.g. '0x70a0000000').",
            json!({
                "pid": { "type": "integer", "minimum": 1 },
                "address": { "type": "string", "description": "Hex virtual address." },
                "size": { "type": "integer", "minimum": 1, "maximum": 65536 }
            }),
            &["address", "size"],
            true,
            false
        ),
        tool_def(
            "read_value",
            "Read and decode a typed value (scalar, pointer, FVector, UTF-8/UTF-16 string) from process memory.",
            json!({
                "pid": { "type": "integer", "minimum": 1 },
                "address": { "type": "string", "description": "Hex virtual address." },
                "kind": { "type": "string", "enum": VALUE_KINDS },
                "max_len": { "type": "integer", "minimum": 1, "maximum": 4096, "description": "Max bytes for utf8/utf16 reads." }
            }),
            &["address", "kind"],
            true,
            false
        ),
        tool_def(
            "read_values",
            "Read and decode the same typed value at many addresses in one call. Addresses that cannot be read report an error instead of failing the batch.",
            json!({
                "pid": { "type": "integer", "minimum": 1 },
                "addresses": {
                    "type": "array",
                    "items": { "type": "string" },
                    "minItems": 1,
                    "maxItems": MAX_BATCH_VALUES,
                    "description": "Hex virtual addresses."
                },
                "kind": { "type": "string", "enum": VALUE_KINDS },
                "max_len": { "type": "integer", "minimum": 1, "maximum": 4096, "description": "Max bytes for utf8/utf16 reads." }
            }),
            &["addresses", "kind"],
            true,
            false
        ),
        tool_def(
            "read_pointer_chain",
            "Walk a pointer chain and decode the value at the end. Start from 'module' (the module base, plus module_offset) or from an absolute 'base' address; each offset is added to the pointer read at the previous step. An empty offsets list reads the value at the base itself.",
            json!({
                "pid": { "type": "integer", "minimum": 1 },
                "base": { "type": "string", "description": "Hex virtual address of the first pointer (mutually exclusive with 'module')." },
                "module": { "type": "string", "description": "Module name or path substring whose load base starts the chain (mutually exclusive with 'base')." },
                "module_offset": { "type": "string", "description": "Offset added to the module base, e.g. '0x1a2b40'." },
                "offsets": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Offsets applied after each pointer read, e.g. ['0x10', '0x8']."
                },
                "kind": { "type": "string", "enum": VALUE_KINDS, "description": "Type to decode at the final address (default ptr)." },
                "max_len": { "type": "integer", "minimum": 1, "maximum": 4096, "description": "Max bytes for utf8/utf16 reads." }
            }),
            &[],
            true,
            false
        ),
        tool_def(
            "write_memory",
            "Write raw hex bytes to target process virtual memory (max 16384 bytes).",
            json!({
                "pid": { "type": "integer", "minimum": 1 },
                "address": { "type": "string", "description": "Hex virtual address." },
                "data_hex": { "type": "string", "description": "Hex bytes, e.g. 'C0 03 5F D6'." }
            }),
            &["address", "data_hex"],
            false,
            true
        ),
        tool_def(
            "scan_aob",
            "Scan process memory regions for an Array-of-Bytes pattern with '??' wildcards.",
            json!({
                "pid": { "type": "integer", "minimum": 1 },
                "pattern": { "type": "string", "description": "AOB pattern like '7F 45 4C 46 ?? ?? 01'." },
                "module": { "type": "string", "description": "Restrict scan to mappings whose path contains this substring." },
                "perms": { "type": "string", "description": "Permission filter (default 'r')." },
                "start": { "type": "string", "description": "Optional hex lower bound." },
                "end": { "type": "string", "description": "Optional hex upper bound." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 512 }
            }),
            &["pattern"],
            true,
            false
        ),
        tool_def(
            "dump_module",
            "Dump a loaded module (e.g. libUE4.so, libil2cpp.so) or explicit [start, end) range to disk on device, and optionally pull it to the local artifacts folder with mapping.json.",
            json!({
                "pid": { "type": "integer", "minimum": 1 },
                "module": { "type": "string", "description": "Module name or path substring." },
                "start": { "type": "string", "description": "Hex start address for range dump." },
                "end": { "type": "string", "description": "Hex end address for range dump." },
                "output_name": { "type": "string", "description": "Optional output filename." },
                "pull": { "type": "boolean", "description": "Pull the dumped image and metadata to local artifacts dir." },
                "fix_elf": { "type": "boolean", "description": "With pull: rewrite the ELF program headers of the pulled image so its segments point at the dumped layout (implies pull)." }
            }),
            &[],
            false,
            false
        ),
        tool_def(
            "scan_value",
            "Scan process memory for a typed value (GameGuardian-style). The first call scans the selected regions and returns a session id; later calls pass that session to re-read only the candidates and narrow them with 'changed', 'unchanged', or a value comparison.",
            json!({
                "pid": { "type": "integer", "minimum": 1 },
                "kind": { "type": "string", "enum": SCAN_KINDS, "description": "Value type (required for the first scan; must match the session afterwards)." },
                "compare": {
                    "type": "string",
                    "enum": SCAN_COMPARES,
                    "description": "Comparison against 'value' (default eq); 'changed' / 'unchanged' compare with the previous scan and are only valid with a session."
                },
                "value": { "type": "string", "description": "Value to compare against; hex with 0x prefix for integers." },
                "value2": { "type": "string", "description": "Upper bound for compare 'between'." },
                "module": { "type": "string", "description": "First scan only: restrict to mappings whose path contains this substring." },
                "perms": { "type": "string", "description": "First scan only: permission filter (default 'r'; use 'rw' for heap and stack data)." },
                "start": { "type": "string", "description": "First scan only: hex lower bound." },
                "end": { "type": "string", "description": "First scan only: hex upper bound." },
                "aligned": { "type": "boolean", "description": "First scan only: only consider addresses aligned to the value size (default true)." },
                "session": { "type": "string", "description": "Session id returned by the first scan." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum hits to return (default 100); 'total' counts all candidates." }
            }),
            &[],
            true,
            false
        ),
        tool_def(
            "fix_elf",
            "Rewrite the ELF header and program header table of a dumped image so that loaders and disassemblers see the dumped layout. The section header table, which a memory dump does not contain, is cleared. The file is rewritten in place.",
            json!({
                "path": { "type": "string", "description": "Path to the dumped image." }
            }),
            &["path"],
            false,
            false
        ),
        tool_def(
            "list_device_dumps",
            "List the memory dumps stored in the agent's dump directory on the device, with their mapping metadata.",
            json!({}),
            &[],
            true,
            false
        ),
        tool_def(
            "delete_device_dump",
            "Delete a dump and its metadata from the agent's dump directory on the device. Use list_device_dumps for the names.",
            json!({
                "name": { "type": "string", "description": "Dump file name as listed by list_device_dumps (without the .meta.json suffix)." }
            }),
            &["name"],
            false,
            true
        ),
        tool_def(
            "list_artifacts",
            "List locally saved memory dump sessions and their mapping metadata.",
            json!({}),
            &[],
            true,
            false
        )
    ])
}

pub fn call_tool(
    name: &str,
    args: &Value,
    client: &mut AgentClient,
    artifacts_dir: &Path,
) -> Result<Value> {
    let map = args
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("arguments must be a JSON object"))?;

    match name {
        "discover_devices" => {
            let timeout_ms = opt_u64(map, "timeout_ms")?.unwrap_or(800).clamp(100, 5000);
            let discovery_port = opt_u32(map, "discovery_port")?
                .map(|p| u16::try_from(p))
                .transpose()?
                .unwrap_or_else(|| client.default_discovery_port());
            let mut subnets = Vec::new();
            if let Some(s) = opt_str(map, "subnet")? {
                subnets.push(s);
            }
            let scan_detected_subnets = opt_bool(map, "scan_subnet")?.unwrap_or(false);
            let mut targets = Vec::new();
            if let Some(Value::Array(arr)) = map.get("targets") {
                for item in arr {
                    let s = item
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("targets entries must be IPv4 strings"))?;
                    targets.push(
                        s.parse::<Ipv4Addr>()
                            .map_err(|_| anyhow::anyhow!("invalid IPv4 address '{s}'"))?,
                    );
                }
            }
            let opts = DiscoveryOptions {
                discovery_port,
                timeout: Duration::from_millis(timeout_ms),
                subnets,
                scan_detected_subnets,
                targets,
            };
            let devices = client.discover(&opts)?;
            Ok(json!({
                "count": devices.len(),
                "discovery_port": discovery_port,
                "active_endpoint": client.active_endpoint(),
                "devices": devices,
            }))
        }
        "select_device" => {
            let selector = req_str(map, "device")?;
            let token = opt_str(map, "token")?;
            let tcp_port = opt_u32(map, "tcp_port")?.map(u16::try_from).transpose()?;
            let (endpoint, device) = client.select_device(&selector, token, tcp_port)?;
            let status = match client.call(&RpcRequest::Status) {
                Ok(RpcPayload::Status(st)) => json!(st),
                _ => Value::Null,
            };
            Ok(json!({
                "selected_endpoint": endpoint,
                "device": device,
                "agent_status": status,
            }))
        }
        "dump_status" => {
            let devices = client.list_adb_devices();
            let agent = match client.call(&RpcRequest::Status) {
                Ok(RpcPayload::Status(st)) => json!({ "connected": true, "status": st }),
                Ok(other) => json!({ "connected": true, "status": other }),
                Err(e) => json!({ "connected": false, "error": e.to_string() }),
            };
            let agent_version = agent["status"]["version"].as_str();
            Ok(json!({
                "service": "ai-mcp-dump",
                "version": env!("CARGO_PKG_VERSION"),
                "transport": client.config().describe(),
                "active_endpoint": client.active_endpoint(),
                "active_device": client.active_device(),
                "discovered_devices": client.discovered_devices(),
                "adb_devices": devices,
                "artifacts_dir": artifacts_dir.to_string_lossy(),
                "agent": agent,
                "versions": {
                    "mcp_server": env!("CARGO_PKG_VERSION"),
                    "agent": agent_version,
                    "in_sync": agent_version.map(|v| v == env!("CARGO_PKG_VERSION")),
                },
            }))
        }
        "list_processes" => {
            let req = RpcRequest::ListProcesses {
                filter: opt_str(map, "filter")?,
                package: opt_str(map, "package")?,
                uid: opt_u32(map, "uid")?,
                limit: opt_usize(map, "limit")?,
            };
            Ok(serde_json::to_value(client.call(&req)?)?)
        }
        "select_process" => {
            let req = RpcRequest::SelectProcess {
                pid: opt_u32(map, "pid")?,
                name: opt_str(map, "name")?,
            };
            Ok(serde_json::to_value(client.call(&req)?)?)
        }
        "list_maps" => {
            let req = RpcRequest::ListMaps {
                pid: opt_u32(map, "pid")?,
                filter: opt_str(map, "filter")?,
                perms: opt_str(map, "perms")?,
                offset: opt_usize(map, "offset")?,
                limit: opt_usize(map, "limit")?,
                summarize: opt_bool(map, "summarize")?,
            };
            Ok(serde_json::to_value(client.call(&req)?)?)
        }
        "read_memory" => {
            let req = RpcRequest::ReadMemory {
                pid: opt_u32(map, "pid")?,
                address: req_str(map, "address")?,
                size: req_usize(map, "size")?,
            };
            Ok(serde_json::to_value(client.call(&req)?)?)
        }
        "read_value" => {
            let kind_val = map
                .get("kind")
                .ok_or_else(|| anyhow::anyhow!("missing required argument 'kind'"))?;
            let kind: ValueKind = serde_json::from_value(kind_val.clone())?;
            let req = RpcRequest::ReadValue {
                pid: opt_u32(map, "pid")?,
                address: req_str(map, "address")?,
                kind,
                max_len: opt_usize(map, "max_len")?,
            };
            Ok(serde_json::to_value(client.call(&req)?)?)
        }
        "read_values" => {
            let addresses = map
                .get("addresses")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    anyhow::anyhow!("argument 'addresses' must be an array of hex strings")
                })?;
            ensure!(
                !addresses.is_empty() && addresses.len() <= MAX_BATCH_VALUES,
                "addresses must hold 1 to {MAX_BATCH_VALUES} entries"
            );
            let addresses = addresses
                .iter()
                .map(|a| {
                    a.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| anyhow::anyhow!("addresses entries must be hex strings"))
                })
                .collect::<Result<Vec<_>>>()?;
            let req = RpcRequest::ReadValues {
                pid: opt_u32(map, "pid")?,
                addresses,
                kind: parse_kind(map, "kind")?,
                max_len: opt_usize(map, "max_len")?,
            };
            Ok(serde_json::to_value(client.call(&req)?)?)
        }
        "read_pointer_chain" => {
            let offsets = match map.get("offsets") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|o| {
                        serde_json::from_value::<ChainOffset>(o.clone()).map_err(|e| {
                            anyhow::anyhow!("offsets entries must be integers or strings: {e}")
                        })
                    })
                    .collect::<Result<Vec<_>>>()?,
                Some(_) => anyhow::bail!("argument 'offsets' must be an array"),
            };
            let base = opt_str(map, "base")?;
            let module = opt_str(map, "module")?;
            ensure!(
                base.is_some() != module.is_some(),
                "provide exactly one of 'base' or 'module'"
            );
            let req = RpcRequest::ReadPointerChain {
                pid: opt_u32(map, "pid")?,
                base,
                module,
                module_offset: opt_str(map, "module_offset")?.map(ChainOffset::Text),
                offsets,
                kind: match map.get("kind") {
                    None | Some(Value::Null) => ValueKind::Ptr,
                    Some(_) => parse_kind(map, "kind")?,
                },
                max_len: opt_usize(map, "max_len")?,
            };
            Ok(serde_json::to_value(client.call(&req)?)?)
        }
        "write_memory" => {
            let req = RpcRequest::WriteMemory {
                pid: opt_u32(map, "pid")?,
                address: req_str(map, "address")?,
                data_hex: req_str(map, "data_hex")?,
            };
            Ok(serde_json::to_value(client.call(&req)?)?)
        }
        "scan_aob" => {
            let req = RpcRequest::ScanAob {
                pid: opt_u32(map, "pid")?,
                pattern: req_str(map, "pattern")?,
                module: opt_str(map, "module")?,
                perms: opt_str(map, "perms")?,
                start: opt_str(map, "start")?,
                end: opt_str(map, "end")?,
                limit: opt_usize(map, "limit")?,
            };
            Ok(serde_json::to_value(client.call(&req)?)?)
        }
        "scan_value" => {
            let compare = match map.get("compare") {
                None | Some(Value::Null) => ScanCompare::Eq,
                Some(v) => serde_json::from_value::<ScanCompare>(v.clone())?,
            };
            let req = RpcRequest::ScanValue {
                pid: opt_u32(map, "pid")?,
                kind: opt_kind(map, "kind")?,
                compare,
                value: opt_str(map, "value")?,
                value2: opt_str(map, "value2")?,
                module: opt_str(map, "module")?,
                perms: opt_str(map, "perms")?,
                start: opt_str(map, "start")?,
                end: opt_str(map, "end")?,
                session: opt_str(map, "session")?,
                aligned: opt_bool(map, "aligned")?,
                limit: opt_usize(map, "limit")?,
            };
            Ok(serde_json::to_value(client.call(&req)?)?)
        }
        "dump_module" => {
            let fix_elf = opt_bool(map, "fix_elf")?.unwrap_or(false);
            let pull = fix_elf || opt_bool(map, "pull")?.unwrap_or(false);
            let req = RpcRequest::DumpModule {
                pid: opt_u32(map, "pid")?,
                module: opt_str(map, "module")?,
                start: opt_str(map, "start")?,
                end: opt_str(map, "end")?,
                output_name: opt_str(map, "output_name")?,
            };
            let RpcPayload::DumpResult(meta) = client.call(&req)? else {
                anyhow::bail!("unexpected response from agent");
            };
            let mut result = serde_json::to_value(&meta)?;
            if pull {
                let local_dir = pull_dump(client, &meta, artifacts_dir)?;
                result["local_dir"] = json!(local_dir.to_string_lossy());
                result["local_file"] = json!(local_dir.join(&meta.label).to_string_lossy());
                if fix_elf {
                    // The dump itself is kept even when the image turns out not to be an ELF.
                    result["elf_repair"] = match fix_elf_file(&local_dir.join(&meta.label)) {
                        Ok(report) => json!({ "ok": true, "report": report }),
                        Err(e) => json!({ "ok": false, "error": e.to_string() }),
                    };
                }
            }
            Ok(result)
        }
        "fix_elf" => fix_elf_file(&PathBuf::from(req_str(map, "path")?)),
        "list_device_dumps" => Ok(serde_json::to_value(client.call(&RpcRequest::ListDumps)?)?),
        "delete_device_dump" => {
            let name = req_str(map, "name")?;
            Ok(serde_json::to_value(
                client.call(&RpcRequest::DeleteDump { name })?,
            )?)
        }
        "list_artifacts" => list_local_artifacts(artifacts_dir),
        other => anyhow::bail!("unknown tool: {other}"),
    }
}

fn pull_dump(
    client: &mut AgentClient,
    meta: &DumpMetadata,
    artifacts_dir: &Path,
) -> Result<PathBuf> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let session_dir = artifacts_dir.join(format!("{ts}_{}_{}", meta.pid, meta.label));
    fs::create_dir_all(&session_dir)?;
    let local_bin = session_dir.join(&meta.label);
    let mut file = File::create(&local_bin)?;

    let mut offset = 0u64;
    loop {
        let payload = client.call(&RpcRequest::ReadDumpChunk {
            device_path: meta.device_path.clone(),
            offset,
            size: MAX_PULL_CHUNK_BYTES,
        })?;
        let RpcPayload::DumpChunk {
            bytes_read,
            eof,
            data_b64,
            ..
        } = payload
        else {
            anyhow::bail!("unexpected chunk response");
        };
        if bytes_read > 0 {
            let chunk = base64::decode(&data_b64)?;
            ensure!(chunk.len() == bytes_read, "chunk length mismatch");
            file.write_all(&chunk)?;
            offset += bytes_read as u64;
        }
        if eof || bytes_read == 0 {
            break;
        }
    }
    file.sync_all()?;
    fs::write(
        session_dir.join("mapping.json"),
        serde_json::to_vec_pretty(meta)?,
    )?;
    Ok(session_dir)
}

fn list_local_artifacts(artifacts_dir: &Path) -> Result<Value> {
    if !artifacts_dir.exists() {
        return Ok(json!({ "artifacts_dir": artifacts_dir.to_string_lossy(), "sessions": [] }));
    }
    let mut sessions = Vec::new();
    for entry in fs::read_dir(artifacts_dir)? {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let mapping_path = path.join("mapping.json");
        let meta = fs::read_to_string(&mapping_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok());
        sessions.push(json!({
            "name": entry.file_name().to_string_lossy(),
            "dir": path.to_string_lossy(),
            "mapping": meta,
        }));
    }
    sessions.sort_by(|a, b| b["name"].as_str().cmp(&a["name"].as_str()));
    Ok(json!({
        "artifacts_dir": artifacts_dir.to_string_lossy(),
        "sessions": sessions,
    }))
}

fn fix_elf_file(image: &Path) -> Result<Value> {
    let mut bytes = fs::read(image)?;
    let report = elf::repair_elf(&mut bytes)?;
    fs::write(image, &bytes)?;
    Ok(serde_json::to_value(report)?)
}

fn parse_kind(map: &serde_json::Map<String, Value>, key: &str) -> Result<ValueKind> {
    opt_kind(map, key)?.ok_or_else(|| anyhow::anyhow!("missing required argument '{key}'"))
}

fn opt_kind(map: &serde_json::Map<String, Value>, key: &str) -> Result<Option<ValueKind>> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => Ok(Some(serde_json::from_value::<ValueKind>(v.clone())?)),
    }
}

fn req_str(map: &serde_json::Map<String, Value>, key: &str) -> Result<String> {
    opt_str(map, key)?.ok_or_else(|| anyhow::anyhow!("missing required argument '{key}'"))
}

fn opt_str(map: &serde_json::Map<String, Value>, key: &str) -> Result<Option<String>> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => anyhow::bail!("argument '{key}' must be a string"),
    }
}

fn opt_bool(map: &serde_json::Map<String, Value>, key: &str) -> Result<Option<bool>> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => anyhow::bail!("argument '{key}' must be a boolean"),
    }
}

fn opt_u64(map: &serde_json::Map<String, Value>, key: &str) -> Result<Option<u64>> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let v = n.as_u64().ok_or_else(|| {
                anyhow::anyhow!("argument '{key}' must be a non-negative integer")
            })?;
            Ok(Some(v))
        }
        Some(_) => anyhow::bail!("argument '{key}' must be an integer"),
    }
}

fn opt_u32(map: &serde_json::Map<String, Value>, key: &str) -> Result<Option<u32>> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let v = n
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("argument '{key}' must be a positive integer"))?;
            Ok(Some(u32::try_from(v)?))
        }
        Some(_) => anyhow::bail!("argument '{key}' must be an integer"),
    }
}

fn req_usize(map: &serde_json::Map<String, Value>, key: &str) -> Result<usize> {
    opt_usize(map, key)?.ok_or_else(|| anyhow::anyhow!("missing required argument '{key}'"))
}

fn opt_usize(map: &serde_json::Map<String, Value>, key: &str) -> Result<Option<usize>> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let v = n.as_u64().ok_or_else(|| {
                anyhow::anyhow!("argument '{key}' must be a non-negative integer")
            })?;
            Ok(Some(usize::try_from(v)?))
        }
        Some(_) => anyhow::bail!("argument '{key}' must be an integer"),
    }
}
