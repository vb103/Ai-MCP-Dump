use crate::{ksu, memory};
use ai_dump_protocol::{
    AgentStatus, AobPattern, BatchValue, ChainOffset, MAX_AOB_MATCHES, MAX_BATCH_VALUES,
    MAX_CHAIN_DEPTH, MAX_PULL_CHUNK_BYTES, MAX_READ_BYTES, MAX_SCAN_CANDIDATES, MAX_SCAN_HITS,
    MAX_WRITE_BYTES, MapEntry, RpcPayload, RpcRequest, RpcResponse, ScanCompare, ScanHit,
    ValueKind, base64, format_ascii_preview, format_hex_addr, format_hex_spaced, parse_hex_addr,
    parse_hex_bytes, parse_scan_operand, resolve_base_address, summarize_modules,
};
use anyhow::{Result, ensure};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

pub type SharedTarget = Arc<Mutex<Option<(u32, String)>>>;

/// Candidate sets kept for follow-up value scans, oldest first.
struct ScanStore {
    next_id: u64,
    sessions: Vec<(String, memory::ScanSession)>,
}

const MAX_SCAN_SESSIONS: usize = 8;

/// Shared by all client connections; the selected target process is global to the daemon,
/// so a reconnecting client keeps its selection.
pub struct AgentService {
    dump_dir: PathBuf,
    priv_sep_active: bool,
    shared_target: SharedTarget,
    token: Option<String>,
    scan_sessions: Mutex<ScanStore>,
    pub stop_requested: AtomicBool,
}

impl AgentService {
    pub fn new(
        dump_dir: PathBuf,
        priv_sep_active: bool,
        shared_target: SharedTarget,
        token: Option<String>,
    ) -> Self {
        Self {
            dump_dir,
            priv_sep_active,
            shared_target,
            token: token.filter(|s| !s.is_empty()),
            scan_sessions: Mutex::new(ScanStore {
                next_id: 0,
                sessions: Vec::new(),
            }),
            stop_requested: AtomicBool::new(false),
        }
    }

    pub fn requires_auth(&self) -> bool {
        self.token.is_some()
    }

    pub fn handle_authed(&self, req: RpcRequest, authenticated: &mut bool) -> RpcResponse {
        if let RpcRequest::Auth { token } = req {
            return match &self.token {
                None => {
                    *authenticated = true;
                    RpcResponse::Ok {
                        payload: RpcPayload::AuthOk,
                    }
                }
                Some(expected) if token == *expected => {
                    *authenticated = true;
                    RpcResponse::Ok {
                        payload: RpcPayload::AuthOk,
                    }
                }
                Some(_) => RpcResponse::Err {
                    message: "authentication failed: invalid token".to_owned(),
                },
            };
        }
        if !*authenticated && !matches!(req, RpcRequest::Ping) {
            return RpcResponse::Err {
                message: "authentication required; send auth token first".to_owned(),
            };
        }
        match self.dispatch(req) {
            Ok(payload) => RpcResponse::Ok { payload },
            Err(err) => RpcResponse::Err {
                message: err.to_string(),
            },
        }
    }

    fn active_target(&self) -> Option<(u32, String)> {
        self.shared_target.lock().ok().and_then(|g| g.clone())
    }

    fn resolve_pid(&self, requested: Option<u32>) -> Result<u32> {
        requested
            .or_else(|| self.active_target().map(|(pid, _)| pid))
            .ok_or_else(|| {
                anyhow::anyhow!("no target pid selected; call select_process or pass pid")
            })
    }

    fn dispatch(&self, req: RpcRequest) -> Result<RpcPayload> {
        match req {
            RpcRequest::Auth { .. } => Ok(RpcPayload::AuthOk),
            RpcRequest::Ping => Ok(RpcPayload::Pong),
            RpcRequest::Status => {
                let active = self.active_target();
                Ok(RpcPayload::Status(AgentStatus {
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                    arch: std::env::consts::ARCH.to_owned(),
                    os: std::env::consts::OS.to_owned(),
                    uid: ksu::current_uid(),
                    priv_sep_active: self.priv_sep_active,
                    ksu: ksu::query_status(false),
                    active_pid: active.as_ref().map(|(pid, _)| *pid),
                    active_name: active.map(|(_, name)| name),
                    dump_dir: self.dump_dir.to_string_lossy().into_owned(),
                }))
            }
            RpcRequest::Stop => {
                self.stop_requested.store(true, Ordering::Release);
                Ok(RpcPayload::Ack {
                    message: "stopping".to_owned(),
                })
            }
            RpcRequest::ListProcesses {
                filter,
                package,
                uid,
                limit,
            } => {
                let lim = limit.unwrap_or(200).clamp(1, 1000);
                let (processes, total) =
                    memory::list_processes(filter.as_deref(), package.as_deref(), uid, lim)?;
                Ok(RpcPayload::Processes { processes, total })
            }
            RpcRequest::SelectProcess { pid, name } => {
                let target_pid = if let Some(p) = pid {
                    p
                } else if let Some(ref n) = name {
                    let (matches, _) = memory::list_processes(Some(n), None, None, 20)?;
                    let exact = matches.iter().find(|p| {
                        p.name.eq_ignore_ascii_case(n) || p.cmdline.eq_ignore_ascii_case(n)
                    });
                    let chosen = exact
                        .or_else(|| matches.first())
                        .ok_or_else(|| anyhow::anyhow!("no process matched name '{n}'"))?;
                    chosen.pid
                } else {
                    anyhow::bail!("provide pid or name");
                };
                let info = memory::read_process_info(target_pid)?;
                let module_count = memory::read_maps(target_pid)
                    .map(|m| summarize_modules(&m).len())
                    .unwrap_or(0);
                let display_name = if !info.cmdline.is_empty() {
                    info.cmdline.clone()
                } else {
                    info.name.clone()
                };
                if let Ok(mut guard) = self.shared_target.lock() {
                    *guard = Some((info.pid, display_name));
                }
                Ok(RpcPayload::Selected {
                    process: info,
                    module_count,
                })
            }
            RpcRequest::ListMaps {
                pid,
                filter,
                perms,
                offset,
                limit,
                summarize,
            } => {
                let target_pid = self.resolve_pid(pid)?;
                let mut entries = memory::read_maps(target_pid)?;
                if let Some(ref p) = perms {
                    entries.retain(|e| e.matches_perms(p));
                }
                if let Some(ref f) = filter {
                    let needle = f.to_ascii_lowercase();
                    entries.retain(|e| e.path.to_ascii_lowercase().contains(&needle));
                }
                let modules = if summarize.unwrap_or(false) {
                    Some(summarize_modules(&entries))
                } else {
                    None
                };
                let total = entries.len();
                let off = offset.unwrap_or(0).min(total);
                let lim = limit.unwrap_or(100).clamp(1, 500);
                let page = entries.into_iter().skip(off).take(lim).collect();
                Ok(RpcPayload::Maps {
                    pid: target_pid,
                    total,
                    offset: off,
                    entries: page,
                    modules,
                })
            }
            RpcRequest::ReadMemory { pid, address, size } => {
                let target_pid = self.resolve_pid(pid)?;
                let addr = parse_hex_addr(&address)?;
                ensure!(
                    size > 0 && size <= MAX_READ_BYTES,
                    "read size must be between 1 and {MAX_READ_BYTES}"
                );
                let data = memory::read_memory(target_pid, addr, size)?;
                Ok(RpcPayload::Memory {
                    pid: target_pid,
                    address: format_hex_addr(addr),
                    bytes_read: data.len(),
                    hex: format_hex_spaced(&data),
                    ascii: format_ascii_preview(&data),
                    data_b64: base64::encode(&data),
                })
            }
            RpcRequest::ReadValue {
                pid,
                address,
                kind,
                max_len,
            } => {
                let target_pid = self.resolve_pid(pid)?;
                let addr = parse_hex_addr(&address)?;
                let size = kind.byte_size(max_len.unwrap_or(128));
                let data = memory::read_memory(target_pid, addr, size)?;
                let value = kind.decode(&data)?;
                Ok(RpcPayload::Value {
                    pid: target_pid,
                    address: format_hex_addr(addr),
                    value_kind: kind,
                    value,
                    raw_hex: format_hex_spaced(&data),
                })
            }
            RpcRequest::ReadValues {
                pid,
                addresses,
                kind,
                max_len,
            } => {
                let target_pid = self.resolve_pid(pid)?;
                ensure!(
                    !addresses.is_empty() && addresses.len() <= MAX_BATCH_VALUES,
                    "addresses must hold 1 to {MAX_BATCH_VALUES} entries"
                );
                let size = kind.byte_size(max_len.unwrap_or(128));
                let mut values = Vec::with_capacity(addresses.len());
                for text in &addresses {
                    let decoded = parse_hex_addr(text).and_then(|addr| {
                        let data = memory::read_memory(target_pid, addr, size)?;
                        Ok((addr, kind.decode(&data)?, data))
                    });
                    values.push(match decoded {
                        Ok((addr, value, data)) => BatchValue {
                            address: format_hex_addr(addr),
                            value: Some(value),
                            raw_hex: Some(format_hex_spaced(&data)),
                            error: None,
                        },
                        Err(err) => BatchValue {
                            address: text.trim().to_owned(),
                            value: None,
                            raw_hex: None,
                            error: Some(err.to_string()),
                        },
                    });
                }
                Ok(RpcPayload::Values {
                    pid: target_pid,
                    value_kind: kind,
                    values,
                })
            }
            RpcRequest::ReadPointerChain {
                pid,
                base,
                module,
                module_offset,
                offsets,
                kind,
                max_len,
            } => {
                let target_pid = self.resolve_pid(pid)?;
                ensure!(
                    offsets.len() <= MAX_CHAIN_DEPTH,
                    "pointer chain too deep ({} offsets, max {MAX_CHAIN_DEPTH})",
                    offsets.len()
                );
                let (base_addr, base_module) = match (base, module) {
                    (Some(b), None) => {
                        ensure!(
                            module_offset.is_none(),
                            "module_offset only applies together with 'module'"
                        );
                        (parse_hex_addr(&b)?, None)
                    }
                    (None, Some(m)) => {
                        let entries = memory::read_maps(target_pid)?;
                        let (start, name) = resolve_base_address(&entries, &m)
                            .ok_or_else(|| anyhow::anyhow!("no module matched '{m}'"))?;
                        let offset = module_offset.map(|o| o.parse()).transpose()?.unwrap_or(0);
                        (start.wrapping_add(offset as u64), Some(name))
                    }
                    _ => anyhow::bail!("provide exactly one of 'base' or 'module'"),
                };
                let offsets: Vec<i64> = offsets
                    .iter()
                    .map(ChainOffset::parse)
                    .collect::<Result<_>>()?;
                let (steps, address) = memory::read_pointer_chain(target_pid, base_addr, &offsets)?;
                let size = kind.byte_size(max_len.unwrap_or(128));
                let data = memory::read_memory(target_pid, address, size)?;
                Ok(RpcPayload::PointerChain {
                    pid: target_pid,
                    base: format_hex_addr(base_addr),
                    base_module,
                    steps,
                    address: format_hex_addr(address),
                    value_kind: kind,
                    value: kind.decode(&data)?,
                    raw_hex: format_hex_spaced(&data),
                })
            }
            RpcRequest::WriteMemory {
                pid,
                address,
                data_hex,
            } => {
                let target_pid = self.resolve_pid(pid)?;
                let addr = parse_hex_addr(&address)?;
                let data = parse_hex_bytes(&data_hex)?;
                ensure!(
                    data.len() <= MAX_WRITE_BYTES,
                    "write size exceeds {MAX_WRITE_BYTES} bytes"
                );
                let bytes_written = memory::write_memory(target_pid, addr, &data)?;
                Ok(RpcPayload::WriteResult {
                    pid: target_pid,
                    address: format_hex_addr(addr),
                    bytes_written,
                })
            }
            RpcRequest::ScanAob {
                pid,
                pattern,
                module,
                perms,
                start,
                end,
                limit,
            } => {
                let target_pid = self.resolve_pid(pid)?;
                let parsed = AobPattern::parse(&pattern)?;
                let start_addr = start.as_deref().map(parse_hex_addr).transpose()?;
                let end_addr = end.as_deref().map(parse_hex_addr).transpose()?;
                let lim = limit.unwrap_or(64).clamp(1, MAX_AOB_MATCHES);
                let (hits, scanned_bytes, truncated) = memory::scan_aob(
                    target_pid,
                    &parsed,
                    module.as_deref(),
                    perms.as_deref(),
                    start_addr,
                    end_addr,
                    lim,
                )?;
                Ok(RpcPayload::ScanHits {
                    pid: target_pid,
                    pattern: parsed.format(),
                    scanned_bytes,
                    hits,
                    truncated,
                })
            }
            RpcRequest::ScanValue {
                pid,
                kind,
                compare,
                value,
                value2,
                module,
                perms,
                start,
                end,
                session,
                aligned,
                limit,
            } => {
                let target_pid = self.resolve_pid(pid)?;
                let lim = limit.unwrap_or(100).clamp(1, MAX_SCAN_HITS);
                let mut store = self
                    .scan_sessions
                    .lock()
                    .map_err(|_| anyhow::anyhow!("scan session lock poisoned"))?;

                let (session_id, scanned_bytes) = match session {
                    Some(id) => {
                        let (_, session) = store
                            .sessions
                            .iter_mut()
                            .find(|(sid, _)| *sid == id)
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "unknown scan session '{id}'; run a first scan without 'session'"
                                )
                            })?;
                        ensure!(
                            session.pid == target_pid,
                            "scan session '{id}' belongs to pid {}, not {target_pid}",
                            session.pid
                        );
                        if let Some(k) = kind {
                            ensure!(
                                k == session.kind,
                                "scan session '{id}' holds {} values, not {k}",
                                session.kind
                            );
                        }
                        let (target, target2) = scan_targets(
                            session.kind,
                            compare,
                            value.as_deref(),
                            value2.as_deref(),
                        )?;
                        let scanned =
                            memory::filter_candidates(session, compare, &target, &target2)?;
                        (id, scanned)
                    }
                    None => {
                        let kind = kind
                            .ok_or_else(|| anyhow::anyhow!("the first scan needs a value kind"))?;
                        ensure!(
                            compare.needs_target(),
                            "the first scan needs a value comparison, not '{compare}'"
                        );
                        let (target, target2) =
                            scan_targets(kind, compare, value.as_deref(), value2.as_deref())?;
                        let spec = memory::ScanSpec {
                            kind,
                            compare,
                            target,
                            target2,
                            module_filter: module,
                            perms: perms.unwrap_or_else(|| "r".to_owned()),
                            range_start: start.as_deref().map(parse_hex_addr).transpose()?,
                            range_end: end.as_deref().map(parse_hex_addr).transpose()?,
                            aligned: aligned.unwrap_or(true),
                        };
                        let outcome = memory::scan_value(target_pid, &spec, MAX_SCAN_CANDIDATES)?;
                        store.next_id += 1;
                        let id = format!("{target_pid}-{}", store.next_id);
                        if store.sessions.len() == MAX_SCAN_SESSIONS {
                            store.sessions.remove(0);
                        }
                        store.sessions.push((id.clone(), outcome.session));
                        (id, outcome.scanned_bytes)
                    }
                };

                let (_, session) = store
                    .sessions
                    .iter()
                    .find(|(sid, _)| *sid == session_id)
                    .ok_or_else(|| anyhow::anyhow!("scan session '{session_id}' was dropped"))?;
                let total = session.addresses.len();
                let entries = if total > 0 {
                    memory::read_maps(target_pid)?
                } else {
                    Vec::new()
                };
                let hits = scan_hits(session, &entries, lim)?;
                Ok(RpcPayload::ScanValues {
                    pid: target_pid,
                    session: session_id,
                    value_kind: session.kind,
                    compare,
                    scanned_bytes,
                    total,
                    hits,
                    truncated: total > lim,
                    capped: session.capped,
                })
            }
            RpcRequest::DumpModule {
                pid,
                module,
                start,
                end,
                output_name,
            } => {
                let target_pid = self.resolve_pid(pid)?;
                let info = memory::read_process_info(target_pid)?;
                let proc_name = if !info.cmdline.is_empty() {
                    info.cmdline
                } else {
                    info.name
                };
                let start_addr = start.as_deref().map(parse_hex_addr).transpose()?;
                let end_addr = end.as_deref().map(parse_hex_addr).transpose()?;
                let meta = memory::dump_module_or_range(
                    target_pid,
                    &proc_name,
                    module.as_deref(),
                    start_addr,
                    end_addr,
                    &self.dump_dir,
                    output_name.as_deref(),
                )?;
                Ok(RpcPayload::DumpResult(meta))
            }
            RpcRequest::ReadDumpChunk {
                device_path,
                offset,
                size,
            } => {
                let want = size.clamp(1, MAX_PULL_CHUNK_BYTES);
                let canon_file = memory::resolve_in_dump_dir(&self.dump_dir, &device_path)?;
                let mut file = File::open(&canon_file)?;
                let total_size = file.metadata()?.len();
                ensure!(offset <= total_size, "chunk offset past end of file");
                file.seek(SeekFrom::Start(offset))?;
                let mut buf = vec![0u8; want];
                let n = file.read(&mut buf)?;
                buf.truncate(n);
                let eof = offset.saturating_add(n as u64) >= total_size;
                Ok(RpcPayload::DumpChunk {
                    offset,
                    bytes_read: n,
                    total_size,
                    eof,
                    data_b64: base64::encode(&buf),
                })
            }
            RpcRequest::ListDumps => Ok(RpcPayload::Dumps {
                dump_dir: self.dump_dir.to_string_lossy().into_owned(),
                dumps: memory::list_dumps(&self.dump_dir)?,
            }),
            RpcRequest::DeleteDump { name } => {
                ensure!(
                    !name.ends_with(".meta.json"),
                    "pass the dump name without the .meta.json suffix"
                );
                memory::delete_dump(&self.dump_dir, &name)?;
                Ok(RpcPayload::Ack {
                    message: format!("deleted {name}"),
                })
            }
        }
    }
}

fn scan_targets(
    kind: ValueKind,
    compare: ScanCompare,
    value: Option<&str>,
    value2: Option<&str>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let target = if compare.needs_target() {
        let text = value.ok_or_else(|| anyhow::anyhow!("compare '{compare}' needs a value"))?;
        parse_scan_operand(kind, text)?
    } else {
        Vec::new()
    };
    let target2 = if compare.needs_target2() {
        let text = value2.ok_or_else(|| anyhow::anyhow!("compare 'between' needs value2"))?;
        parse_scan_operand(kind, text)?
    } else {
        Vec::new()
    };
    Ok((target, target2))
}

fn scan_hits(
    session: &memory::ScanSession,
    entries: &[MapEntry],
    limit: usize,
) -> Result<Vec<ScanHit>> {
    let size = session.size;
    let mut hits = Vec::with_capacity(session.addresses.len().min(limit));
    for (i, &addr) in session.addresses.iter().take(limit).enumerate() {
        let raw = &session.values[i * size..(i + 1) * size];
        let (module, perms) = memory::find_region(entries, addr)
            .map(|r| {
                (
                    r.path.rsplit('/').next().unwrap_or(&r.path).to_owned(),
                    r.perms.clone(),
                )
            })
            .unwrap_or_default();
        hits.push(ScanHit {
            address: format_hex_addr(addr),
            module,
            perms,
            value: session.kind.decode(raw)?,
            raw_hex: format_hex_spaced(raw),
        });
    }
    Ok(hits)
}
