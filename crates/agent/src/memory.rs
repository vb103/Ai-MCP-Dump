use ai_dump_protocol::{AobHit, AobPattern, DumpMetadata, MapEntry, ProcessInfo};
use anyhow::Result;
use std::path::Path;

#[cfg(unix)]
use {
    ai_dump_protocol::{DumpSegmentMeta, find_matches, format_hex_addr, format_hex_spaced, parse_maps},
    anyhow::ensure,
    std::{
        fs::{self, File, OpenOptions},
        io::{Seek, SeekFrom, Write},
        os::unix::fs::FileExt,
    },
};

#[cfg(unix)]
const SCAN_CHUNK_BYTES: usize = 1024 * 1024;
#[cfg(unix)]
const DUMP_CHUNK_BYTES: usize = 256 * 1024;

#[cfg(unix)]
pub fn list_processes(filter: Option<&str>, limit: usize) -> Result<(Vec<ProcessInfo>, usize)> {
    let filter_lower = filter.map(|s| s.to_ascii_lowercase());
    let mut all = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let Ok(entry) = entry else { continue };
        let fname = entry.file_name();
        let bytes = fname.as_encoded_bytes();
        if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
            continue;
        }
        let Ok(pid) = fname.to_string_lossy().parse::<u32>() else {
            continue;
        };
        let proc_dir = entry.path();
        let name = fs::read_to_string(proc_dir.join("comm"))
            .map(|s| s.trim().to_owned())
            .unwrap_or_default();
        let cmdline = fs::read(proc_dir.join("cmdline"))
            .map(|raw| {
                raw.split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        let uid = fs::read_to_string(proc_dir.join("status"))
            .ok()
            .and_then(|st| {
                st.lines()
                    .find_map(|line| line.strip_prefix("Uid:"))
                    .and_then(|v| v.split_ascii_whitespace().next())
                    .and_then(|s| s.parse::<u32>().ok())
            });
        if name.is_empty() && cmdline.is_empty() {
            continue;
        }
        if let Some(ref f) = filter_lower {
            if !name.to_ascii_lowercase().contains(f) && !cmdline.to_ascii_lowercase().contains(f) {
                continue;
            }
        }
        all.push(ProcessInfo {
            pid,
            name,
            cmdline,
            uid,
        });
    }
    all.sort_by_key(|p| p.pid);
    let total = all.len();
    all.truncate(limit);
    Ok((all, total))
}

#[cfg(not(unix))]
pub fn list_processes(_filter: Option<&str>, _limit: usize) -> Result<(Vec<ProcessInfo>, usize)> {
    anyhow::bail!("process enumeration is only available on Linux/Android")
}

#[cfg(unix)]
pub fn read_process_info(pid: u32) -> Result<ProcessInfo> {
    let dir = format!("/proc/{pid}");
    ensure!(Path::new(&dir).exists(), "process {pid} not found");
    let name = fs::read_to_string(format!("{dir}/comm"))
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    let cmdline = fs::read(format!("{dir}/cmdline"))
        .map(|raw| {
            raw.split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let uid = fs::read_to_string(format!("{dir}/status"))
        .ok()
        .and_then(|st| {
            st.lines()
                .find_map(|line| line.strip_prefix("Uid:"))
                .and_then(|v| v.split_ascii_whitespace().next())
                .and_then(|s| s.parse::<u32>().ok())
        });
    Ok(ProcessInfo {
        pid,
        name,
        cmdline,
        uid,
    })
}

#[cfg(not(unix))]
pub fn read_process_info(_pid: u32) -> Result<ProcessInfo> {
    anyhow::bail!("process inspection is only available on Linux/Android")
}

#[cfg(unix)]
pub fn read_maps(pid: u32) -> Result<Vec<MapEntry>> {
    let text = fs::read_to_string(format!("/proc/{pid}/maps"))?;
    Ok(parse_maps(&text))
}

#[cfg(not(unix))]
pub fn read_maps(_pid: u32) -> Result<Vec<MapEntry>> {
    anyhow::bail!("reading /proc/<pid>/maps is only available on Linux/Android")
}

#[cfg(unix)]
fn process_vm_read(pid: u32, addr: u64, buf: &mut [u8]) -> Result<usize> {
    let local_iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let remote_iov = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let n = unsafe { libc::process_vm_readv(pid as libc::pid_t, &local_iov, 1, &remote_iov, 1, 0) };
    if n >= 0 {
        Ok(n as usize)
    } else {
        Err(std::io::Error::last_os_error().into())
    }
}

#[cfg(unix)]
fn process_vm_write(pid: u32, addr: u64, data: &[u8]) -> Result<usize> {
    let local_iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let remote_iov = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: data.len(),
    };
    let n =
        unsafe { libc::process_vm_writev(pid as libc::pid_t, &local_iov, 1, &remote_iov, 1, 0) };
    if n >= 0 {
        Ok(n as usize)
    } else {
        Err(std::io::Error::last_os_error().into())
    }
}

#[cfg(unix)]
pub fn read_memory(pid: u32, addr: u64, size: usize) -> Result<Vec<u8>> {
    ensure!(size > 0, "read size must be > 0");
    let mut buf = vec![0u8; size];
    if let Ok(n) = process_vm_read(pid, addr, &mut buf) {
        if n > 0 {
            buf.truncate(n);
            return Ok(buf);
        }
    }
    let file = File::open(format!("/proc/{pid}/mem"))?;
    let n = file.read_at(&mut buf, addr)?;
    ensure!(n > 0, "read returned 0 bytes at {}", format_hex_addr(addr));
    buf.truncate(n);
    Ok(buf)
}

#[cfg(not(unix))]
pub fn read_memory(_pid: u32, _addr: u64, _size: usize) -> Result<Vec<u8>> {
    anyhow::bail!("memory read is only available on Linux/Android")
}

#[cfg(unix)]
pub fn write_memory(pid: u32, addr: u64, data: &[u8]) -> Result<usize> {
    ensure!(!data.is_empty(), "write data must not be empty");
    if let Ok(n) = process_vm_write(pid, addr, data) {
        if n == data.len() {
            return Ok(n);
        }
    }
    let file = OpenOptions::new()
        .write(true)
        .open(format!("/proc/{pid}/mem"))?;
    let n = file.write_at(data, addr)?;
    ensure!(n > 0, "write returned 0 bytes at {}", format_hex_addr(addr));
    Ok(n)
}

#[cfg(not(unix))]
pub fn write_memory(_pid: u32, _addr: u64, _data: &[u8]) -> Result<usize> {
    anyhow::bail!("memory write is only available on Linux/Android")
}

#[cfg(unix)]
pub fn scan_aob(
    pid: u32,
    pattern: &AobPattern,
    module_filter: Option<&str>,
    perms_filter: Option<&str>,
    range_start: Option<u64>,
    range_end: Option<u64>,
    limit: usize,
) -> Result<(Vec<AobHit>, u64, bool)> {
    let entries = read_maps(pid)?;
    let mem_file = File::open(format!("/proc/{pid}/mem")).ok();
    let mod_lower = module_filter.map(|s| s.to_ascii_lowercase());
    let perms = perms_filter.unwrap_or("r");
    let overlap = pattern.len().saturating_sub(1);

    let mut hits = Vec::new();
    let mut scanned_bytes = 0u64;
    let mut truncated = false;
    let mut buf = vec![0u8; SCAN_CHUNK_BYTES + overlap];

    'regions: for region in entries {
        if !region.matches_perms(perms) {
            continue;
        }
        if let Some(ref f) = mod_lower {
            if !region.path.to_ascii_lowercase().contains(f) {
                continue;
            }
        }
        let start = range_start.map_or(region.start, |s| s.max(region.start));
        let end = range_end.map_or(region.end, |e| e.min(region.end));
        if end <= start || (end - start) < pattern.len() as u64 {
            continue;
        }

        let mut cur = start;
        let mut carry = 0usize;
        while cur < end {
            let remaining = (end - cur) as usize;
            let to_read = remaining.min(SCAN_CHUNK_BYTES);
            let slice = &mut buf[carry..carry + to_read];

            let read_n = process_vm_read(pid, cur, slice).ok().or_else(|| {
                mem_file.as_ref().and_then(|f| f.read_at(slice, cur).ok())
            });
            let Some(n) = read_n else {
                // Skip unreadable page/chunk rather than aborting the whole scan.
                carry = 0;
                cur = cur.saturating_add(to_read as u64);
                continue;
            };
            if n == 0 {
                carry = 0;
                cur = cur.saturating_add(to_read as u64);
                continue;
            }

            let window_start_addr = cur.saturating_sub(carry as u64);
            let valid = &buf[..carry + n];
            scanned_bytes = scanned_bytes.saturating_add(n as u64);

            let want = limit - hits.len();
            let offsets = find_matches(valid, pattern, want);
            for off in offsets {
                let hit_addr = window_start_addr + off as u64;
                let preview_end = (off + pattern.len().max(16)).min(valid.len());
                let module_name = region
                    .path
                    .rsplit('/')
                    .next()
                    .unwrap_or(&region.path)
                    .to_owned();
                hits.push(AobHit {
                    address: format_hex_addr(hit_addr),
                    module: module_name,
                    offset: format_hex_addr(hit_addr.saturating_sub(region.start)),
                    perms: region.perms.clone(),
                    preview: format_hex_spaced(&valid[off..preview_end]),
                });
                if hits.len() >= limit {
                    truncated = true;
                    break 'regions;
                }
            }

            let valid_len = carry + n;
            if valid_len >= overlap && overlap > 0 {
                buf.copy_within(valid_len - overlap..valid_len, 0);
                carry = overlap;
            } else {
                carry = 0;
            }
            cur = cur.saturating_add(n as u64);
        }
    }

    Ok((hits, scanned_bytes, truncated))
}

#[cfg(not(unix))]
pub fn scan_aob(
    _pid: u32,
    _pattern: &AobPattern,
    _module_filter: Option<&str>,
    _perms_filter: Option<&str>,
    _range_start: Option<u64>,
    _range_end: Option<u64>,
    _limit: usize,
) -> Result<(Vec<AobHit>, u64, bool)> {
    anyhow::bail!("AOB scan is only available on Linux/Android")
}

#[cfg(unix)]
pub fn dump_module_or_range(
    pid: u32,
    process_name: &str,
    module_filter: Option<&str>,
    range_start: Option<u64>,
    range_end: Option<u64>,
    dump_dir: &Path,
    output_name: Option<&str>,
) -> Result<DumpMetadata> {
    let entries = read_maps(pid)?;
    let selected: Vec<MapEntry> = if let Some(mod_name) = module_filter {
        let needle = mod_name.to_ascii_lowercase();
        let matched: Vec<MapEntry> = entries
            .into_iter()
            .filter(|e| e.path.to_ascii_lowercase().contains(&needle))
            .collect();
        ensure!(!matched.is_empty(), "no mappings matched module '{mod_name}'");
        matched
    } else if let (Some(start), Some(end)) = (range_start, range_end) {
        ensure!(end > start, "end address must exceed start address");
        let overlapping: Vec<MapEntry> = entries
            .into_iter()
            .filter(|e| e.end > start && e.start < end)
            .map(|mut e| {
                e.start = e.start.max(start);
                e.end = e.end.min(end);
                e.size = e.end - e.start;
                e
            })
            .collect();
        ensure!(!overlapping.is_empty(), "no mappings overlap requested range");
        overlapping
    } else {
        anyhow::bail!("specify either module name or both start and end addresses");
    };

    let base = selected.iter().map(|e| e.start).min().unwrap();
    let end = selected.iter().map(|e| e.end).max().unwrap();
    let total_size = end.saturating_sub(base);
    ensure!(total_size > 0, "empty dump range");
    ensure!(
        total_size <= 512 * 1024 * 1024,
        "dump size {} exceeds 512 MiB safety limit",
        total_size
    );

    let default_label = if let Some(m) = module_filter {
        m.rsplit('/').next().unwrap_or(m).to_owned()
    } else {
        format!("range_{:x}_{:x}.bin", base, end)
    };
    let raw_label = output_name.unwrap_or(&default_label);
    let safe_label: String = raw_label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    ensure!(!safe_label.is_empty(), "invalid output name");

    fs::create_dir_all(dump_dir)?;
    let out_name = format!("{pid}_{safe_label}");
    let out_path = dump_dir.join(&out_name);
    let meta_path = dump_dir.join(format!("{out_name}.meta.json"));

    let mut out_file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&out_path)?;
    out_file.set_len(total_size)?;

    let mem_file = File::open(format!("/proc/{pid}/mem")).ok();
    let mut chunk_buf = vec![0u8; DUMP_CHUNK_BYTES];
    let mut unreadable_regions = 0usize;
    let mut segments = Vec::with_capacity(selected.len());

    for seg in &selected {
        let file_offset = seg.start.saturating_sub(base);
        let mut readable = seg.is_readable();
        if readable {
            let mut cur = seg.start;
            while cur < seg.end {
                let to_read = ((seg.end - cur) as usize).min(DUMP_CHUNK_BYTES);
                let slice = &mut chunk_buf[..to_read];
                let read_n = process_vm_read(pid, cur, slice).ok().or_else(|| {
                    mem_file.as_ref().and_then(|f| f.read_at(slice, cur).ok())
                });
                match read_n {
                    Some(n) if n > 0 => {
                        out_file.seek(SeekFrom::Start(file_offset + (cur - seg.start)))?;
                        out_file.write_all(&slice[..n])?;
                        cur += n as u64;
                    }
                    _ => {
                        readable = false;
                        break;
                    }
                }
            }
        }
        if !readable {
            unreadable_regions += 1;
        }
        segments.push(DumpSegmentMeta {
            start: format_hex_addr(seg.start),
            end: format_hex_addr(seg.end),
            file_offset: format_hex_addr(file_offset),
            size: seg.size,
            perms: seg.perms.clone(),
            readable,
        });
    }
    out_file.sync_all()?;

    let meta = DumpMetadata {
        pid,
        process_name: process_name.to_owned(),
        label: safe_label,
        base_address: format_hex_addr(base),
        end_address: format_hex_addr(end),
        total_size,
        device_path: out_path.to_string_lossy().into_owned(),
        unreadable_regions,
        segments,
    };
    fs::write(&meta_path, serde_json::to_vec_pretty(&meta)?)?;
    Ok(meta)
}

#[cfg(not(unix))]
pub fn dump_module_or_range(
    _pid: u32,
    _process_name: &str,
    _module_filter: Option<&str>,
    _range_start: Option<u64>,
    _range_end: Option<u64>,
    _dump_dir: &Path,
    _output_name: Option<&str>,
) -> Result<DumpMetadata> {
    anyhow::bail!("module dumping is only available on Linux/Android")
}
