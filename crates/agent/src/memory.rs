use ai_dump_protocol::{
    AobHit, AobPattern, ChainStep, DumpEntry, DumpMetadata, MapEntry, ProcessInfo, ScanCompare,
    ValueKind,
};
use anyhow::{Context, Result};
use std::{fs, path::Path, time::UNIX_EPOCH};

#[cfg(any(unix, test))]
use {
    ai_dump_protocol::{find_matches, format_hex_addr, format_hex_spaced, scan_match},
    std::ops::Range,
};

#[cfg(unix)]
use {
    ai_dump_protocol::{DumpSegmentMeta, parse_maps},
    anyhow::ensure,
    std::{
        fs::{File, OpenOptions},
        io::{Seek, SeekFrom, Write},
        os::unix::fs::FileExt,
    },
};

#[cfg(any(unix, test))]
const SCAN_CHUNK_BYTES: usize = 1024 * 1024;
#[cfg(any(unix, test))]
const PAGE_BYTES: usize = 4096;
#[cfg(unix)]
const DUMP_CHUNK_BYTES: usize = 256 * 1024;

/// Candidate set kept between the first value scan and the scans that narrow it.
pub struct ScanSession {
    pub pid: u32,
    pub kind: ValueKind,
    pub size: usize,
    /// Candidate addresses in ascending order.
    pub addresses: Vec<u64>,
    /// `size` little-endian bytes per candidate, as read by the most recent scan.
    pub values: Vec<u8>,
    /// The first scan found more matches than the session keeps, so the candidate set is a
    /// prefix of the matching addresses rather than all of them.
    pub capped: bool,
}

pub struct ScanOutcome {
    pub session: ScanSession,
    pub scanned_bytes: u64,
}

/// What a first value scan looks for.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct ScanSpec {
    pub kind: ValueKind,
    pub compare: ScanCompare,
    pub target: Vec<u8>,
    pub target2: Vec<u8>,
    pub module_filter: Option<String>,
    pub perms: String,
    pub range_start: Option<u64>,
    pub range_end: Option<u64>,
    pub aligned: bool,
}

/// Returns the package a process belongs to: the cmdline up to its first `:` or space.
#[cfg(unix)]
fn process_package(cmdline: &str) -> &str {
    cmdline
        .split_once(':')
        .map_or(cmdline, |(package, _)| package)
        .split(' ')
        .next()
        .unwrap_or("")
}

#[cfg(unix)]
pub fn list_processes(
    filter: Option<&str>,
    package: Option<&str>,
    uid: Option<u32>,
    limit: usize,
) -> Result<(Vec<ProcessInfo>, usize)> {
    let filter_lower = filter.map(|s| s.to_ascii_lowercase());
    let package_lower = package.map(|s| s.to_ascii_lowercase());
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
        let proc_uid = uid_from_status(&proc_dir);
        if name.is_empty() && cmdline.is_empty() {
            continue;
        }
        if let Some(ref f) = filter_lower {
            if !name.to_ascii_lowercase().contains(f) && !cmdline.to_ascii_lowercase().contains(f) {
                continue;
            }
        }
        if let Some(ref p) = package_lower {
            if !name.eq_ignore_ascii_case(p) && !process_package(&cmdline).eq_ignore_ascii_case(p) {
                continue;
            }
        }
        if uid.is_some() && uid != proc_uid {
            continue;
        }
        all.push(ProcessInfo {
            pid,
            name,
            cmdline,
            uid: proc_uid,
        });
    }
    all.sort_by_key(|p| p.pid);
    let total = all.len();
    all.truncate(limit);
    Ok((all, total))
}

#[cfg(not(unix))]
pub fn list_processes(
    _filter: Option<&str>,
    _package: Option<&str>,
    _uid: Option<u32>,
    _limit: usize,
) -> Result<(Vec<ProcessInfo>, usize)> {
    anyhow::bail!("process enumeration is only available on Linux/Android")
}

#[cfg(unix)]
fn uid_from_status(proc_dir: &Path) -> Option<u32> {
    fs::read_to_string(proc_dir.join("status"))
        .ok()
        .and_then(|st| {
            st.lines()
                .find_map(|line| line.strip_prefix("Uid:"))
                .and_then(|v| v.split_ascii_whitespace().next())
                .and_then(|s| s.parse::<u32>().ok())
        })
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

/// Reads `[addr, addr + buf.len())` into `buf` and reports the readable sub-ranges. A span that
/// cannot be read in one call is retried page by page, so one unreadable page does not hide the
/// rest of the span.
#[cfg(any(unix, test))]
fn read_span<R>(read: &mut R, addr: u64, buf: &mut [u8], runs: &mut Vec<Range<usize>>)
where
    R: FnMut(u64, &mut [u8]) -> Option<usize>,
{
    runs.clear();
    let mut pos = 0usize;
    let mut run_start: Option<usize> = None;
    if let Some(n) = read(addr, buf) {
        run_start = Some(0);
        pos = n;
    }
    while pos < buf.len() {
        let page_left = PAGE_BYTES as u64 - (addr + pos as u64) % PAGE_BYTES as u64;
        let piece = (page_left as usize).min(buf.len() - pos);
        match read(addr + pos as u64, &mut buf[pos..pos + piece]) {
            Some(n) => {
                run_start.get_or_insert(pos);
                pos += n;
            }
            None => {
                if let Some(s) = run_start.take() {
                    runs.push(s..pos);
                }
                pos += piece;
            }
        }
    }
    if let Some(s) = run_start {
        runs.push(s..buf.len());
    }
}

#[cfg(any(unix, test))]
fn scan_aob_with<R>(
    read: &mut R,
    entries: &[MapEntry],
    pattern: &AobPattern,
    module_filter: Option<&str>,
    perms_filter: Option<&str>,
    range_start: Option<u64>,
    range_end: Option<u64>,
    limit: usize,
) -> (Vec<AobHit>, u64, bool)
where
    R: FnMut(u64, &mut [u8]) -> Option<usize>,
{
    let mod_lower = module_filter.map(|s| s.to_ascii_lowercase());
    let perms = perms_filter.unwrap_or("r");
    let overlap = pattern.len().saturating_sub(1);

    let mut hits = Vec::new();
    let mut scanned_bytes = 0u64;
    let mut truncated = false;
    let mut buf = vec![0u8; SCAN_CHUNK_BYTES + overlap];
    let mut runs: Vec<Range<usize>> = Vec::new();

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
        let module_name = region
            .path
            .rsplit('/')
            .next()
            .unwrap_or(&region.path)
            .to_owned();

        let mut cur = start;
        let mut carry = 0usize;
        while cur < end {
            let to_read = ((end - cur) as usize).min(SCAN_CHUNK_BYTES);
            let window_start_addr = cur.saturating_sub(carry as u64);
            read_span(read, cur, &mut buf[carry..carry + to_read], &mut runs);

            let mut valid_len = carry;
            for (i, run) in runs.iter().enumerate() {
                // The carry belongs to the previous span, so it only joins a run that starts at
                // the very beginning of this one.
                let run_start = if i == 0 && run.start == 0 {
                    0
                } else {
                    carry + run.start
                };
                let run_end = carry + run.end;
                valid_len = run_end;
                scanned_bytes = scanned_bytes.saturating_add(run.len() as u64);

                // One match over the limit is requested so `truncated` only reports a real cut.
                for off in find_matches(&buf[run_start..run_end], pattern, limit - hits.len() + 1) {
                    if hits.len() == limit {
                        truncated = true;
                        break 'regions;
                    }
                    let at = run_start + off;
                    let hit_addr = window_start_addr + at as u64;
                    let preview_end = (at + pattern.len().max(16)).min(run_end);
                    hits.push(AobHit {
                        address: format_hex_addr(hit_addr),
                        module: module_name.clone(),
                        offset: format_hex_addr(hit_addr.saturating_sub(region.start)),
                        perms: region.perms.clone(),
                        preview: format_hex_spaced(&buf[at..preview_end]),
                    });
                }
            }

            if runs.last().is_some_and(|r| r.end == to_read) && valid_len > overlap {
                buf.copy_within(valid_len - overlap..valid_len, 0);
                carry = overlap;
            } else {
                carry = 0;
            }
            cur = cur.saturating_add(to_read as u64);
        }
    }

    (hits, scanned_bytes, truncated)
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
    let mut read = memory_reader(pid);
    Ok(scan_aob_with(
        &mut read,
        &entries,
        pattern,
        module_filter,
        perms_filter,
        range_start,
        range_end,
        limit,
    ))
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

#[cfg(any(unix, test))]
fn scan_value_with<R>(
    read: &mut R,
    entries: &[MapEntry],
    spec: &ScanSpec,
    max_candidates: usize,
) -> Result<ScanOutcome>
where
    R: FnMut(u64, &mut [u8]) -> Option<usize>,
{
    let size = spec
        .kind
        .scan_size()
        .ok_or_else(|| anyhow::anyhow!("{} values cannot be scanned", spec.kind))?;
    let exact =
        spec.compare == ScanCompare::Eq && !matches!(spec.kind, ValueKind::F32 | ValueKind::F64);
    let overlap = size - 1;
    let mod_lower = spec.module_filter.as_ref().map(|s| s.to_ascii_lowercase());

    let mut addresses = Vec::new();
    let mut values = Vec::new();
    let mut scanned_bytes = 0u64;
    let mut capped = false;
    let mut buf = vec![0u8; SCAN_CHUNK_BYTES + overlap];
    let mut runs: Vec<Range<usize>> = Vec::new();

    'regions: for region in entries {
        if !region.matches_perms(&spec.perms) {
            continue;
        }
        if let Some(ref f) = mod_lower {
            if !region.path.to_ascii_lowercase().contains(f) {
                continue;
            }
        }
        let start = spec
            .range_start
            .map_or(region.start, |s| s.max(region.start));
        let end = spec.range_end.map_or(region.end, |e| e.min(region.end));
        if end <= start || (end - start) < size as u64 {
            continue;
        }

        let mut cur = start;
        while cur < end {
            let remaining = (end - cur) as usize;
            // Each span owns the candidate starts below `owned`; the `overlap` tail is only
            // there so a value that straddles the boundary is still complete.
            let owned = remaining.min(SCAN_CHUNK_BYTES);
            let span_len = remaining.min(SCAN_CHUNK_BYTES + overlap);
            read_span(read, cur, &mut buf[..span_len], &mut runs);

            for run in &runs {
                scanned_bytes = scanned_bytes
                    .saturating_add(run.end.min(owned).saturating_sub(run.start) as u64);
                let last = run.end.saturating_sub(overlap).min(owned);
                let mut at = if spec.aligned {
                    let skew = (cur + run.start as u64) % size as u64;
                    run.start + ((size as u64 - skew) % size as u64) as usize
                } else {
                    run.start
                };
                while at < last {
                    let bytes = &buf[at..at + size];
                    let hit = if exact {
                        bytes == spec.target
                    } else {
                        scan_match(spec.kind, spec.compare, bytes, &spec.target, &spec.target2)
                    };
                    if hit {
                        if addresses.len() == max_candidates {
                            capped = true;
                            break 'regions;
                        }
                        addresses.push(cur + at as u64);
                        values.extend_from_slice(bytes);
                    }
                    at += if spec.aligned { size } else { 1 };
                }
            }
            cur = cur.saturating_add(owned as u64);
        }
    }

    Ok(ScanOutcome {
        session: ScanSession {
            pid: 0,
            kind: spec.kind,
            size,
            addresses,
            values,
            capped,
        },
        scanned_bytes,
    })
}

#[cfg(unix)]
pub fn scan_value(pid: u32, spec: &ScanSpec, max_candidates: usize) -> Result<ScanOutcome> {
    let entries = read_maps(pid)?;
    let mut read = memory_reader(pid);
    let mut outcome = scan_value_with(&mut read, &entries, spec, max_candidates)?;
    outcome.session.pid = pid;
    Ok(outcome)
}

#[cfg(not(unix))]
pub fn scan_value(_pid: u32, _spec: &ScanSpec, _max_candidates: usize) -> Result<ScanOutcome> {
    anyhow::bail!("value scan is only available on Linux/Android")
}

/// Re-reads every candidate of `session`, keeps the ones matching `compare`, and stores the
/// values just read. Returns the number of bytes read from the target.
#[cfg(any(unix, test))]
fn filter_candidates_with<R>(
    read: &mut R,
    session: &mut ScanSession,
    compare: ScanCompare,
    target: &[u8],
    target2: &[u8],
) -> u64
where
    R: FnMut(u64, &mut [u8]) -> Option<usize>,
{
    let count = session.addresses.len();
    let size = session.size;
    let mut current = vec![0u8; count * size];
    let mut readable = vec![false; count];
    let scanned_bytes = read_values_at(read, &session.addresses, size, &mut current, &mut readable);

    let mut addresses = Vec::with_capacity(count);
    let mut values = Vec::with_capacity(count * size);
    for i in 0..count {
        if !readable[i] {
            continue;
        }
        let now = &current[i * size..(i + 1) * size];
        let previous = &session.values[i * size..(i + 1) * size];
        let keep = match compare {
            ScanCompare::Changed => now != previous,
            ScanCompare::Unchanged => now == previous,
            _ => scan_match(session.kind, compare, now, target, target2),
        };
        if keep {
            addresses.push(session.addresses[i]);
            values.extend_from_slice(now);
        }
    }
    session.addresses = addresses;
    session.values = values;
    scanned_bytes
}

#[cfg(unix)]
pub fn filter_candidates(
    session: &mut ScanSession,
    compare: ScanCompare,
    target: &[u8],
    target2: &[u8],
) -> Result<u64> {
    let mut read = memory_reader(session.pid);
    Ok(filter_candidates_with(
        &mut read, session, compare, target, target2,
    ))
}

#[cfg(not(unix))]
pub fn filter_candidates(
    _session: &mut ScanSession,
    _compare: ScanCompare,
    _target: &[u8],
    _target2: &[u8],
) -> Result<u64> {
    anyhow::bail!("value scan is only available on Linux/Android")
}

/// Reads `size` bytes at each address into `out` (`size` bytes per address) and marks which
/// addresses could be read. Addresses are grouped by page so dense candidate sets cost one read
/// per page. Returns the number of bytes read from the target.
#[cfg(any(unix, test))]
fn read_values_at<R>(
    read: &mut R,
    addresses: &[u64],
    size: usize,
    out: &mut [u8],
    readable: &mut [bool],
) -> u64
where
    R: FnMut(u64, &mut [u8]) -> Option<usize>,
{
    let mut page = vec![0u8; PAGE_BYTES];
    let mut runs: Vec<Range<usize>> = Vec::new();
    let mut scanned_bytes = 0u64;
    let mut i = 0;
    while i < addresses.len() {
        let block = addresses[i] & !(PAGE_BYTES as u64 - 1);
        let mut j = i + 1;
        while j < addresses.len() && addresses[j] & !(PAGE_BYTES as u64 - 1) == block {
            j += 1;
        }
        read_span(read, block, &mut page, &mut runs);
        scanned_bytes =
            scanned_bytes.saturating_add(runs.iter().map(|r| r.len() as u64).sum::<u64>());
        for (k, &address) in addresses.iter().enumerate().take(j).skip(i) {
            let at = (address - block) as usize;
            let slot = &mut out[k * size..(k + 1) * size];
            if at + size <= PAGE_BYTES {
                readable[k] = runs.iter().any(|r| r.start <= at && at + size <= r.end);
                if readable[k] {
                    slot.copy_from_slice(&page[at..at + size]);
                }
            } else {
                // The value straddles two pages; read it on its own.
                readable[k] = read(address, slot) == Some(size);
                scanned_bytes += (size * readable[k] as usize) as u64;
            }
        }
        i = j;
    }
    scanned_bytes
}

#[cfg(unix)]
fn memory_reader(pid: u32) -> impl FnMut(u64, &mut [u8]) -> Option<usize> {
    let mem_file = File::open(format!("/proc/{pid}/mem")).ok();
    move |addr, buf| {
        process_vm_read(pid, addr, buf)
            .ok()
            .or_else(|| mem_file.as_ref().and_then(|f| f.read_at(buf, addr).ok()))
            .filter(|&n| n > 0)
    }
}

/// Returns the mapping that contains `addr`.
pub fn find_region(entries: &[MapEntry], addr: u64) -> Option<&MapEntry> {
    entries.iter().find(|e| e.start <= addr && addr < e.end)
}

#[cfg(unix)]
pub fn read_pointer_chain(pid: u32, base: u64, offsets: &[i64]) -> Result<(Vec<ChainStep>, u64)> {
    let mut steps = Vec::with_capacity(offsets.len());
    let mut addr = base;
    for (i, &offset) in offsets.iter().enumerate() {
        let data = read_memory(pid, addr, 8)?;
        ensure!(
            data.len() >= 8,
            "short pointer read at {}",
            format_hex_addr(addr)
        );
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&data[..8]);
        let pointer = u64::from_le_bytes(raw);
        ensure!(
            pointer != 0,
            "null pointer at step {i} ({})",
            format_hex_addr(addr)
        );
        steps.push(ChainStep {
            address: format_hex_addr(addr),
            pointer: format_hex_addr(pointer),
        });
        addr = pointer.wrapping_add(offset as u64);
    }
    Ok((steps, addr))
}

#[cfg(not(unix))]
pub fn read_pointer_chain(
    _pid: u32,
    _base: u64,
    _offsets: &[i64],
) -> Result<(Vec<ChainStep>, u64)> {
    anyhow::bail!("pointer chains are only available on Linux/Android")
}

pub fn resolve_in_dump_dir(dump_dir: &Path, name: &str) -> Result<std::path::PathBuf> {
    let canon_dir = fs::canonicalize(dump_dir)?;
    let canon_file = fs::canonicalize(dump_dir.join(name))
        .with_context(|| format!("dump '{name}' not found in {}", dump_dir.display()))?;
    anyhow::ensure!(
        canon_file.starts_with(&canon_dir),
        "refusing to access outside dump directory"
    );
    anyhow::ensure!(canon_file.is_file(), "'{name}' is not a file");
    Ok(canon_file)
}

pub fn list_dumps(dump_dir: &Path) -> Result<Vec<DumpEntry>> {
    let mut dumps = Vec::new();
    let Ok(entries) = fs::read_dir(dump_dir) else {
        return Ok(dumps);
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".meta.json"))
        else {
            continue;
        };
        let Ok(raw) = fs::read(&path) else { continue };
        let Ok(metadata) = serde_json::from_slice::<DumpMetadata>(&raw) else {
            continue;
        };
        let modified_epoch = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        dumps.push(DumpEntry {
            name: name.to_owned(),
            size: metadata.total_size,
            modified_epoch,
            metadata: Some(metadata),
        });
    }
    dumps.sort_by(|a, b| {
        b.modified_epoch
            .cmp(&a.modified_epoch)
            .then(a.name.cmp(&b.name))
    });
    Ok(dumps)
}

pub fn delete_dump(dump_dir: &Path, name: &str) -> Result<()> {
    let dump = resolve_in_dump_dir(dump_dir, name)?;
    let meta = resolve_in_dump_dir(dump_dir, &format!("{name}.meta.json")).ok();
    fs::remove_file(&dump)?;
    if let Some(meta) = meta {
        fs::remove_file(meta)?;
    }
    Ok(())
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
        ensure!(
            !matched.is_empty(),
            "no mappings matched module '{mod_name}'"
        );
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
        ensure!(
            !overlapping.is_empty(),
            "no mappings overlap requested range"
        );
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
                let read_n = process_vm_read(pid, cur, slice)
                    .ok()
                    .or_else(|| mem_file.as_ref().and_then(|f| f.read_at(slice, cur).ok()));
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

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x70a0_0000_0000;
    const PAGE: u64 = PAGE_BYTES as u64;

    /// Process memory backed by a byte image; a read touching a page in `unreadable` fails the
    /// way `process_vm_readv` does.
    struct FakeMemory {
        image: Vec<u8>,
        unreadable: Vec<u64>,
    }

    impl FakeMemory {
        fn new(len: usize) -> Self {
            Self {
                image: vec![0; len],
                unreadable: Vec::new(),
            }
        }

        fn put(&mut self, offset: usize, bytes: &[u8]) {
            self.image[offset..offset + bytes.len()].copy_from_slice(bytes);
        }

        fn reader(&mut self) -> impl FnMut(u64, &mut [u8]) -> Option<usize> + '_ {
            move |addr, buf| {
                let start = addr.checked_sub(BASE)? as usize;
                if start >= self.image.len() {
                    return None;
                }
                // Like process_vm_readv, a read stops at the first unreadable page it reaches.
                let mut n = buf.len().min(self.image.len() - start);
                for &page in &self.unreadable {
                    let page_start = (page - BASE) as usize;
                    if page_start <= start {
                        if start < page_start + PAGE_BYTES {
                            return None;
                        }
                    } else {
                        n = n.min(page_start - start);
                    }
                }
                buf[..n].copy_from_slice(&self.image[start..start + n]);
                Some(n)
            }
        }
    }

    fn region(start: u64, end: u64, perms: &str, path: &str) -> MapEntry {
        MapEntry {
            start: BASE + start,
            end: BASE + end,
            size: end - start,
            perms: perms.to_owned(),
            offset: 0,
            dev: "00:00".to_owned(),
            inode: 0,
            path: path.to_owned(),
        }
    }

    fn scan_spec(kind: ValueKind, compare: ScanCompare, target: &[u8], aligned: bool) -> ScanSpec {
        ScanSpec {
            kind,
            compare,
            target: target.to_vec(),
            target2: Vec::new(),
            module_filter: None,
            perms: "r".to_owned(),
            range_start: None,
            range_end: None,
            aligned,
        }
    }

    #[test]
    fn read_span_reports_runs_around_unreadable_pages() {
        let mut mem = FakeMemory::new(3 * PAGE_BYTES);
        mem.put(0, b"first");
        mem.put(2 * PAGE_BYTES, b"third");
        mem.unreadable.push(BASE + PAGE);

        let mut buf = vec![0u8; 3 * PAGE_BYTES];
        let mut runs = Vec::new();
        read_span(&mut mem.reader(), BASE, &mut buf, &mut runs);
        assert_eq!(runs, vec![0..PAGE_BYTES, 2 * PAGE_BYTES..3 * PAGE_BYTES]);
        assert_eq!(&buf[..5], b"first");
        assert_eq!(&buf[2 * PAGE_BYTES..2 * PAGE_BYTES + 5], b"third");

        // A span that starts mid-page and ends in the unreadable page.
        let mut runs = Vec::new();
        read_span(
            &mut mem.reader(),
            BASE + PAGE - 8,
            &mut buf[..16],
            &mut runs,
        );
        assert_eq!(runs, vec![0..8]);
    }

    #[test]
    fn aob_scan_finds_matches_across_chunks_and_gaps() {
        let mut mem = FakeMemory::new(2 * SCAN_CHUNK_BYTES);
        let pattern = AobPattern::parse("DE AD ?? EF").unwrap();
        let straddle = SCAN_CHUNK_BYTES - 2;
        mem.put(straddle, &[0xDE, 0xAD, 0x11, 0xEF]);
        mem.put(
            SCAN_CHUNK_BYTES + 3 * PAGE_BYTES as usize,
            &[0xDE, 0xAD, 0x22, 0xEF],
        );
        mem.unreadable
            .push(BASE + SCAN_CHUNK_BYTES as u64 + 2 * PAGE);

        let entries = [region(
            0,
            2 * SCAN_CHUNK_BYTES as u64,
            "r-xp",
            "/data/libUE4.so",
        )];
        let (hits, scanned, truncated) = scan_aob_with(
            &mut mem.reader(),
            &entries,
            &pattern,
            None,
            None,
            None,
            None,
            64,
        );

        let addrs: Vec<u64> = hits
            .iter()
            .map(|h| u64::from_str_radix(&h.address[2..], 16).unwrap())
            .collect();
        assert_eq!(
            addrs,
            vec![
                BASE + straddle as u64,
                BASE + SCAN_CHUNK_BYTES as u64 + 3 * PAGE
            ]
        );
        assert_eq!(hits[0].module, "libUE4.so");
        assert_eq!(hits[0].offset, format_hex_addr(straddle as u64));
        assert!(!truncated);
        assert_eq!(scanned, 2 * SCAN_CHUNK_BYTES as u64 - PAGE);

        let (limited, _, truncated) = scan_aob_with(
            &mut mem.reader(),
            &entries,
            &pattern,
            None,
            None,
            None,
            None,
            1,
        );
        assert_eq!(limited.len(), 1);
        assert!(truncated);

        let (none, _, _) = scan_aob_with(
            &mut mem.reader(),
            &entries,
            &pattern,
            Some("libil2cpp"),
            None,
            None,
            None,
            64,
        );
        assert!(none.is_empty());
    }

    #[test]
    fn value_scan_respects_alignment_spans_and_gaps() {
        let mut mem = FakeMemory::new(2 * SCAN_CHUNK_BYTES);
        let straddle = SCAN_CHUNK_BYTES - 2;
        mem.put(straddle, &0x1234_5678u32.to_le_bytes());
        mem.put(
            SCAN_CHUNK_BYTES + 4 * PAGE_BYTES as usize,
            &0x1234_5678u32.to_le_bytes(),
        );
        mem.put(
            SCAN_CHUNK_BYTES + 6 * PAGE_BYTES as usize,
            &0x1234_5678u32.to_le_bytes(),
        );
        mem.unreadable
            .push(BASE + SCAN_CHUNK_BYTES as u64 + 5 * PAGE);

        let entries = [region(0, 2 * SCAN_CHUNK_BYTES as u64, "rw-p", "")];
        let target = 0x1234_5678u32.to_le_bytes();

        let aligned = scan_value_with(
            &mut mem.reader(),
            &entries,
            &scan_spec(ValueKind::U32, ScanCompare::Eq, &target, true),
            1000,
        )
        .unwrap();
        assert_eq!(
            aligned.session.addresses,
            vec![
                BASE + SCAN_CHUNK_BYTES as u64 + 4 * PAGE,
                BASE + SCAN_CHUNK_BYTES as u64 + 6 * PAGE
            ]
        );
        assert_eq!(aligned.session.values, [target, target].concat());
        assert!(!aligned.session.capped);

        let unaligned = scan_value_with(
            &mut mem.reader(),
            &entries,
            &scan_spec(ValueKind::U32, ScanCompare::Eq, &target, false),
            1000,
        )
        .unwrap();
        assert_eq!(
            unaligned.session.addresses,
            vec![
                BASE + straddle as u64,
                BASE + SCAN_CHUNK_BYTES as u64 + 4 * PAGE,
                BASE + SCAN_CHUNK_BYTES as u64 + 6 * PAGE
            ]
        );

        let capped = scan_value_with(
            &mut mem.reader(),
            &entries,
            &scan_spec(ValueKind::U32, ScanCompare::Eq, &target, true),
            1,
        )
        .unwrap();
        assert_eq!(capped.session.addresses.len(), 1);
        assert_eq!(capped.session.values.len(), 4);
        assert!(capped.session.capped);

        let ranged = scan_value_with(
            &mut mem.reader(),
            &entries,
            &ScanSpec {
                range_start: Some(BASE + SCAN_CHUNK_BYTES as u64),
                ..scan_spec(ValueKind::U32, ScanCompare::Eq, &target, true)
            },
            1000,
        )
        .unwrap();
        assert_eq!(ranged.session.addresses.len(), 2);
    }

    #[test]
    fn follow_up_scans_narrow_the_candidate_set() {
        let mut mem = FakeMemory::new(4 * PAGE_BYTES);
        // One u32 per page, the last one straddling the page boundary.
        let addrs = [0u64, PAGE, 3 * PAGE - 2];
        for (i, &at) in addrs.iter().enumerate() {
            mem.put(at as usize, &((i as u32 + 1) * 10).to_le_bytes());
        }
        let mut session = ScanSession {
            pid: 1,
            kind: ValueKind::U32,
            size: 4,
            addresses: addrs.iter().map(|&a| BASE + a).collect(),
            values: [10u32, 20, 30]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect(),
            capped: false,
        };

        // Page 1 is gone, so its candidate drops out; the other two changed.
        mem.unreadable.push(BASE + PAGE);
        mem.put(0, &11u32.to_le_bytes());
        mem.put((3 * PAGE - 2) as usize, &31u32.to_le_bytes());
        let scanned = filter_candidates_with(
            &mut mem.reader(),
            &mut session,
            ScanCompare::Changed,
            &[],
            &[],
        );
        assert_eq!(scanned, 2 * PAGE_BYTES as u64 + 4);
        assert_eq!(session.addresses, vec![BASE, BASE + 3 * PAGE - 2]);
        assert_eq!(
            session.values,
            [11u32, 31]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect::<Vec<_>>()
        );

        filter_candidates_with(
            &mut mem.reader(),
            &mut session,
            ScanCompare::Unchanged,
            &[],
            &[],
        );
        assert_eq!(session.addresses, vec![BASE, BASE + 3 * PAGE - 2]);

        mem.put(0, &12u32.to_le_bytes());
        filter_candidates_with(
            &mut mem.reader(),
            &mut session,
            ScanCompare::Between,
            &11u32.to_le_bytes(),
            &40u32.to_le_bytes(),
        );
        assert_eq!(session.addresses, vec![BASE, BASE + 3 * PAGE - 2]);
        assert_eq!(
            session.values,
            [12u32, 31]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect::<Vec<_>>()
        );

        mem.put(0, &13u32.to_le_bytes());
        filter_candidates_with(
            &mut mem.reader(),
            &mut session,
            ScanCompare::Eq,
            &31u32.to_le_bytes(),
            &[],
        );
        assert_eq!(session.addresses, vec![BASE + 3 * PAGE - 2]);
        assert_eq!(session.values, 31u32.to_le_bytes());

        mem.put((3 * PAGE - 2) as usize, &42u32.to_le_bytes());
        filter_candidates_with(
            &mut mem.reader(),
            &mut session,
            ScanCompare::Eq,
            &31u32.to_le_bytes(),
            &[],
        );
        assert!(session.addresses.is_empty());
        assert!(session.values.is_empty());
    }
}
