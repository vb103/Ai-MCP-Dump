use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MapEntry {
    pub start: u64,
    pub end: u64,
    pub size: u64,
    pub perms: String,
    pub offset: u64,
    pub dev: String,
    pub inode: u64,
    pub path: String,
}

impl MapEntry {
    pub fn is_readable(&self) -> bool {
        self.perms.as_bytes().first() == Some(&b'r')
    }

    pub fn is_writable(&self) -> bool {
        self.perms.as_bytes().get(1) == Some(&b'w')
    }

    pub fn is_executable(&self) -> bool {
        self.perms.as_bytes().get(2) == Some(&b'x')
    }

    pub fn matches_perms(&self, required: &str) -> bool {
        required.bytes().all(|c| match c {
            b'r' | b'R' => self.is_readable(),
            b'w' | b'W' => self.is_writable(),
            b'x' | b'X' => self.is_executable(),
            b'p' | b'P' => self.perms.as_bytes().get(3) == Some(&b'p'),
            b's' | b'S' => self.perms.as_bytes().get(3) == Some(&b's'),
            _ => false,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModuleSummary {
    pub name: String,
    pub path: String,
    pub start: u64,
    pub end: u64,
    pub total_size: u64,
    pub segments: usize,
    pub has_exec: bool,
}

/// Parses Linux/Android `/proc/<pid>/maps` text into structured entries.
pub fn parse_maps(text: &str) -> Vec<MapEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(entry) = parse_map_line(trimmed) else {
            continue;
        };
        entries.push(entry);
    }
    entries
}

fn parse_map_line(line: &str) -> Option<MapEntry> {
    let mut parts = line.splitn(6, |c: char| c.is_ascii_whitespace());
    let range = parts.next()?;
    let perms = parts.next()?.to_owned();
    let offset_str = parts.next()?;
    let dev = parts.next()?.to_owned();
    let inode_str = parts.next()?;
    let path = parts.next().unwrap_or("").trim().to_owned();

    let (start_s, end_s) = range.split_once('-')?;
    let start = u64::from_str_radix(start_s, 16).ok()?;
    let end = u64::from_str_radix(end_s, 16).ok()?;
    if end < start {
        return None;
    }
    let offset = u64::from_str_radix(offset_str, 16).ok()?;
    let inode = inode_str.parse::<u64>().ok()?;

    Some(MapEntry {
        start,
        end,
        size: end - start,
        perms,
        offset,
        dev,
        inode,
        path,
    })
}

/// Returns the load base of the first module whose path contains `needle` (case-insensitive),
/// together with its file name.
pub fn resolve_base_address(entries: &[MapEntry], needle: &str) -> Option<(u64, String)> {
    let lower = needle.to_ascii_lowercase();
    entries
        .iter()
        .filter(|e| !e.path.is_empty() && !e.path.starts_with('['))
        .find(|e| e.path.to_ascii_lowercase().contains(&lower))
        .map(|e| {
            let clean = e.path.strip_suffix(" (deleted)").unwrap_or(&e.path);
            let name = clean.rsplit('/').next().unwrap_or(clean).to_owned();
            (e.start, name)
        })
}

/// Groups file-backed map entries by path into module ranges.
pub fn summarize_modules(entries: &[MapEntry]) -> Vec<ModuleSummary> {
    let mut by_path: BTreeMap<String, ModuleSummary> = BTreeMap::new();
    for e in entries {
        if e.path.is_empty() || e.path.starts_with('[') {
            continue;
        }
        let clean_path = e.path.strip_suffix(" (deleted)").unwrap_or(&e.path);
        let name = clean_path
            .rsplit('/')
            .next()
            .unwrap_or(clean_path)
            .to_owned();
        by_path
            .entry(e.path.clone())
            .and_modify(|m| {
                m.start = m.start.min(e.start);
                m.end = m.end.max(e.end);
                m.total_size = m.end.saturating_sub(m.start);
                m.segments += 1;
                m.has_exec |= e.is_executable();
            })
            .or_insert(ModuleSummary {
                name,
                path: e.path.clone(),
                start: e.start,
                end: e.end,
                total_size: e.size,
                segments: 1,
                has_exec: e.is_executable(),
            });
    }
    by_path.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_typical_android_maps() {
        let sample = "\
70a0000000-70a0010000 r-xp 00000000 fe:01 12345   /data/app/com.example/lib/arm64/libUE4.so
70a0010000-70a0014000 r--p 00010000 fe:01 12345   /data/app/com.example/lib/arm64/libUE4.so
70a0014000-70a0018000 rw-p 00014000 fe:01 12345   /data/app/com.example/lib/arm64/libUE4.so
70b0000000-70b0004000 rw-p 00000000 00:00 0       [anon:libc_malloc]
70c0000000-70c0002000 r--p 00000000 00:00 0
";
        let entries = parse_maps(sample);
        assert_eq!(entries.len(), 5);
        assert!(entries[0].is_executable());
        assert!(entries[0].matches_perms("rx"));
        assert!(!entries[0].matches_perms("rw"));
        assert_eq!(entries[3].path, "[anon:libc_malloc]");
        assert_eq!(entries[4].path, "");

        let mods = summarize_modules(&entries);
        assert_eq!(mods.len(), 1);
        assert_eq!(mods[0].name, "libUE4.so");
        assert_eq!(mods[0].start, 0x70a0000000);
        assert_eq!(mods[0].end, 0x70a0018000);
        assert_eq!(mods[0].total_size, 0x18000);
        assert_eq!(mods[0].segments, 3);
        assert!(mods[0].has_exec);

        assert_eq!(
            resolve_base_address(&entries, "libue4"),
            Some((0x70a0000000, "libUE4.so".to_owned()))
        );
        assert_eq!(resolve_base_address(&entries, "libil2cpp"), None);
    }
}
