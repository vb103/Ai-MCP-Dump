//! Rewrites the ELF header and program header table of a memory-dumped shared object so that
//! loaders and disassemblers see the dump's layout: every segment that lies inside the image
//! points at its offset in the dump, and the section header table, which a memory dump does not
//! contain, is cleared.

use ai_dump_protocol::format_hex_addr;
use anyhow::{Result, ensure};
use serde::Serialize;

const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;
const PT_LOAD: u32 = 1;

#[derive(Debug, Clone, Serialize)]
pub struct ElfSegment {
    pub kind: String,
    pub vaddr: String,
    pub offset: String,
    pub size: u64,
    pub flags: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ElfRepairReport {
    pub elf_type: String,
    pub machine: String,
    pub entry: String,
    pub program_headers: usize,
    /// Segments whose file offset changed.
    pub relocated_segments: usize,
    /// Segments the image ends inside; their sizes were cut down to what the dump holds.
    pub clipped_segments: usize,
    /// Segments that do not lie inside the dumped image and were left untouched.
    pub segments_outside_image: usize,
    pub section_headers_dropped: bool,
    pub segments: Vec<ElfSegment>,
}

struct Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
}

impl Phdr {
    fn parse(raw: &[u8; PHDR_SIZE]) -> Self {
        Self {
            p_type: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            p_flags: u32::from_le_bytes(raw[4..8].try_into().unwrap()),
            p_offset: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
            p_vaddr: u64::from_le_bytes(raw[16..24].try_into().unwrap()),
            p_filesz: u64::from_le_bytes(raw[32..40].try_into().unwrap()),
            p_memsz: u64::from_le_bytes(raw[40..48].try_into().unwrap()),
        }
    }

    fn write(&self, raw: &mut [u8; PHDR_SIZE]) {
        raw[0..4].copy_from_slice(&self.p_type.to_le_bytes());
        raw[4..8].copy_from_slice(&self.p_flags.to_le_bytes());
        raw[8..16].copy_from_slice(&self.p_offset.to_le_bytes());
        raw[16..24].copy_from_slice(&self.p_vaddr.to_le_bytes());
        raw[32..40].copy_from_slice(&self.p_filesz.to_le_bytes());
        raw[40..48].copy_from_slice(&self.p_memsz.to_le_bytes());
    }

    fn flags(&self) -> String {
        let mut flags = String::with_capacity(3);
        flags.push(if self.p_flags & 4 != 0 { 'r' } else { '-' });
        flags.push(if self.p_flags & 2 != 0 { 'w' } else { '-' });
        flags.push(if self.p_flags & 1 != 0 { 'x' } else { '-' });
        flags
    }
}

/// Repairs `image` in place. A dump starts at the first byte of the module's first mapping,
/// which is the ELF header, so offsets are measured from the link-time address of the load
/// segment at file offset 0 and no runtime base address is needed.
pub fn repair_elf(image: &mut [u8]) -> Result<ElfRepairReport> {
    let len = image.len() as u64;
    ensure!(
        image.len() >= EHDR_SIZE,
        "image is too small for an ELF header ({} bytes)",
        image.len()
    );
    ensure!(image.starts_with(b"\x7fELF"), "image is not an ELF file");
    ensure!(image[4] == 2, "only 64-bit ELF images are supported");
    ensure!(image[5] == 1, "only little-endian ELF images are supported");

    let e_type = u16_at(image, 16);
    let e_machine = u16_at(image, 18);
    let e_entry = u64_at(image, 24);
    let e_phoff = u64_at(image, 32);
    let e_shoff = u64_at(image, 40);
    let e_phentsize = u16_at(image, 54) as usize;
    let e_phnum = u16_at(image, 56) as usize;
    let e_shnum = u16_at(image, 60);
    let e_shstrndx = u16_at(image, 62);

    ensure!(e_phnum > 0, "ELF image has no program headers");
    ensure!(
        e_phentsize == PHDR_SIZE,
        "unexpected program header entry size {e_phentsize}"
    );
    let table_len = e_phnum
        .checked_mul(PHDR_SIZE)
        .ok_or_else(|| anyhow::anyhow!("program header count {e_phnum} is too large"))?;
    let phoff = usize::try_from(e_phoff)
        .ok()
        .and_then(|o| o.checked_add(table_len).map(|end| (o, end)))
        .filter(|(_, end)| *end <= image.len())
        .map(|(o, _)| o)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "program header table at {e_phoff:#x} ({e_phnum} entries) is outside the {len}-byte dump"
            )
        })?;

    let mut headers: Vec<Phdr> = image[phoff..phoff + table_len]
        .chunks_exact(PHDR_SIZE)
        .map(|chunk| Phdr::parse(chunk.try_into().unwrap()))
        .collect();
    // The segment at file offset 0 is where the dump's first byte was loaded, so its link-time
    // address is the origin of the image.
    let origin = headers
        .iter()
        .find(|p| p.p_type == PT_LOAD && p.p_offset == 0)
        .map(|p| p.p_vaddr)
        .ok_or_else(|| anyhow::anyhow!("no load segment starts at file offset 0"))?;

    let mut relocated = 0usize;
    let mut clipped = 0usize;
    let mut outside = 0usize;
    for phdr in &mut headers {
        let Some(start) = phdr.p_vaddr.checked_sub(origin) else {
            outside += 1;
            continue;
        };
        if start >= len {
            outside += 1;
            continue;
        }
        let available = len - start;
        if phdr.p_offset != start {
            relocated += 1;
        }
        phdr.p_offset = start;
        if start.saturating_add(phdr.p_memsz) > len {
            clipped += 1;
        }
        if phdr.p_type == PT_LOAD {
            // A memory image holds the whole mapped segment, including its zero-filled tail.
            phdr.p_memsz = phdr.p_memsz.min(available);
            phdr.p_filesz = phdr.p_memsz;
        } else {
            phdr.p_memsz = phdr.p_memsz.min(available);
            phdr.p_filesz = phdr.p_filesz.min(phdr.p_memsz);
        }
    }

    let dropped = e_shoff != 0 || e_shnum != 0 || e_shstrndx != 0;
    image[40..48].copy_from_slice(&0u64.to_le_bytes());
    image[60..62].copy_from_slice(&0u16.to_le_bytes());
    image[62..64].copy_from_slice(&0u16.to_le_bytes());

    for (chunk, phdr) in image[phoff..phoff + table_len]
        .chunks_exact_mut(PHDR_SIZE)
        .zip(&headers)
    {
        phdr.write(chunk.try_into().unwrap());
    }

    Ok(ElfRepairReport {
        elf_type: elf_type_name(e_type).to_owned(),
        machine: machine_name(e_machine).to_owned(),
        entry: format_hex_addr(e_entry),
        program_headers: e_phnum,
        relocated_segments: relocated,
        clipped_segments: clipped,
        segments_outside_image: outside,
        section_headers_dropped: dropped,
        segments: headers
            .iter()
            .map(|p| ElfSegment {
                kind: segment_kind(p.p_type),
                vaddr: format_hex_addr(p.p_vaddr),
                offset: format_hex_addr(p.p_offset),
                size: p.p_memsz,
                flags: p.flags(),
            })
            .collect(),
    })
}

fn u16_at(image: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(image[at..at + 2].try_into().unwrap())
}

fn u64_at(image: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(image[at..at + 8].try_into().unwrap())
}

fn elf_type_name(e_type: u16) -> &'static str {
    match e_type {
        1 => "ET_REL",
        2 => "ET_EXEC",
        3 => "ET_DYN",
        4 => "ET_CORE",
        _ => "ET_UNKNOWN",
    }
}

fn machine_name(e_machine: u16) -> &'static str {
    match e_machine {
        40 => "ARM",
        62 => "x86-64",
        183 => "AArch64",
        _ => "unknown",
    }
}

fn segment_kind(p_type: u32) -> String {
    match p_type {
        1 => "LOAD".to_owned(),
        2 => "DYNAMIC".to_owned(),
        3 => "INTERP".to_owned(),
        4 => "NOTE".to_owned(),
        6 => "PHDR".to_owned(),
        7 => "TLS".to_owned(),
        0x6474_e550 => "GNU_EH_FRAME".to_owned(),
        0x6474_e551 => "GNU_STACK".to_owned(),
        0x6474_e552 => "GNU_RELRO".to_owned(),
        0x7000_0001 => "ARM_EXIDX".to_owned(),
        other => format!("{other:#x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_phdr(
        image: &mut [u8],
        index: usize,
        p_type: u32,
        p_flags: u32,
        p_offset: u64,
        p_vaddr: u64,
        p_filesz: u64,
        p_memsz: u64,
    ) {
        let at = 0x40 + index * PHDR_SIZE;
        let mut raw = [0u8; PHDR_SIZE];
        raw[0..4].copy_from_slice(&p_type.to_le_bytes());
        raw[4..8].copy_from_slice(&p_flags.to_le_bytes());
        raw[8..16].copy_from_slice(&p_offset.to_le_bytes());
        raw[16..24].copy_from_slice(&p_vaddr.to_le_bytes());
        raw[24..32].copy_from_slice(&p_vaddr.to_le_bytes());
        raw[32..40].copy_from_slice(&p_filesz.to_le_bytes());
        raw[40..48].copy_from_slice(&p_memsz.to_le_bytes());
        raw[48..56].copy_from_slice(&0x1000u64.to_le_bytes());
        image[at..at + PHDR_SIZE].copy_from_slice(&raw);
    }

    fn phdr_u64(image: &[u8], index: usize, field: usize) -> u64 {
        let at = 0x40 + index * PHDR_SIZE + field;
        u64::from_le_bytes(image[at..at + 8].try_into().unwrap())
    }

    fn shift_vaddrs(image: &mut [u8], delta: u64) {
        for index in 0..5 {
            let at = 0x40 + index * PHDR_SIZE + 16;
            let vaddr = u64::from_le_bytes(image[at..at + 8].try_into().unwrap());
            image[at..at + 8].copy_from_slice(&(vaddr + delta).to_le_bytes());
        }
    }

    /// A dumped shared object: the later segments were not congruent with their file offsets,
    /// and the section header table lies past the mapped range.
    fn dumped_image(len: usize) -> Vec<u8> {
        let mut image = vec![0u8; len];
        image[0..4].copy_from_slice(b"\x7fELF");
        image[4] = 2;
        image[5] = 1;
        image[6] = 1;
        image[16..18].copy_from_slice(&3u16.to_le_bytes());
        image[18..20].copy_from_slice(&183u16.to_le_bytes());
        image[24..32].copy_from_slice(&0x1234u64.to_le_bytes());
        image[32..40].copy_from_slice(&0x40u64.to_le_bytes());
        image[40..48].copy_from_slice(&0x9000u64.to_le_bytes());
        image[52..54].copy_from_slice(&64u16.to_le_bytes());
        image[54..56].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes());
        image[56..58].copy_from_slice(&5u16.to_le_bytes());
        image[60..62].copy_from_slice(&7u16.to_le_bytes());
        image[62..64].copy_from_slice(&3u16.to_le_bytes());

        put_phdr(&mut image, 0, PT_LOAD, 5, 0, 0, 0x800, 0x1000);
        put_phdr(&mut image, 1, PT_LOAD, 4, 0x2000, 0x1000, 0x400, 0x1000);
        put_phdr(&mut image, 2, 2, 6, 0x2500, 0x1500, 0x100, 0x100);
        put_phdr(&mut image, 3, 0x6474_e552, 4, 0x2400, 0x1400, 0x400, 0x400);
        put_phdr(&mut image, 4, PT_LOAD, 6, 0x2000, 0x2000, 0x100, 0x100);
        image
    }

    #[test]
    fn repoints_segments_and_drops_section_headers() {
        let mut image = dumped_image(0x3000);
        let report = repair_elf(&mut image).unwrap();

        assert_eq!(report.elf_type, "ET_DYN");
        assert_eq!(report.machine, "AArch64");
        assert_eq!(report.entry, "0x1234");
        assert_eq!(report.program_headers, 5);
        assert_eq!(report.relocated_segments, 3);
        assert_eq!(report.clipped_segments, 0);
        assert_eq!(report.segments_outside_image, 0);
        assert!(report.section_headers_dropped);

        assert_eq!(u64_at(&image, 40), 0);
        assert_eq!(u16_at(&image, 60), 0);
        assert_eq!(u16_at(&image, 62), 0);
        assert_eq!(u64_at(&image, 32), 0x40);

        assert_eq!(phdr_u64(&image, 0, 8), 0);
        assert_eq!(phdr_u64(&image, 0, 32), 0x1000);
        assert_eq!(phdr_u64(&image, 1, 8), 0x1000);
        assert_eq!(phdr_u64(&image, 1, 32), 0x1000);
        assert_eq!(phdr_u64(&image, 2, 8), 0x1500);
        assert_eq!(phdr_u64(&image, 2, 32), 0x100);
        assert_eq!(phdr_u64(&image, 3, 8), 0x1400);
        assert_eq!(phdr_u64(&image, 4, 8), 0x2000);
        assert_eq!(
            u32::from_le_bytes(image[0x40 + 4..0x40 + 8].try_into().unwrap()),
            5
        );

        assert_eq!(report.segments[1].kind, "LOAD");
        assert_eq!(report.segments[1].vaddr, "0x1000");
        assert_eq!(report.segments[1].offset, "0x1000");
        assert_eq!(report.segments[1].flags, "r--");
        assert_eq!(report.segments[3].kind, "GNU_RELRO");
        assert_eq!(report.segments[2].flags, "rw-");
    }

    #[test]
    fn measures_offsets_from_the_first_load_segment() {
        // A library whose first load segment is not linked at address 0.
        let mut image = dumped_image(0x3000);
        shift_vaddrs(&mut image, 0x4_0000);
        let report = repair_elf(&mut image).unwrap();
        assert_eq!(report.relocated_segments, 3);
        assert_eq!(phdr_u64(&image, 1, 8), 0x1000);
        assert_eq!(phdr_u64(&image, 4, 8), 0x2000);
        assert_eq!(report.segments_outside_image, 0);
    }

    #[test]
    fn clips_segments_the_image_ends_inside() {
        let mut image = dumped_image(0x1800);
        let report = repair_elf(&mut image).unwrap();
        assert_eq!(report.relocated_segments, 3);
        assert_eq!(report.clipped_segments, 1);
        assert_eq!(report.segments_outside_image, 1);
        assert!(report.section_headers_dropped);

        // The second load segment is cut at the end of the image.
        assert_eq!(phdr_u64(&image, 1, 8), 0x1000);
        assert_eq!(phdr_u64(&image, 1, 32), 0x800);
        assert_eq!(phdr_u64(&image, 1, 40), 0x800);
        // The segment that ends exactly at the end of the image is complete.
        assert_eq!(phdr_u64(&image, 3, 8), 0x1400);
        assert_eq!(phdr_u64(&image, 3, 32), 0x400);
        // The segment past the end is left as it was.
        assert_eq!(phdr_u64(&image, 4, 8), 0x2000);
        assert_eq!(phdr_u64(&image, 4, 32), 0x100);
    }

    #[test]
    fn an_already_consistent_image_only_loses_its_section_headers() {
        let mut image = dumped_image(0x3000);
        put_phdr(&mut image, 1, PT_LOAD, 4, 0x1000, 0x1000, 0x400, 0x1000);
        put_phdr(&mut image, 2, 2, 6, 0x1500, 0x1500, 0x100, 0x100);
        put_phdr(&mut image, 3, 0x6474_e552, 4, 0x1400, 0x1400, 0x400, 0x400);
        let report = repair_elf(&mut image).unwrap();
        assert_eq!(report.relocated_segments, 0);
        assert_eq!(report.clipped_segments, 0);
        assert_eq!(report.segments_outside_image, 0);
        assert!(report.section_headers_dropped);
        assert_eq!(phdr_u64(&image, 1, 32), 0x1000);

        // Running the repair again changes nothing.
        let before = image.clone();
        let report = repair_elf(&mut image).unwrap();
        assert!(!report.section_headers_dropped);
        assert_eq!(image, before);
    }

    #[test]
    fn rejects_images_it_cannot_repair() {
        let mut image = dumped_image(0x3000);
        image[0] = 0;
        assert!(repair_elf(&mut image).is_err());

        let mut image = dumped_image(0x3000);
        image[4] = 1;
        assert!(repair_elf(&mut image).is_err());

        let mut image = dumped_image(0x3000);
        image[5] = 2;
        assert!(repair_elf(&mut image).is_err());

        let mut image = dumped_image(0x3000);
        image[56..58].copy_from_slice(&0u16.to_le_bytes());
        assert!(repair_elf(&mut image).is_err());

        let mut image = dumped_image(0x3000);
        image[54..56].copy_from_slice(&32u16.to_le_bytes());
        assert!(repair_elf(&mut image).is_err());

        let mut image = dumped_image(0x3000);
        image[32..40].copy_from_slice(&0x2f00u64.to_le_bytes());
        assert!(repair_elf(&mut image).is_err());

        let mut image = dumped_image(0x3000);
        image[56..58].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(repair_elf(&mut image).is_err());

        let mut image = dumped_image(0x3000);
        put_phdr(&mut image, 0, 2, 5, 0x40, 0, 0x100, 0x100);
        assert!(repair_elf(&mut image).is_err());

        let mut image = dumped_image(0x3000);
        image.truncate(32);
        assert!(repair_elf(&mut image).is_err());
    }
}
