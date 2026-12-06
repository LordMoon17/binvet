//! Safe ELF32/ELF64 dynamic linkage surface parser.

use std::collections::{HashMap, HashSet};

use crate::cursor::{read_strtab_string, ElfReader};
use crate::error::ElfError;
use crate::types::{
    ElfArch, ElfClass, ElfEndian, ElfParseLimits, ElfSymbol, ParsedElf, SectionHeaderMode,
    SymbolBind, SymbolType, SymbolVisibility, VerdefEntry, VernauxEntry, VerneedFile,
};

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

const SHN_UNDEF: u32 = 0;
/// Start of reserved section index range (`0xff00` = `65,280`).
pub const SHN_LORESERVE: u32 = 0xff00;
/// Absolute symbol value pseudo-section (`0xfff1`).
pub const SHN_ABS: u32 = 0xfff1;
/// Escape sentinel indicating extended 32-bit section index (`0xffff`).
pub const SHN_XINDEX: u16 = 0xffff;
/// Escape sentinel indicating extended program header count in `shdr[0].sh_info` (`0xffff`).
pub const PN_XNUM: u16 = 0xffff;

const SHT_NULL: u32 = 0;
const SHT_STRTAB: u32 = 3;
const SHT_DYNAMIC: u32 = 6;
const SHT_DYNSYM: u32 = 11;
const SHT_SYMTAB_SHNDX: u32 = 18;
const SHT_GNU_VERDEF: u32 = 0x6fff_fffd;
const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;
const SHT_GNU_VERSYM: u32 = 0x6fff_ffff;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_STRSZ: i64 = 10;
const DT_SYMENT: i64 = 11;
const DT_SONAME: i64 = 14;
const DT_RPATH: i64 = 15;
const DT_RUNPATH: i64 = 29;
const DT_GNU_HASH: i64 = 0x6fff_fef5;
const DT_VERSYM: i64 = 0x6fff_fff0;
const DT_VERDEF: i64 = 0x6fff_fffc;
const DT_VERDEFNUM: i64 = 0x6fff_fffd;
const DT_VERNEED: i64 = 0x6fff_fffe;
const DT_VERNEEDNUM: i64 = 0x6fff_ffff;
const DT_AUXILIARY: i64 = 0x7fff_fffd;
const DT_FILTER: i64 = 0x7fff_ffff;

const VER_FLG_BASE: u16 = 0x1;
const VER_FLG_WEAK: u16 = 0x2;

#[derive(Debug, Clone, Copy)]
struct RawEhdr {
    elf_type: u16,
    machine: u16,
    phoff: u64,
    shoff: u64,
    phentsize: u16,
    phnum: u16,
    shentsize: u16,
    shnum: u16,
    shstrndx: u16,
}

#[derive(Debug, Clone, Copy)]
struct RawPhdr {
    p_type: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
}

#[derive(Debug, Clone, Copy)]
struct RawShdr {
    sh_name: u32,
    sh_type: u32,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_entsize: u64,
}

#[derive(Debug, Default)]
struct DynamicTableRaw {
    soname_off: Option<usize>,
    needed_offs: Vec<usize>,
    rpath_offs: Vec<usize>,
    runpath_offs: Vec<usize>,
    filter_offs: Vec<usize>,
    strtab_vaddr: Option<u64>,
    strsz: Option<u64>,
    symtab_vaddr: Option<u64>,
    syment: Option<u64>,
    sysv_hash_vaddr: Option<u64>,
    gnu_hash_vaddr: Option<u64>,
    versym_vaddr: Option<u64>,
    verdef_vaddr: Option<u64>,
    verdefnum: Option<u32>,
    verneed_vaddr: Option<u64>,
    verneednum: Option<u32>,
}

/// Parse an ELF32 or ELF64 byte slice using default safety ceilings.
pub fn parse_elf(raw: &[u8]) -> Result<ParsedElf, ElfError> {
    parse_elf_with_limits(raw, &ElfParseLimits::default())
}

/// Parse an ELF32 or ELF64 byte slice under explicit [`ElfParseLimits`].
pub fn parse_elf_with_limits(raw: &[u8], limits: &ElfParseLimits) -> Result<ParsedElf, ElfError> {
    if raw.len() < 16 || raw.get(..4) != Some(&ELF_MAGIC) {
        return Err(ElfError::InvalidMagic);
    }
    let class = match raw.get(4).copied() {
        Some(1) => ElfClass::Elf32,
        Some(2) => ElfClass::Elf64,
        Some(other) => return Err(ElfError::UnsupportedClass(other)),
        None => return Err(ElfError::InvalidMagic),
    };
    let endian = match raw.get(5).copied() {
        Some(1) => ElfEndian::Little,
        Some(2) => ElfEndian::Big,
        Some(other) => return Err(ElfError::UnsupportedEndian(other)),
        None => return Err(ElfError::InvalidMagic),
    };

    let r = ElfReader::new(raw, endian, class);
    let ehdr = parse_ehdr(&r)?;

    // Resolve extended section/segment/shstrndx headers with explicit e_shnum=0 disambiguation.
    let (
        section_mode,
        resolved_shnum,
        resolved_phnum,
        resolved_shstrndx,
        used_pn_xnum,
        used_shstr_xidx,
    ) = resolve_header_counts(&r, &ehdr, limits)?;

    let phdrs = parse_program_headers(&r, &ehdr, resolved_phnum)?;
    let load_segments = validate_load_segments(&r, &phdrs)?;
    let interpreter = extract_interpreter(&r, &phdrs)?;

    let shdrs = if resolved_shnum > 0 {
        parse_section_headers(&r, &ehdr, resolved_shnum)?
    } else {
        Vec::new()
    };

    let section_names = resolve_section_names(&r, &shdrs, resolved_shstrndx)?;

    // Parse PT_DYNAMIC if present.
    let pt_dyn_phdr = phdrs.iter().find(|p| p.p_type == PT_DYNAMIC).copied();
    let dyn_raw = if let Some(dp) = pt_dyn_phdr {
        Some(parse_dynamic_segment(&r, dp)?)
    } else {
        None
    };

    // Locate SHT_* sections when section headers exist.
    let sh_dynamic = shdrs.iter().find(|s| s.sh_type == SHT_DYNAMIC).copied();
    let sh_dynsym_idx = shdrs.iter().position(|s| s.sh_type == SHT_DYNSYM);
    let sh_dynsym = sh_dynsym_idx.and_then(|i| shdrs.get(i).copied());
    let sh_versym = shdrs.iter().find(|s| s.sh_type == SHT_GNU_VERSYM).copied();
    let sh_verdef = shdrs.iter().find(|s| s.sh_type == SHT_GNU_VERDEF).copied();
    let sh_verneed = shdrs.iter().find(|s| s.sh_type == SHT_GNU_VERNEED).copied();

    // Mandatory cross-check between SHT_* and PT_DYNAMIC when real (> 1) section headers exist.
    if shdrs.len() > 1 {
        cross_check_sections_and_dynamic(
            pt_dyn_phdr,
            dyn_raw.as_ref(),
            &load_segments,
            &shdrs,
            sh_dynamic,
            sh_dynsym,
            sh_versym,
            sh_verdef,
            sh_verneed,
        )?;
    }

    // Resolve `.dynstr` bytes.
    let dynstr_bytes: &[u8] = if let Some(ref dr) = dyn_raw {
        if let (Some(vaddr), Some(strsz)) = (dr.strtab_vaddr, dr.strsz) {
            let off = vaddr_to_offset(&load_segments, vaddr, "DT_STRTAB")?;
            let len = usize::try_from(strsz).map_err(|_| ElfError::Truncated("DT_STRSZ"))?;
            r.slice(off, len, "DT_STRTAB slice")?
        } else if let Some(ds) = sh_dynsym {
            resolve_linked_strtab(&r, &shdrs, ds.sh_link)?
        } else {
            &[]
        }
    } else if let Some(ds) = sh_dynsym {
        resolve_linked_strtab(&r, &shdrs, ds.sh_link)?
    } else {
        &[]
    };

    // Resolve dynamic string lists (SONAME, DT_NEEDED, RPATH, RUNPATH, FILTER/AUXILIARY).
    let (soname, needed, rpaths, runpaths, auxiliary_filters) = if let Some(ref dr) = dyn_raw {
        let soname = match dr.soname_off {
            Some(off) => Some(read_strtab_string(
                dynstr_bytes,
                off,
                ".dynstr (DT_SONAME)",
            )?),
            None => None,
        };
        let mut needed = Vec::with_capacity(dr.needed_offs.len());
        for &off in &dr.needed_offs {
            needed.push(read_strtab_string(
                dynstr_bytes,
                off,
                ".dynstr (DT_NEEDED)",
            )?);
        }
        let mut rpaths = Vec::with_capacity(dr.rpath_offs.len());
        for &off in &dr.rpath_offs {
            rpaths.push(read_strtab_string(dynstr_bytes, off, ".dynstr (DT_RPATH)")?);
        }
        let mut runpaths = Vec::with_capacity(dr.runpath_offs.len());
        for &off in &dr.runpath_offs {
            runpaths.push(read_strtab_string(
                dynstr_bytes,
                off,
                ".dynstr (DT_RUNPATH)",
            )?);
        }
        let mut filters = Vec::with_capacity(dr.filter_offs.len());
        for &off in &dr.filter_offs {
            filters.push(read_strtab_string(
                dynstr_bytes,
                off,
                ".dynstr (DT_FILTER/DT_AUXILIARY)",
            )?);
        }
        (soname, needed, rpaths, runpaths, filters)
    } else {
        (None, Vec::new(), Vec::new(), Vec::new(), Vec::new())
    };

    // Parse `.gnu.version_d` (Verdef).
    let verdefs = if let Some(svd) = sh_verdef {
        let off = usize::try_from(svd.sh_offset).map_err(|_| ElfError::Truncated("verdef off"))?;
        let sz = usize::try_from(svd.sh_size).map_err(|_| ElfError::Truncated("verdef size"))?;
        let count_hint = dyn_raw.as_ref().and_then(|d| d.verdefnum).or({
            if svd.sh_info > 0 {
                Some(svd.sh_info)
            } else {
                None
            }
        });
        parse_verdef(&r, off, Some(sz), count_hint, dynstr_bytes, limits)?
    } else if let Some(ref dr) = dyn_raw {
        if let (Some(vaddr), Some(num)) = (dr.verdef_vaddr, dr.verdefnum) {
            let off = vaddr_to_offset(&load_segments, vaddr, "DT_VERDEF")?;
            parse_verdef(&r, off, None, Some(num), dynstr_bytes, limits)?
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    // Parse `.gnu.version_r` (Verneed).
    let verneeds = if let Some(svn) = sh_verneed {
        let off = usize::try_from(svn.sh_offset).map_err(|_| ElfError::Truncated("verneed off"))?;
        let sz = usize::try_from(svn.sh_size).map_err(|_| ElfError::Truncated("verneed size"))?;
        let count_hint = dyn_raw.as_ref().and_then(|d| d.verneednum).or({
            if svn.sh_info > 0 {
                Some(svn.sh_info)
            } else {
                None
            }
        });
        parse_verneed(&r, off, Some(sz), count_hint, dynstr_bytes, limits)?
    } else if let Some(ref dr) = dyn_raw {
        if let (Some(vaddr), Some(num)) = (dr.verneed_vaddr, dr.verneednum) {
            let off = vaddr_to_offset(&load_segments, vaddr, "DT_VERNEED")?;
            parse_verneed(&r, off, None, Some(num), dynstr_bytes, limits)?
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    // Resolve `.dynsym` offset, entry size, and symbol count.
    let expected_syment: usize = match class {
        ElfClass::Elf32 => 16,
        ElfClass::Elf64 => 24,
    };

    let dynsym_loc: Option<(usize, usize)> = if let Some(sds) = sh_dynsym {
        let ent = if sds.sh_entsize == 0 {
            expected_syment
        } else {
            usize::try_from(sds.sh_entsize).map_err(|_| ElfError::Truncated("dynsym entsize"))?
        };
        if ent < expected_syment {
            return Err(ElfError::Truncated("SHT_DYNSYM sh_entsize too small"));
        }
        let off = usize::try_from(sds.sh_offset).map_err(|_| ElfError::Truncated("dynsym off"))?;
        let sz = usize::try_from(sds.sh_size).map_err(|_| ElfError::Truncated("dynsym size"))?;
        if sz % ent != 0 {
            return Err(ElfError::Truncated(
                "SHT_DYNSYM sh_size not a multiple of sh_entsize",
            ));
        }
        let cnt = sz / ent;
        Some((off, cnt))
    } else if let Some(ref dr) = dyn_raw {
        if let Some(sym_vaddr) = dr.symtab_vaddr {
            if let Some(syment) = dr.syment {
                if syment != (expected_syment as u64) {
                    return Err(ElfError::Truncated("DT_SYMENT disagrees with ELF class"));
                }
            }
            let sym_off = vaddr_to_offset(&load_segments, sym_vaddr, "DT_SYMTAB")?;
            let cnt = infer_sectionless_dynsym_count(&r, dr, &load_segments, limits)?;
            Some((sym_off, cnt))
        } else {
            None
        }
    } else {
        None
    };

    // Locate optional `SHT_SYMTAB_SHNDX` table linked to `.dynsym`.
    let symtab_shndx_slice: Option<&[u8]> = if let Some(ds_idx) = sh_dynsym_idx {
        if let Some(shndx_sec) = shdrs
            .iter()
            .find(|s| s.sh_type == SHT_SYMTAB_SHNDX && (s.sh_link as usize) == ds_idx)
        {
            let off = usize::try_from(shndx_sec.sh_offset)
                .map_err(|_| ElfError::Truncated("SHT_SYMTAB_SHNDX off"))?;
            let sz = usize::try_from(shndx_sec.sh_size)
                .map_err(|_| ElfError::Truncated("SHT_SYMTAB_SHNDX size"))?;
            Some(r.slice(off, sz, "SHT_SYMTAB_SHNDX")?)
        } else {
            None
        }
    } else {
        None
    };

    // Locate optional `.gnu.version` (`versym`) slice.
    let versym_off: Option<usize> = if let Some(svs) = sh_versym {
        Some(usize::try_from(svs.sh_offset).map_err(|_| ElfError::Truncated("versym off"))?)
    } else if let Some(ref dr) = dyn_raw {
        match dr.versym_vaddr {
            Some(vaddr) => Some(vaddr_to_offset(&load_segments, vaddr, "DT_VERSYM")?),
            None => None,
        }
    } else {
        None
    };

    let dynsyms = if let Some((sym_off, sym_count)) = dynsym_loc {
        if (sym_count as u64) > u64::from(limits.max_dynamic_symbols) {
            return Err(ElfError::ResourceLimitExceeded {
                kind: "dynsym",
                actual: sym_count as u64,
                limit: u64::from(limits.max_dynamic_symbols),
            });
        }
        let ent_stride = sh_dynsym
            .and_then(|s| usize::try_from(s.sh_entsize).ok())
            .filter(|&e| e >= expected_syment)
            .unwrap_or(expected_syment);

        parse_dynsym_table(
            &r,
            sym_off,
            sym_count,
            ent_stride,
            dynstr_bytes,
            versym_off,
            symtab_shndx_slice,
            resolved_shnum,
            &verdefs,
            &verneeds,
        )?
    } else {
        Vec::new()
    };

    Ok(ParsedElf {
        class,
        endian,
        elf_type: ehdr.elf_type,
        arch: ElfArch::from_e_machine(ehdr.machine),
        section_mode,
        program_header_count: resolved_phnum,
        used_pn_xnum,
        used_shstrndx_xindex: used_shstr_xidx,
        interpreter,
        soname,
        needed,
        rpaths,
        runpaths,
        auxiliary_filters,
        verdefs,
        verneeds,
        dynsyms,
        section_names,
    })
}

fn parse_ehdr(r: &ElfReader<'_>) -> Result<RawEhdr, ElfError> {
    match r.class() {
        ElfClass::Elf32 => {
            let _ = r.slice(0, 52, "ELF32 header")?;
            Ok(RawEhdr {
                elf_type: r.u16_at(16, "e_type")?,
                machine: r.u16_at(18, "e_machine")?,
                phoff: u64::from(r.u32_at(28, "e_phoff")?),
                shoff: u64::from(r.u32_at(32, "e_shoff")?),
                phentsize: r.u16_at(42, "e_phentsize")?,
                phnum: r.u16_at(44, "e_phnum")?,
                shentsize: r.u16_at(46, "e_shentsize")?,
                shnum: r.u16_at(48, "e_shnum")?,
                shstrndx: r.u16_at(50, "e_shstrndx")?,
            })
        }
        ElfClass::Elf64 => {
            let _ = r.slice(0, 64, "ELF64 header")?;
            Ok(RawEhdr {
                elf_type: r.u16_at(16, "e_type")?,
                machine: r.u16_at(18, "e_machine")?,
                phoff: r.u64_at(32, "e_phoff")?,
                shoff: r.u64_at(40, "e_shoff")?,
                phentsize: r.u16_at(54, "e_phentsize")?,
                phnum: r.u16_at(56, "e_phnum")?,
                shentsize: r.u16_at(58, "e_shentsize")?,
                shnum: r.u16_at(60, "e_shnum")?,
                shstrndx: r.u16_at(62, "e_shstrndx")?,
            })
        }
    }
}

fn resolve_header_counts(
    r: &ElfReader<'_>,
    ehdr: &RawEhdr,
    limits: &ElfParseLimits,
) -> Result<(SectionHeaderMode, u32, u32, u32, bool, bool), ElfError> {
    let min_shdr_size: usize = match r.class() {
        ElfClass::Elf32 => 40,
        ElfClass::Elf64 => 64,
    };

    let used_pn_xnum = ehdr.phnum == PN_XNUM;
    let used_shstr_xidx = ehdr.shstrndx == SHN_XINDEX;

    // Case 1: e_shnum == 0 && e_shoff == 0 -> genuinely sectionless binary.
    if ehdr.shnum == 0 && ehdr.shoff == 0 {
        if used_pn_xnum {
            return Err(ElfError::ExtendedHeaderWithoutShdrZero("PN_XNUM"));
        }
        if used_shstr_xidx {
            return Err(ElfError::ExtendedHeaderWithoutShdrZero("SHN_XINDEX"));
        }
        if ehdr.shstrndx != 0 {
            return Err(ElfError::InvalidShstrndx(u32::from(ehdr.shstrndx)));
        }
        let phnum = u32::from(ehdr.phnum);
        if phnum > limits.max_program_headers {
            return Err(ElfError::ResourceLimitExceeded {
                kind: "program_headers",
                actual: u64::from(phnum),
                limit: u64::from(limits.max_program_headers),
            });
        }
        return Ok((SectionHeaderMode::Sectionless, 0, phnum, 0, false, false));
    }

    // Case 2: e_shnum > 0 && e_shoff == 0 -> contradictory header.
    if ehdr.shnum > 0 && ehdr.shoff == 0 {
        return Err(ElfError::NonZeroShnumZeroShoff(ehdr.shnum));
    }

    // Here e_shoff != 0: shdr[0] MUST exist and be SHT_NULL.
    let shentsize = usize::from(ehdr.shentsize);
    if shentsize < min_shdr_size {
        if ehdr.shnum == 0 {
            return Err(ElfError::TruncatedExtendedShdrZero);
        }
        return Err(ElfError::Truncated("e_shentsize smaller than Elf_Shdr"));
    }
    let shoff_usize = usize::try_from(ehdr.shoff).map_err(|_| {
        if ehdr.shnum == 0 {
            ElfError::TruncatedExtendedShdrZero
        } else {
            ElfError::Truncated("e_shoff exceeds usize")
        }
    })?;
    if shoff_usize
        .checked_add(shentsize)
        .is_none_or(|end| end > r.len())
    {
        if ehdr.shnum == 0 {
            return Err(ElfError::TruncatedExtendedShdrZero);
        }
        return Err(ElfError::Truncated("shdr[0] out of bounds"));
    }

    let shdr0 = read_one_shdr(r, shoff_usize)?;
    if shdr0.sh_type != SHT_NULL {
        return Err(ElfError::InvalidShdrZeroType(shdr0.sh_type));
    }

    let (section_mode, resolved_shnum) = if ehdr.shnum == 0 {
        // Explicit disambiguation of e_shnum == 0 with e_shoff != 0:
        // Per gABI, shdr[0].sh_size holds the actual section count (>= SHN_LORESERVE),
        // OR (rarely) shdr[0] exists solely as a 1-entry table to carry PN_XNUM when sh_size == 1 or >= SHN_LORESERVE.
        // Any shdr[0].sh_size == 0 (without PN_XNUM) or 0 < sh_size < SHN_LORESERVE (without PN_XNUM on a 1-entry stub) is anomalous!
        if shdr0.sh_size >= u64::from(SHN_LORESERVE) {
            if shdr0.sh_size > u64::from(limits.max_sections) {
                return Err(ElfError::ResourceLimitExceeded {
                    kind: "sections",
                    actual: shdr0.sh_size,
                    limit: u64::from(limits.max_sections),
                });
            }
            let cnt = shdr0.sh_size as u32;
            (SectionHeaderMode::Extended { count: cnt }, cnt)
        } else if used_pn_xnum && shdr0.sh_size == 0 && !used_shstr_xidx && ehdr.shstrndx == 0 {
            // Pure PN_XNUM carrier with 1-entry SHT_NULL stub and zero named sections.
            (SectionHeaderMode::Extended { count: 1 }, 1)
        } else {
            return Err(ElfError::AnomalousZeroShnumNonZeroShoff {
                e_shoff: ehdr.shoff,
                shdr0_size: shdr0.sh_size,
            });
        }
    } else {
        let cnt = u32::from(ehdr.shnum);
        if cnt > limits.max_sections {
            return Err(ElfError::ResourceLimitExceeded {
                kind: "sections",
                actual: u64::from(cnt),
                limit: u64::from(limits.max_sections),
            });
        }
        (SectionHeaderMode::Standard { count: cnt }, cnt)
    };

    let resolved_phnum = if used_pn_xnum {
        if shdr0.sh_info < u32::from(PN_XNUM) {
            return Err(ElfError::InvalidExtendedPhnum(shdr0.sh_info));
        }
        if shdr0.sh_info > limits.max_program_headers {
            return Err(ElfError::ResourceLimitExceeded {
                kind: "program_headers",
                actual: u64::from(shdr0.sh_info),
                limit: u64::from(limits.max_program_headers),
            });
        }
        shdr0.sh_info
    } else {
        let cnt = u32::from(ehdr.phnum);
        if cnt > limits.max_program_headers {
            return Err(ElfError::ResourceLimitExceeded {
                kind: "program_headers",
                actual: u64::from(cnt),
                limit: u64::from(limits.max_program_headers),
            });
        }
        cnt
    };

    let resolved_shstrndx = if used_shstr_xidx {
        if shdr0.sh_link == 0 || shdr0.sh_link >= resolved_shnum {
            return Err(ElfError::InvalidShstrndx(shdr0.sh_link));
        }
        shdr0.sh_link
    } else {
        let idx = u32::from(ehdr.shstrndx);
        if idx != 0 && idx >= resolved_shnum {
            return Err(ElfError::InvalidShstrndx(idx));
        }
        idx
    };

    Ok((
        section_mode,
        resolved_shnum,
        resolved_phnum,
        resolved_shstrndx,
        used_pn_xnum,
        used_shstr_xidx,
    ))
}

fn read_one_shdr(r: &ElfReader<'_>, off: usize) -> Result<RawShdr, ElfError> {
    match r.class() {
        ElfClass::Elf32 => Ok(RawShdr {
            sh_name: r.u32_at(off, "sh_name")?,
            sh_type: r.u32_at(off + 4, "sh_type")?,
            sh_offset: u64::from(r.u32_at(off + 16, "sh_offset")?),
            sh_size: u64::from(r.u32_at(off + 20, "sh_size")?),
            sh_link: r.u32_at(off + 24, "sh_link")?,
            sh_info: r.u32_at(off + 28, "sh_info")?,
            sh_entsize: u64::from(r.u32_at(off + 36, "sh_entsize")?),
        }),
        ElfClass::Elf64 => Ok(RawShdr {
            sh_name: r.u32_at(off, "sh_name")?,
            sh_type: r.u32_at(off + 4, "sh_type")?,
            sh_offset: r.u64_at(off + 24, "sh_offset")?,
            sh_size: r.u64_at(off + 32, "sh_size")?,
            sh_link: r.u32_at(off + 40, "sh_link")?,
            sh_info: r.u32_at(off + 44, "sh_info")?,
            sh_entsize: r.u64_at(off + 56, "sh_entsize")?,
        }),
    }
}

fn parse_section_headers(
    r: &ElfReader<'_>,
    ehdr: &RawEhdr,
    count: u32,
) -> Result<Vec<RawShdr>, ElfError> {
    let stride = usize::from(ehdr.shentsize);
    let base = usize::try_from(ehdr.shoff).map_err(|_| ElfError::Truncated("e_shoff"))?;
    let cnt = usize::try_from(count).map_err(|_| ElfError::Truncated("shnum"))?;
    let total_bytes = cnt
        .checked_mul(stride)
        .ok_or(ElfError::Truncated("section header table overflow"))?;
    let _ = r.slice(base, total_bytes, "section header table")?;

    let mut out = Vec::with_capacity(Ord::min(cnt, 4096));
    for i in 0..cnt {
        let off = base + i * stride;
        out.push(read_one_shdr(r, off)?);
    }
    Ok(out)
}

fn parse_program_headers(
    r: &ElfReader<'_>,
    ehdr: &RawEhdr,
    count: u32,
) -> Result<Vec<RawPhdr>, ElfError> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let min_phentsize: usize = match r.class() {
        ElfClass::Elf32 => 32,
        ElfClass::Elf64 => 56,
    };
    let stride = usize::from(ehdr.phentsize);
    if stride < min_phentsize {
        return Err(ElfError::Truncated("e_phentsize smaller than Elf_Phdr"));
    }
    let base = usize::try_from(ehdr.phoff).map_err(|_| ElfError::Truncated("e_phoff"))?;
    let cnt = usize::try_from(count).map_err(|_| ElfError::Truncated("phnum"))?;
    let total_bytes = cnt
        .checked_mul(stride)
        .ok_or(ElfError::Truncated("program header table overflow"))?;
    let _ = r.slice(base, total_bytes, "program header table")?;

    let mut out = Vec::with_capacity(Ord::min(cnt, 1024));
    for i in 0..cnt {
        let off = base + i * stride;
        let phdr = match r.class() {
            ElfClass::Elf32 => RawPhdr {
                p_type: r.u32_at(off, "p_type")?,
                p_offset: u64::from(r.u32_at(off + 4, "p_offset")?),
                p_vaddr: u64::from(r.u32_at(off + 8, "p_vaddr")?),
                p_filesz: u64::from(r.u32_at(off + 16, "p_filesz")?),
            },
            ElfClass::Elf64 => RawPhdr {
                p_type: r.u32_at(off, "p_type")?,
                p_offset: r.u64_at(off + 8, "p_offset")?,
                p_vaddr: r.u64_at(off + 16, "p_vaddr")?,
                p_filesz: r.u64_at(off + 32, "p_filesz")?,
            },
        };
        out.push(phdr);
    }
    Ok(out)
}

fn validate_load_segments(r: &ElfReader<'_>, phdrs: &[RawPhdr]) -> Result<Vec<RawPhdr>, ElfError> {
    let mut loads: Vec<RawPhdr> = phdrs
        .iter()
        .copied()
        .filter(|p| p.p_type == PT_LOAD && p.p_filesz > 0)
        .collect();

    for seg in &loads {
        let off =
            usize::try_from(seg.p_offset).map_err(|_| ElfError::Truncated("PT_LOAD offset"))?;
        let sz =
            usize::try_from(seg.p_filesz).map_err(|_| ElfError::Truncated("PT_LOAD filesz"))?;
        let _ = r.slice(off, sz, "PT_LOAD segment data")?;
        let _ = seg
            .p_vaddr
            .checked_add(seg.p_filesz)
            .ok_or(ElfError::Truncated("PT_LOAD vaddr overflow"))?;
    }

    loads.sort_by_key(|s| (s.p_vaddr, s.p_filesz));
    for idx in 1..loads.len() {
        let Some(prev) = loads.get(idx - 1) else {
            continue;
        };
        let Some(curr) = loads.get(idx) else {
            continue;
        };
        let prev_end = prev.p_vaddr.saturating_add(prev.p_filesz);
        if prev_end > curr.p_vaddr {
            return Err(ElfError::OverlappingLoadSegments(curr.p_vaddr));
        }
    }

    Ok(loads)
}

fn vaddr_to_offset(loads: &[RawPhdr], vaddr: u64, tag: &'static str) -> Result<usize, ElfError> {
    for seg in loads {
        let vend = seg.p_vaddr.saturating_add(seg.p_filesz);
        if vaddr >= seg.p_vaddr && vaddr < vend {
            let delta = vaddr - seg.p_vaddr;
            let file_off = seg
                .p_offset
                .checked_add(delta)
                .ok_or(ElfError::Truncated(tag))?;
            return usize::try_from(file_off).map_err(|_| ElfError::Truncated(tag));
        }
    }
    Err(ElfError::UnmappedDynamicAddress { tag, vaddr })
}

fn extract_interpreter(r: &ElfReader<'_>, phdrs: &[RawPhdr]) -> Result<Option<String>, ElfError> {
    let Some(interp) = phdrs.iter().find(|p| p.p_type == PT_INTERP) else {
        return Ok(None);
    };
    if interp.p_filesz == 0 {
        return Ok(None);
    }
    let off = usize::try_from(interp.p_offset).map_err(|_| ElfError::Truncated("PT_INTERP off"))?;
    let sz = usize::try_from(interp.p_filesz).map_err(|_| ElfError::Truncated("PT_INTERP size"))?;
    let bytes = r.slice(off, sz, "PT_INTERP")?;
    read_strtab_string(bytes, 0, "PT_INTERP").map(Some)
}

fn resolve_section_names(
    r: &ElfReader<'_>,
    shdrs: &[RawShdr],
    shstrndx: u32,
) -> Result<Vec<String>, ElfError> {
    if shdrs.is_empty() || shstrndx == 0 {
        return Ok(Vec::new());
    }
    let Some(str_sec) = shdrs.get(shstrndx as usize) else {
        return Err(ElfError::InvalidShstrndx(shstrndx));
    };
    if str_sec.sh_type != SHT_STRTAB {
        return Err(ElfError::InvalidShstrndx(shstrndx));
    }
    let off =
        usize::try_from(str_sec.sh_offset).map_err(|_| ElfError::Truncated(".shstrtab off"))?;
    let sz = usize::try_from(str_sec.sh_size).map_err(|_| ElfError::Truncated(".shstrtab size"))?;
    let strtab = r.slice(off, sz, ".shstrtab")?;

    let mut names = Vec::with_capacity(shdrs.len());
    for sec in shdrs {
        let nm = read_strtab_string(strtab, sec.sh_name as usize, ".shstrtab")?;
        names.push(nm);
    }
    Ok(names)
}

fn resolve_linked_strtab<'a>(
    r: &'a ElfReader<'a>,
    shdrs: &[RawShdr],
    link_idx: u32,
) -> Result<&'a [u8], ElfError> {
    let Some(sec) = shdrs.get(link_idx as usize) else {
        return Err(ElfError::Truncated("invalid sh_link to .dynstr"));
    };
    if sec.sh_type != SHT_STRTAB {
        return Err(ElfError::Truncated("linked section is not SHT_STRTAB"));
    }
    let off = usize::try_from(sec.sh_offset).map_err(|_| ElfError::Truncated(".dynstr off"))?;
    let sz = usize::try_from(sec.sh_size).map_err(|_| ElfError::Truncated(".dynstr size"))?;
    r.slice(off, sz, ".dynstr")
}

fn parse_dynamic_segment(r: &ElfReader<'_>, phdr: RawPhdr) -> Result<DynamicTableRaw, ElfError> {
    let entry_size: usize = match r.class() {
        ElfClass::Elf32 => 8,
        ElfClass::Elf64 => 16,
    };
    let off = usize::try_from(phdr.p_offset).map_err(|_| ElfError::Truncated("PT_DYNAMIC off"))?;
    let sz = usize::try_from(phdr.p_filesz).map_err(|_| ElfError::Truncated("PT_DYNAMIC size"))?;
    let _ = r.slice(off, sz, "PT_DYNAMIC")?;

    let max_entries = sz / entry_size;
    let mut out = DynamicTableRaw::default();

    for i in 0..max_entries {
        let e_off = off + i * entry_size;
        let (d_tag, d_val) = match r.class() {
            ElfClass::Elf32 => (
                i64::from(r.i32_at(e_off, "d_tag")?),
                u64::from(r.u32_at(e_off + 4, "d_val")?),
            ),
            ElfClass::Elf64 => (r.i64_at(e_off, "d_tag")?, r.u64_at(e_off + 8, "d_val")?),
        };
        if d_tag == DT_NULL {
            break;
        }
        match d_tag {
            DT_NEEDED => {
                let s_off = usize::try_from(d_val).map_err(|_| ElfError::Truncated("DT_NEEDED"))?;
                out.needed_offs.push(s_off);
            }
            DT_SONAME => {
                let s_off = usize::try_from(d_val).map_err(|_| ElfError::Truncated("DT_SONAME"))?;
                out.soname_off = Some(s_off);
            }
            DT_RPATH => {
                let s_off = usize::try_from(d_val).map_err(|_| ElfError::Truncated("DT_RPATH"))?;
                out.rpath_offs.push(s_off);
            }
            DT_RUNPATH => {
                let s_off =
                    usize::try_from(d_val).map_err(|_| ElfError::Truncated("DT_RUNPATH"))?;
                out.runpath_offs.push(s_off);
            }
            DT_AUXILIARY | DT_FILTER => {
                let s_off = usize::try_from(d_val).map_err(|_| ElfError::Truncated("DT_FILTER"))?;
                out.filter_offs.push(s_off);
            }
            DT_STRTAB => out.strtab_vaddr = Some(d_val),
            DT_STRSZ => out.strsz = Some(d_val),
            DT_SYMTAB => out.symtab_vaddr = Some(d_val),
            DT_SYMENT => out.syment = Some(d_val),
            DT_HASH => out.sysv_hash_vaddr = Some(d_val),
            DT_GNU_HASH => out.gnu_hash_vaddr = Some(d_val),
            DT_VERSYM => out.versym_vaddr = Some(d_val),
            DT_VERDEF => out.verdef_vaddr = Some(d_val),
            DT_VERDEFNUM => {
                out.verdefnum =
                    Some(u32::try_from(d_val).map_err(|_| ElfError::Truncated("DT_VERDEFNUM"))?);
            }
            DT_VERNEED => out.verneed_vaddr = Some(d_val),
            DT_VERNEEDNUM => {
                out.verneednum =
                    Some(u32::try_from(d_val).map_err(|_| ElfError::Truncated("DT_VERNEEDNUM"))?);
            }
            _ => {}
        }
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn cross_check_sections_and_dynamic(
    pt_dyn_phdr: Option<RawPhdr>,
    dyn_raw: Option<&DynamicTableRaw>,
    loads: &[RawPhdr],
    shdrs: &[RawShdr],
    sh_dynamic: Option<RawShdr>,
    sh_dynsym: Option<RawShdr>,
    sh_versym: Option<RawShdr>,
    sh_verdef: Option<RawShdr>,
    sh_verneed: Option<RawShdr>,
) -> Result<(), ElfError> {
    match (pt_dyn_phdr, sh_dynamic) {
        (Some(pd), Some(sd)) => {
            if pd.p_offset != sd.sh_offset {
                return Err(ElfError::InconsistentSectionAndProgramHeaders {
                    detail: "PT_DYNAMIC.p_offset != SHT_DYNAMIC.sh_offset",
                });
            }
        }
        (None, Some(_)) | (Some(_), None) => {
            return Err(ElfError::InconsistentSectionAndProgramHeaders {
                detail: "presence mismatch between PT_DYNAMIC and SHT_DYNAMIC",
            });
        }
        (None, None) => return Ok(()),
    }

    let Some(dr) = dyn_raw else {
        return Ok(());
    };

    if let (Some(sym_vaddr), Some(sds)) = (dr.symtab_vaddr, sh_dynsym) {
        let dyn_off = vaddr_to_offset(loads, sym_vaddr, "DT_SYMTAB")? as u64;
        if dyn_off != sds.sh_offset {
            return Err(ElfError::InconsistentSectionAndProgramHeaders {
                detail: "DT_SYMTAB offset != SHT_DYNSYM.sh_offset",
            });
        }
        if let Some(str_vaddr) = dr.strtab_vaddr {
            if let Some(str_sec) = shdrs.get(sds.sh_link as usize) {
                let str_off = vaddr_to_offset(loads, str_vaddr, "DT_STRTAB")? as u64;
                if str_off != str_sec.sh_offset {
                    return Err(ElfError::InconsistentSectionAndProgramHeaders {
                        detail: "DT_STRTAB offset != linked .dynstr sh_offset",
                    });
                }
                if let Some(strsz) = dr.strsz {
                    if strsz > str_sec.sh_size {
                        return Err(ElfError::InconsistentSectionAndProgramHeaders {
                            detail: "DT_STRSZ exceeds linked .dynstr sh_size",
                        });
                    }
                }
            }
        }
    }

    if let (Some(vs_vaddr), Some(svs)) = (dr.versym_vaddr, sh_versym) {
        let vs_off = vaddr_to_offset(loads, vs_vaddr, "DT_VERSYM")? as u64;
        if vs_off != svs.sh_offset {
            return Err(ElfError::InconsistentSectionAndProgramHeaders {
                detail: "DT_VERSYM offset != SHT_GNU_VERSYM.sh_offset",
            });
        }
    }

    if let (Some(vd_vaddr), Some(svd)) = (dr.verdef_vaddr, sh_verdef) {
        let vd_off = vaddr_to_offset(loads, vd_vaddr, "DT_VERDEF")? as u64;
        if vd_off != svd.sh_offset {
            return Err(ElfError::InconsistentSectionAndProgramHeaders {
                detail: "DT_VERDEF offset != SHT_GNU_VERDEF.sh_offset",
            });
        }
    }

    if let (Some(vn_vaddr), Some(svn)) = (dr.verneed_vaddr, sh_verneed) {
        let vn_off = vaddr_to_offset(loads, vn_vaddr, "DT_VERNEED")? as u64;
        if vn_off != svn.sh_offset {
            return Err(ElfError::InconsistentSectionAndProgramHeaders {
                detail: "DT_VERNEED offset != SHT_GNU_VERNEED.sh_offset",
            });
        }
    }

    Ok(())
}

fn infer_sectionless_dynsym_count(
    r: &ElfReader<'_>,
    dr: &DynamicTableRaw,
    loads: &[RawPhdr],
    limits: &ElfParseLimits,
) -> Result<usize, ElfError> {
    // 1. SysV DT_HASH (`nchain` at offset +4 is exact `.dynsym` entry count).
    if let Some(hash_vaddr) = dr.sysv_hash_vaddr {
        let off = vaddr_to_offset(loads, hash_vaddr, "DT_HASH")?;
        let nchain = r.u32_at(off + 4, "DT_HASH nchain")?;
        if nchain > limits.max_dynamic_symbols {
            return Err(ElfError::ResourceLimitExceeded {
                kind: "dynsym",
                actual: u64::from(nchain),
                limit: u64::from(limits.max_dynamic_symbols),
            });
        }
        return Ok(nchain as usize);
    }

    // 2. GNU DT_GNU_HASH (`nbuckets`, `symoffset`, `bloom_size`, `bloom_shift`).
    if let Some(gh_vaddr) = dr.gnu_hash_vaddr {
        let off = vaddr_to_offset(loads, gh_vaddr, "DT_GNU_HASH")?;
        let nbuckets = r.u32_at(off, "DT_GNU_HASH nbuckets")? as usize;
        let symoffset = r.u32_at(off + 4, "DT_GNU_HASH symoffset")? as usize;
        let bloom_size = r.u32_at(off + 8, "DT_GNU_HASH bloom_size")? as usize;

        let word_bytes: usize = match r.class() {
            ElfClass::Elf32 => 4,
            ElfClass::Elf64 => 8,
        };
        let buckets_off = off
            .checked_add(16)
            .and_then(|v| v.checked_add(bloom_size.checked_mul(word_bytes)?))
            .ok_or(ElfError::Truncated("DT_GNU_HASH buckets offset"))?;
        let chains_off = buckets_off
            .checked_add(
                nbuckets
                    .checked_mul(4)
                    .ok_or(ElfError::Truncated("DT_GNU_HASH buckets"))?,
            )
            .ok_or(ElfError::Truncated("DT_GNU_HASH chains offset"))?;

        let mut max_sym = 0usize;
        for b in 0..nbuckets {
            let val = r.u32_at(buckets_off + b * 4, "DT_GNU_HASH bucket")? as usize;
            if val > max_sym {
                max_sym = val;
            }
        }

        if max_sym < symoffset {
            return Ok(symoffset);
        }

        let mut cur_sym = max_sym;
        loop {
            if (cur_sym as u64) > u64::from(limits.max_dynamic_symbols) {
                return Err(ElfError::ResourceLimitExceeded {
                    kind: "dynsym_gnu_hash_chain",
                    actual: cur_sym as u64,
                    limit: u64::from(limits.max_dynamic_symbols),
                });
            }
            let chain_idx = cur_sym - symoffset;
            let chain_pos = chains_off
                .checked_add(
                    chain_idx
                        .checked_mul(4)
                        .ok_or(ElfError::Truncated("DT_GNU_HASH chain"))?,
                )
                .ok_or(ElfError::Truncated("DT_GNU_HASH chain pos"))?;
            let hash_val = r.u32_at(chain_pos, "DT_GNU_HASH chain entry")?;
            cur_sym += 1;
            if (hash_val & 1) != 0 {
                return Ok(cur_sym);
            }
        }
    }

    Ok(0)
}

fn parse_verdef(
    r: &ElfReader<'_>,
    base_off: usize,
    section_size: Option<usize>,
    entry_count_hint: Option<u32>,
    dynstr: &[u8],
    limits: &ElfParseLimits,
) -> Result<Vec<VerdefEntry>, ElfError> {
    let end_limit = match section_size {
        Some(sz) => {
            let _ = r.slice(base_off, sz, ".gnu.version_d")?;
            base_off + sz
        }
        None => r.len(),
    };
    if section_size == Some(0) {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    let mut cur = base_off;
    let mut seen: u32 = 0;

    loop {
        if let Some(max_cnt) = entry_count_hint {
            if seen >= max_cnt {
                break;
            }
        }
        seen = seen.saturating_add(1);
        if seen > limits.max_version_entries {
            return Err(ElfError::ResourceLimitExceeded {
                kind: "verdef",
                actual: u64::from(seen),
                limit: u64::from(limits.max_version_entries),
            });
        }

        if cur.checked_add(20).is_none_or(|e| e > end_limit) {
            return Err(ElfError::Truncated(".gnu.version_d entry"));
        }

        let vd_version = r.u16_at(cur, "vd_version")?;
        if vd_version != 1 {
            return Err(ElfError::Truncated("unsupported vd_version"));
        }
        let vd_flags = r.u16_at(cur + 2, "vd_flags")?;
        let vd_ndx = r.u16_at(cur + 4, "vd_ndx")?;
        let vd_cnt = r.u16_at(cur + 6, "vd_cnt")?;
        let vd_aux = r.u32_at(cur + 12, "vd_aux")? as usize;
        let vd_next = r.u32_at(cur + 16, "vd_next")? as usize;

        if vd_cnt == 0 || vd_aux < 20 || (vd_aux % 4) != 0 {
            return Err(ElfError::NonMonotonicVersionTable(".gnu.version_d vd_aux"));
        }

        let mut aux_pos = cur
            .checked_add(vd_aux)
            .ok_or(ElfError::Truncated(".gnu.version_d aux_pos"))?;
        let mut names = Vec::with_capacity(usize::from(vd_cnt));

        for aux_idx in 0..vd_cnt {
            if aux_pos.checked_add(8).is_none_or(|e| e > end_limit) {
                return Err(ElfError::Truncated(".gnu.version_d verdaux"));
            }
            let vda_name = r.u32_at(aux_pos, "vda_name")? as usize;
            let vda_next = r.u32_at(aux_pos + 4, "vda_next")? as usize;
            names.push(read_strtab_string(dynstr, vda_name, ".dynstr (verdaux)")?);
            if aux_idx + 1 < vd_cnt {
                if vda_next < 8 || (vda_next % 4) != 0 {
                    return Err(ElfError::NonMonotonicVersionTable(
                        ".gnu.version_d vda_next",
                    ));
                }
                aux_pos = aux_pos
                    .checked_add(vda_next)
                    .ok_or(ElfError::Truncated(".gnu.version_d next verdaux"))?;
            }
        }

        let primary = names.first().cloned().unwrap_or_default();
        let parents = names.get(1..).map_or_else(Vec::new, |s| s.to_vec());
        out.push(VerdefEntry {
            index: vd_ndx & 0x7fff,
            name: primary,
            parents,
            is_base: (vd_flags & VER_FLG_BASE) != 0,
        });

        if vd_next == 0 {
            break;
        }
        if vd_next < 20 || (vd_next % 4) != 0 {
            return Err(ElfError::NonMonotonicVersionTable(".gnu.version_d vd_next"));
        }
        cur = cur
            .checked_add(vd_next)
            .ok_or(ElfError::Truncated(".gnu.version_d next"))?;
    }

    Ok(out)
}

fn parse_verneed(
    r: &ElfReader<'_>,
    base_off: usize,
    section_size: Option<usize>,
    entry_count_hint: Option<u32>,
    dynstr: &[u8],
    limits: &ElfParseLimits,
) -> Result<Vec<VerneedFile>, ElfError> {
    let end_limit = match section_size {
        Some(sz) => {
            let _ = r.slice(base_off, sz, ".gnu.version_r")?;
            base_off + sz
        }
        None => r.len(),
    };
    if section_size == Some(0) {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    let mut cur = base_off;
    let mut seen_entries: u32 = 0;

    loop {
        if let Some(max_cnt) = entry_count_hint {
            if (out.len() as u32) >= max_cnt {
                break;
            }
        }
        seen_entries = seen_entries.saturating_add(1);
        if seen_entries > limits.max_version_entries {
            return Err(ElfError::ResourceLimitExceeded {
                kind: "verneed",
                actual: u64::from(seen_entries),
                limit: u64::from(limits.max_version_entries),
            });
        }

        if cur.checked_add(16).is_none_or(|e| e > end_limit) {
            return Err(ElfError::Truncated(".gnu.version_r entry"));
        }

        let vn_version = r.u16_at(cur, "vn_version")?;
        if vn_version != 1 {
            return Err(ElfError::Truncated("unsupported vn_version"));
        }
        let vn_cnt = r.u16_at(cur + 2, "vn_cnt")?;
        let vn_file_off = r.u32_at(cur + 4, "vn_file")? as usize;
        let vn_aux = r.u32_at(cur + 8, "vn_aux")? as usize;
        let vn_next = r.u32_at(cur + 12, "vn_next")? as usize;

        let file_name = read_strtab_string(dynstr, vn_file_off, ".dynstr (vn_file)")?;
        if vn_cnt > 0 && (vn_aux < 16 || (vn_aux % 4) != 0) {
            return Err(ElfError::NonMonotonicVersionTable(".gnu.version_r vn_aux"));
        }

        let mut versions = Vec::with_capacity(usize::from(vn_cnt));
        if vn_cnt > 0 {
            let mut aux_pos = cur
                .checked_add(vn_aux)
                .ok_or(ElfError::Truncated(".gnu.version_r aux_pos"))?;
            for aux_idx in 0..vn_cnt {
                seen_entries = seen_entries.saturating_add(1);
                if seen_entries > limits.max_version_entries {
                    return Err(ElfError::ResourceLimitExceeded {
                        kind: "vernaux",
                        actual: u64::from(seen_entries),
                        limit: u64::from(limits.max_version_entries),
                    });
                }
                if aux_pos.checked_add(16).is_none_or(|e| e > end_limit) {
                    return Err(ElfError::Truncated(".gnu.version_r vernaux"));
                }
                let vna_flags = r.u16_at(aux_pos + 4, "vna_flags")?;
                let vna_other = r.u16_at(aux_pos + 6, "vna_other")?;
                let vna_name = r.u32_at(aux_pos + 8, "vna_name")? as usize;
                let vna_next = r.u32_at(aux_pos + 12, "vna_next")? as usize;

                versions.push(VernauxEntry {
                    other_index: vna_other & 0x7fff,
                    version_name: read_strtab_string(dynstr, vna_name, ".dynstr (vernaux)")?,
                    is_weak: (vna_flags & VER_FLG_WEAK) != 0,
                });

                if aux_idx + 1 < vn_cnt {
                    if vna_next < 16 || (vna_next % 4) != 0 {
                        return Err(ElfError::NonMonotonicVersionTable(
                            ".gnu.version_r vna_next",
                        ));
                    }
                    aux_pos = aux_pos
                        .checked_add(vna_next)
                        .ok_or(ElfError::Truncated(".gnu.version_r next vernaux"))?;
                }
            }
        }

        out.push(VerneedFile {
            file: file_name,
            versions,
        });

        if vn_next == 0 {
            break;
        }
        if vn_next < 16 || (vn_next % 4) != 0 {
            return Err(ElfError::NonMonotonicVersionTable(".gnu.version_r vn_next"));
        }
        cur = cur
            .checked_add(vn_next)
            .ok_or(ElfError::Truncated(".gnu.version_r next"))?;
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn parse_dynsym_table(
    r: &ElfReader<'_>,
    sym_off: usize,
    sym_count: usize,
    stride: usize,
    dynstr: &[u8],
    versym_off: Option<usize>,
    symtab_shndx_slice: Option<&[u8]>,
    resolved_shnum: u32,
    verdefs: &[VerdefEntry],
    verneeds: &[VerneedFile],
) -> Result<Vec<ElfSymbol>, ElfError> {
    let total_bytes = sym_count
        .checked_mul(stride)
        .ok_or(ElfError::Truncated(".dynsym size overflow"))?;
    let _ = r.slice(sym_off, total_bytes, ".dynsym")?;

    if let Some(vs_off) = versym_off {
        let vs_bytes = sym_count
            .checked_mul(2)
            .ok_or(ElfError::Truncated(".gnu.version size overflow"))?;
        let _ = r.slice(vs_off, vs_bytes, ".gnu.version")?;
    }

    let mut verdef_by_idx: HashMap<u16, &VerdefEntry> = HashMap::new();
    let mut verdef_node_names: HashSet<&str> = HashSet::new();
    for vd in verdefs {
        verdef_by_idx.insert(vd.index, vd);
        if !vd.is_base {
            verdef_node_names.insert(vd.name.as_str());
        }
    }

    let mut verneed_by_idx: HashMap<u16, (&str, &str, bool)> = HashMap::new();
    for vf in verneeds {
        for vna in &vf.versions {
            verneed_by_idx.insert(
                vna.other_index,
                (vf.file.as_str(), vna.version_name.as_str(), vna.is_weak),
            );
        }
    }

    let shndx_reader = symtab_shndx_slice.map(|b| ElfReader::new(b, r.endian(), r.class()));
    let mut out = Vec::with_capacity(Ord::min(sym_count, 4096));

    for i in 0..sym_count {
        let off = sym_off + i * stride;
        let (st_name, st_value, st_size, st_info, st_other, raw_shndx) = match r.class() {
            ElfClass::Elf32 => (
                r.u32_at(off, "st_name")?,
                u64::from(r.u32_at(off + 4, "st_value")?),
                u64::from(r.u32_at(off + 8, "st_size")?),
                r.u8_at(off + 12, "st_info")?,
                r.u8_at(off + 13, "st_other")?,
                r.u16_at(off + 14, "st_shndx")?,
            ),
            ElfClass::Elf64 => (
                r.u32_at(off, "st_name")?,
                r.u64_at(off + 8, "st_value")?,
                r.u64_at(off + 16, "st_size")?,
                r.u8_at(off + 4, "st_info")?,
                r.u8_at(off + 5, "st_other")?,
                r.u16_at(off + 6, "st_shndx")?,
            ),
        };

        let name = if st_name == 0 && dynstr.is_empty() {
            String::new()
        } else {
            read_strtab_string(dynstr, st_name as usize, ".dynstr (st_name)")?
        };

        let used_shn_xindex = raw_shndx == SHN_XINDEX;
        let resolved_shndx = if used_shn_xindex {
            let Some(ref sr) = shndx_reader else {
                return Err(ElfError::MissingOrCorruptSymtabShndx { symbol_index: i });
            };
            let pos = i
                .checked_mul(4)
                .ok_or(ElfError::MissingOrCorruptSymtabShndx { symbol_index: i })?;
            let ext_idx = sr
                .u32_at(pos, "SHT_SYMTAB_SHNDX entry")
                .map_err(|_| ElfError::MissingOrCorruptSymtabShndx { symbol_index: i })?;
            if ext_idx == SHN_UNDEF || (resolved_shnum > 0 && ext_idx >= resolved_shnum) {
                return Err(ElfError::MissingOrCorruptSymtabShndx { symbol_index: i });
            }
            ext_idx
        } else {
            u32::from(raw_shndx)
        };

        let is_undefined = resolved_shndx == SHN_UNDEF;
        let bind = SymbolBind::from_raw(st_info >> 4);
        let sym_type = SymbolType::from_raw(st_info & 0x0f);
        let visibility = SymbolVisibility::from_raw(st_other);

        let (version, is_default_version, verneed_library, is_verneed_weak) =
            if let Some(vs_base) = versym_off {
                let raw_vs = r.u16_at(vs_base + i * 2, "versym")?;
                let hidden = (raw_vs & 0x8000) != 0;
                let ver_idx = raw_vs & 0x7fff;
                if ver_idx <= 1 {
                    (None, true, None, false)
                } else if is_undefined {
                    if let Some(&(lib, vname, weak)) = verneed_by_idx.get(&ver_idx) {
                        (Some(vname.to_string()), false, Some(lib.to_string()), weak)
                    } else {
                        (None, false, None, false)
                    }
                } else if let Some(vd) = verdef_by_idx.get(&ver_idx) {
                    if vd.is_base {
                        (None, true, None, false)
                    } else {
                        (Some(vd.name.clone()), !hidden, None, false)
                    }
                } else {
                    (None, !hidden, None, false)
                }
            } else {
                (None, true, None, false)
            };

        let is_version_anchor = !is_undefined
            && resolved_shndx == SHN_ABS
            && st_size == 0
            && matches!(sym_type, SymbolType::Object | SymbolType::NoType)
            && verdef_node_names.contains(name.as_str());

        out.push(ElfSymbol {
            index: i as u32,
            name,
            value: st_value,
            size: st_size,
            bind,
            sym_type,
            visibility,
            resolved_shndx,
            is_undefined,
            used_shn_xindex,
            version,
            is_default_version,
            verneed_library,
            is_verneed_weak,
            is_version_anchor,
        });
    }

    Ok(out)
}
