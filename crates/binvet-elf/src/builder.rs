//! Deterministic synthetic ELF64/ELF32 `.so` generator for unit, policy, and adversarial tests.

use std::collections::BTreeMap;

use crate::parser::{PN_XNUM, SHN_ABS, SHN_LORESERVE, SHN_XINDEX};
use crate::types::{ElfArch, ElfClass, ElfEndian, SymbolBind, SymbolType};

/// Exported symbol specification for [`SyntheticElfBuilder`].
#[derive(Debug, Clone)]
pub struct SyntheticExport {
    /// Symbol name.
    pub name: String,
    /// Binding (`Global`, `Weak`, `GnuUnique`).
    pub bind: SymbolBind,
    /// Type (`Func`, `Object`, etc.).
    pub sym_type: SymbolType,
    /// Optional `(version_tag, is_default_double_at)`.
    pub version: Option<(String, bool)>,
    /// Emit as zero-size `SHN_ABS` version-script anchor.
    pub is_abs_anchor: bool,
}

/// Undefined imported symbol specification for [`SyntheticElfBuilder`].
#[derive(Debug, Clone)]
pub struct SyntheticImport {
    /// Symbol name.
    pub name: String,
    /// Binding (`Global` or `Weak`).
    pub bind: SymbolBind,
    /// Optional `(needed_lib_soname, version_tag, ver_flg_weak)`.
    pub verneed: Option<(String, String, bool)>,
}

/// Deterministic builder producing spec-conformant ELF64 little-endian shared objects.
#[derive(Debug, Clone)]
pub struct SyntheticElfBuilder {
    /// Architecture (`e_machine`).
    pub arch: ElfArch,
    /// Optional `PT_INTERP` path.
    pub interpreter: Option<String>,
    /// Optional `DT_SONAME`.
    pub soname: Option<String>,
    /// `DT_NEEDED` entries.
    pub needed: Vec<String>,
    /// `DT_RPATH` entries.
    pub rpaths: Vec<String>,
    /// `DT_RUNPATH` entries.
    pub runpaths: Vec<String>,
    /// `DT_FILTER` entries.
    pub filters: Vec<String>,
    /// Exported defined symbols.
    pub exports: Vec<SyntheticExport>,
    /// Undefined imported symbols.
    pub imports: Vec<SyntheticImport>,
    /// Strip section headers (`e_shnum = 0, e_shoff = 0, e_shstrndx = 0`).
    pub sectionless: bool,
    /// Pad dummy sections so total sections >= `SHN_LORESERVE` (`SHN_XINDEX` + `SHT_SYMTAB_SHNDX`).
    pub force_extended_sections: bool,
    /// Pad `PT_NULL` program headers so `e_phnum == PN_XNUM` (`>= 65,535`).
    pub force_extended_phnum: bool,
}

impl Default for SyntheticElfBuilder {
    fn default() -> Self {
        Self::new(ElfArch::X86_64)
    }
}

impl SyntheticElfBuilder {
    /// Create a default ELF64 shared object builder for `arch`.
    pub fn new(arch: ElfArch) -> Self {
        Self {
            arch,
            interpreter: None,
            soname: None,
            needed: Vec::new(),
            rpaths: Vec::new(),
            runpaths: Vec::new(),
            filters: Vec::new(),
            exports: Vec::new(),
            imports: Vec::new(),
            sectionless: false,
            force_extended_sections: false,
            force_extended_phnum: false,
        }
    }

    /// Add a global exported function (unversioned).
    pub fn add_export_func(&mut self, name: &str) -> &mut Self {
        self.exports.push(SyntheticExport {
            name: name.to_string(),
            bind: SymbolBind::Global,
            sym_type: SymbolType::Func,
            version: None,
            is_abs_anchor: false,
        });
        self
    }

    /// Add a versioned exported function (`@` when `is_default == false`, `@@` when `true`).
    pub fn add_versioned_export(&mut self, name: &str, ver: &str, is_default: bool) -> &mut Self {
        self.exports.push(SyntheticExport {
            name: name.to_string(),
            bind: SymbolBind::Global,
            sym_type: SymbolType::Func,
            version: Some((ver.to_string(), is_default)),
            is_abs_anchor: false,
        });
        self
    }

    /// Add an undefined symbol import with optional `(lib_soname, version_tag, is_weak)`.
    pub fn add_import(
        &mut self,
        name: &str,
        bind: SymbolBind,
        verneed: Option<(&str, &str, bool)>,
    ) -> &mut Self {
        self.imports.push(SyntheticImport {
            name: name.to_string(),
            bind,
            verneed: verneed.map(|(l, v, w)| (l.to_string(), v.to_string(), w)),
        });
        self
    }

    /// Serialize into a complete ELF64 little-endian shared library byte vector.
    pub fn build(&self) -> Vec<u8> {
        let mut dynstr = StringTable::new();
        let soname_off = self.soname.as_deref().map(|s| dynstr.insert(s));
        let needed_offs: Vec<u32> = self.needed.iter().map(|s| dynstr.insert(s)).collect();
        let rpath_offs: Vec<u32> = self.rpaths.iter().map(|s| dynstr.insert(s)).collect();
        let runpath_offs: Vec<u32> = self.runpaths.iter().map(|s| dynstr.insert(s)).collect();
        let filter_offs: Vec<u32> = self.filters.iter().map(|s| dynstr.insert(s)).collect();

        // Collect unique verdef tags (index 1 = base, >= 2 = defined versions).
        let mut verdef_tags: Vec<String> = Vec::new();
        for ex in &self.exports {
            if let Some((ref tag, _)) = ex.version {
                if !verdef_tags.contains(tag) {
                    verdef_tags.push(tag.clone());
                }
            }
        }

        // Collect verneed map: file -> Vec<(ver_tag, is_weak, assigned_ndx)>
        let mut next_ver_ndx: u16 = 2 + (verdef_tags.len() as u16);
        let mut verneed_map: BTreeMap<String, Vec<(String, bool, u16)>> = BTreeMap::new();
        for imp in &self.imports {
            if let Some((ref lib, ref tag, weak)) = imp.verneed {
                let list = verneed_map.entry(lib.clone()).or_default();
                if !list.iter().any(|(t, w, _)| t == tag && *w == weak) {
                    let ndx = next_ver_ndx;
                    next_ver_ndx += 1;
                    list.push((tag.clone(), weak, ndx));
                }
            }
        }

        // Pre-populate dynstr with all symbol & version strings before finalizing offsets.
        let base_ver_name_off = dynstr.insert(self.soname.as_deref().unwrap_or("libsynthetic.so"));
        let verdef_tag_offs: Vec<(String, u32, u16)> = verdef_tags
            .iter()
            .enumerate()
            .map(|(idx, t)| (t.clone(), dynstr.insert(t), 2 + (idx as u16)))
            .collect();

        type EncodedVerneedItem = (u32, bool, u16);
        let mut verneed_encoded_meta: Vec<(u32, Vec<EncodedVerneedItem>)> = Vec::new();
        for (lib, items) in &verneed_map {
            let lib_off = dynstr.insert(lib);
            let mut v_items = Vec::new();
            for (tag, weak, ndx) in items {
                v_items.push((dynstr.insert(tag), *weak, *ndx));
            }
            verneed_encoded_meta.push((lib_off, v_items));
        }

        // Build `.dynsym`, `.gnu.version`, and optional `SHT_SYMTAB_SHNDX`.
        // Section indices when sections exist:
        // 0: NULL, 1: .dynsym, 2: .dynstr, 3: .hash, 4: .gnu.version,
        // [opt .gnu.version_d], [opt .gnu.version_r], [opt .dynsym_shndx],
        // [optional 65,280 dummy sections], text_sec_idx, .dynamic, .shstrtab
        let has_verdef = !verdef_tag_offs.is_empty();
        let has_verneed = !verneed_encoded_meta.is_empty();
        let use_ext_secs = self.force_extended_sections && !self.sectionless;

        let mut sec_cursor: u32 = 5; // after 0..=4
        let verdef_sec_idx = if has_verdef {
            let i = sec_cursor;
            sec_cursor += 1;
            Some(i)
        } else {
            None
        };
        let verneed_sec_idx = if has_verneed {
            let i = sec_cursor;
            sec_cursor += 1;
            Some(i)
        } else {
            None
        };
        let shndx_sec_idx = if use_ext_secs {
            let i = sec_cursor;
            sec_cursor += 1;
            Some(i)
        } else {
            None
        };
        let dummy_count: u32 = if use_ext_secs { SHN_LORESERVE + 4 } else { 0 };
        sec_cursor += dummy_count;
        let text_sec_idx: u32 = sec_cursor;
        sec_cursor += 1;
        let dynamic_sec_idx: u32 = sec_cursor;
        sec_cursor += 1;
        let shstrtab_sec_idx: u32 = sec_cursor;
        let total_sections: u32 = sec_cursor + 1;
        let _ = (
            verdef_sec_idx,
            verneed_sec_idx,
            shndx_sec_idx,
            dynamic_sec_idx,
        );

        let mut dynsym_bytes = Vec::new();
        let mut versym_bytes = Vec::new();
        let mut shndx_bytes = Vec::new();

        // Entry 0: STN_UNDEF
        push_elf64_sym(&mut dynsym_bytes, 0, 0, 0, 0, 0, 0);
        versym_bytes.extend_from_slice(&0u16.to_le_bytes());
        shndx_bytes.extend_from_slice(&0u32.to_le_bytes());

        for imp in &self.imports {
            let nm_off = dynstr.insert(&imp.name);
            let info = (encode_bind(imp.bind) << 4) | encode_type(SymbolType::Func);
            push_elf64_sym(&mut dynsym_bytes, nm_off, info, 0, 0, 0, 0);
            let vs = if let Some((ref lib, ref tag, weak)) = imp.verneed {
                verneed_map
                    .get(lib)
                    .and_then(|v| v.iter().find(|(t, w, _)| t == tag && *w == weak))
                    .map_or(1u16, |&(_, _, ndx)| ndx)
            } else {
                1u16
            };
            versym_bytes.extend_from_slice(&vs.to_le_bytes());
            shndx_bytes.extend_from_slice(&0u32.to_le_bytes());
        }

        for (ex_idx, ex) in self.exports.iter().enumerate() {
            let nm_off = dynstr.insert(&ex.name);
            let info = (encode_bind(ex.bind) << 4) | encode_type(ex.sym_type);
            let (raw_shndx, ext_shndx, val, sz) = if ex.is_abs_anchor {
                (SHN_ABS as u16, 0u32, 0u64, 0u64)
            } else if use_ext_secs {
                (SHN_XINDEX, text_sec_idx, 0x1000 + (ex_idx as u64) * 16, 16)
            } else {
                (text_sec_idx as u16, 0u32, 0x1000 + (ex_idx as u64) * 16, 16)
            };
            push_elf64_sym(&mut dynsym_bytes, nm_off, info, 0, raw_shndx, val, sz);

            let vs = if let Some((ref tag, is_def)) = ex.version {
                let ndx = verdef_tag_offs
                    .iter()
                    .find(|(t, _, _)| t == tag)
                    .map_or(1u16, |&(_, _, n)| n);
                if is_def {
                    ndx
                } else {
                    ndx | 0x8000
                }
            } else {
                1u16
            };
            versym_bytes.extend_from_slice(&vs.to_le_bytes());
            shndx_bytes.extend_from_slice(&ext_shndx.to_le_bytes());
        }

        let sym_count = 1 + self.imports.len() + self.exports.len();

        // SysV `.hash`: [nbuckets=1, nchain=sym_count, bucket[0]=0, chains[0..sym_count]=0]
        let mut sysv_hash = Vec::with_capacity((2 + 1 + sym_count) * 4);
        sysv_hash.extend_from_slice(&1u32.to_le_bytes());
        sysv_hash.extend_from_slice(&(sym_count as u32).to_le_bytes());
        for _ in 0..(1 + sym_count) {
            sysv_hash.extend_from_slice(&0u32.to_le_bytes());
        }

        // `.gnu.version_d` bytes
        let mut verdef_bytes = Vec::new();
        let verdef_num = if has_verdef {
            (1 + verdef_tag_offs.len()) as u32
        } else {
            0
        };
        if has_verdef {
            // Base entry (ndx = 1, VER_FLG_BASE = 1)
            push_verdef_single(&mut verdef_bytes, 1, 1, base_ver_name_off, true);
            for (i, &(_, tag_off, ndx)) in verdef_tag_offs.iter().enumerate() {
                let has_more = i + 1 < verdef_tag_offs.len();
                push_verdef_single(&mut verdef_bytes, 0, ndx, tag_off, has_more);
            }
        }

        // `.gnu.version_r` bytes
        let mut verneed_bytes = Vec::new();
        let verneed_num = verneed_encoded_meta.len() as u32;
        for (i, (lib_off, v_items)) in verneed_encoded_meta.iter().enumerate() {
            let has_next_file = i + 1 < verneed_encoded_meta.len();
            let entry_total = 16 + v_items.len() * 16;
            let vn_next = if has_next_file { entry_total as u32 } else { 0 };
            verneed_bytes.extend_from_slice(&1u16.to_le_bytes()); // vn_version
            verneed_bytes.extend_from_slice(&(v_items.len() as u16).to_le_bytes()); // vn_cnt
            verneed_bytes.extend_from_slice(&lib_off.to_le_bytes()); // vn_file
            verneed_bytes.extend_from_slice(&16u32.to_le_bytes()); // vn_aux
            verneed_bytes.extend_from_slice(&vn_next.to_le_bytes()); // vn_next
            for (j, &(vname_off, weak, ndx)) in v_items.iter().enumerate() {
                let vna_flags: u16 = if weak { 0x2 } else { 0 };
                let vna_next: u32 = if j + 1 < v_items.len() { 16 } else { 0 };
                verneed_bytes.extend_from_slice(&0u32.to_le_bytes()); // vna_hash
                verneed_bytes.extend_from_slice(&vna_flags.to_le_bytes());
                verneed_bytes.extend_from_slice(&ndx.to_le_bytes());
                verneed_bytes.extend_from_slice(&vname_off.to_le_bytes());
                verneed_bytes.extend_from_slice(&vna_next.to_le_bytes());
            }
        }

        let dynstr_bytes = dynstr.into_bytes();

        // Program headers: PT_LOAD (covering entire loadable payload), PT_DYNAMIC, [optional PT_INTERP], [optional PT_NULL padding]
        let base_phdrs: u32 = 2 + u32::from(self.interpreter.is_some());
        let total_phdrs: u32 = if self.force_extended_phnum {
            u32::from(PN_XNUM) + 2
        } else {
            base_phdrs
        };

        let ehdr_len = 64usize;
        let phdr_table_len = (total_phdrs as usize) * 56;
        let mut out = vec![0u8; ehdr_len + phdr_table_len];
        align_to(&mut out, 8);

        let interp_span = if let Some(ref interp) = self.interpreter {
            let start = out.len();
            out.extend_from_slice(interp.as_bytes());
            out.push(0);
            align_to(&mut out, 8);
            Some((start, interp.len() + 1))
        } else {
            None
        };

        let dynsym_off = out.len();
        out.extend_from_slice(&dynsym_bytes);
        align_to(&mut out, 8);

        let dynstr_off = out.len();
        out.extend_from_slice(&dynstr_bytes);
        align_to(&mut out, 8);

        let hash_off = out.len();
        out.extend_from_slice(&sysv_hash);
        align_to(&mut out, 8);

        let versym_off = out.len();
        out.extend_from_slice(&versym_bytes);
        align_to(&mut out, 8);

        let verdef_off = if has_verdef {
            let o = out.len();
            out.extend_from_slice(&verdef_bytes);
            align_to(&mut out, 8);
            Some(o)
        } else {
            None
        };

        let verneed_off = if has_verneed {
            let o = out.len();
            out.extend_from_slice(&verneed_bytes);
            align_to(&mut out, 8);
            Some(o)
        } else {
            None
        };

        let shndx_off = if use_ext_secs {
            let o = out.len();
            out.extend_from_slice(&shndx_bytes);
            align_to(&mut out, 8);
            Some(o)
        } else {
            None
        };

        let text_off = out.len();
        out.extend_from_slice(&[0xc3u8; 64]); // ret stub
        align_to(&mut out, 8);

        // Build `.dynamic` (identity-mapped vaddr == file offset in single PT_LOAD at vaddr 0).
        let mut dyn_bytes = Vec::new();
        for &noff in &needed_offs {
            push_dyn64(&mut dyn_bytes, 1, u64::from(noff));
        }
        if let Some(soff) = soname_off {
            push_dyn64(&mut dyn_bytes, 14, u64::from(soff));
        }
        for &roff in &rpath_offs {
            push_dyn64(&mut dyn_bytes, 15, u64::from(roff));
        }
        for &rpoff in &runpath_offs {
            push_dyn64(&mut dyn_bytes, 29, u64::from(rpoff));
        }
        for &foff in &filter_offs {
            push_dyn64(&mut dyn_bytes, 0x7fff_ffff, u64::from(foff));
        }
        push_dyn64(&mut dyn_bytes, 4, hash_off as u64); // DT_HASH
        push_dyn64(&mut dyn_bytes, 5, dynstr_off as u64); // DT_STRTAB
        push_dyn64(&mut dyn_bytes, 6, dynsym_off as u64); // DT_SYMTAB
        push_dyn64(&mut dyn_bytes, 10, dynstr_bytes.len() as u64); // DT_STRSZ
        push_dyn64(&mut dyn_bytes, 11, 24); // DT_SYMENT
        push_dyn64(&mut dyn_bytes, 0x6fff_fff0, versym_off as u64); // DT_VERSYM
        if let Some(vdo) = verdef_off {
            push_dyn64(&mut dyn_bytes, 0x6fff_fffc, vdo as u64);
            push_dyn64(&mut dyn_bytes, 0x6fff_fffd, u64::from(verdef_num));
        }
        if let Some(vno) = verneed_off {
            push_dyn64(&mut dyn_bytes, 0x6fff_fffe, vno as u64);
            push_dyn64(&mut dyn_bytes, 0x6fff_ffff, u64::from(verneed_num));
        }
        push_dyn64(&mut dyn_bytes, 0, 0); // DT_NULL

        let dynamic_off = out.len();
        out.extend_from_slice(&dyn_bytes);
        let load_end = out.len();

        // Optional Section Header Table
        let (shoff, ehdr_shnum, ehdr_shstrndx) = if self.sectionless && !self.force_extended_phnum {
            (0u64, 0u16, 0u16)
        } else if self.sectionless && self.force_extended_phnum {
            // Pure 1-entry SHT_NULL carrier for PN_XNUM (`e_shnum=0, shdr[0].sh_size=0, shdr[0].sh_info=total_phdrs`)
            align_to(&mut out, 8);
            let table_off = out.len() as u64;
            push_shdr64(&mut out, 0, 0, 0, 0, 0, 0, 0, total_phdrs, 0);
            (table_off, 0u16, 0u16)
        } else {
            let mut shstr = StringTable::new();
            let nm_dynsym = shstr.insert(".dynsym");
            let nm_dynstr = shstr.insert(".dynstr");
            let nm_hash = shstr.insert(".hash");
            let nm_versym = shstr.insert(".gnu.version");
            let nm_verdef = shstr.insert(".gnu.version_d");
            let nm_verneed = shstr.insert(".gnu.version_r");
            let nm_shndx = shstr.insert(".dynsym_shndx");
            let nm_dummy = shstr.insert(".dummy");
            let nm_text = shstr.insert(".text");
            let nm_dynamic = shstr.insert(".dynamic");
            let nm_shstrtab = shstr.insert(".shstrtab");
            let shstr_bytes = shstr.into_bytes();

            align_to(&mut out, 8);
            let shstr_off = out.len();
            out.extend_from_slice(&shstr_bytes);
            align_to(&mut out, 8);

            let table_off = out.len() as u64;
            let sh0_size = if use_ext_secs {
                u64::from(total_sections)
            } else {
                0
            };
            let sh0_link = if use_ext_secs { shstrtab_sec_idx } else { 0 };
            let sh0_info = if self.force_extended_phnum {
                total_phdrs
            } else {
                0
            };

            // 0: SHT_NULL
            push_shdr64(&mut out, 0, 0, 0, 0, 0, sh0_size, sh0_link, sh0_info, 0);
            // 1: .dynsym
            push_shdr64(
                &mut out,
                nm_dynsym,
                11,
                2,
                dynsym_off as u64,
                dynsym_off as u64,
                dynsym_bytes.len() as u64,
                2,
                1,
                24,
            );
            // 2: .dynstr
            push_shdr64(
                &mut out,
                nm_dynstr,
                3,
                2,
                dynstr_off as u64,
                dynstr_off as u64,
                dynstr_bytes.len() as u64,
                0,
                0,
                0,
            );
            // 3: .hash
            push_shdr64(
                &mut out,
                nm_hash,
                5,
                2,
                hash_off as u64,
                hash_off as u64,
                sysv_hash.len() as u64,
                1,
                0,
                4,
            );
            // 4: .gnu.version
            push_shdr64(
                &mut out,
                nm_versym,
                0x6fff_ffff,
                2,
                versym_off as u64,
                versym_off as u64,
                versym_bytes.len() as u64,
                1,
                0,
                2,
            );
            if let Some(vdo) = verdef_off {
                push_shdr64(
                    &mut out,
                    nm_verdef,
                    0x6fff_fffd,
                    2,
                    vdo as u64,
                    vdo as u64,
                    verdef_bytes.len() as u64,
                    2,
                    verdef_num,
                    0,
                );
            }
            if let Some(vno) = verneed_off {
                push_shdr64(
                    &mut out,
                    nm_verneed,
                    0x6fff_fffe,
                    2,
                    vno as u64,
                    vno as u64,
                    verneed_bytes.len() as u64,
                    2,
                    verneed_num,
                    0,
                );
            }
            if let Some(sxo) = shndx_off {
                push_shdr64(
                    &mut out,
                    nm_shndx,
                    18,
                    0,
                    0,
                    sxo as u64,
                    shndx_bytes.len() as u64,
                    1,
                    0,
                    4,
                );
            }
            for _ in 0..dummy_count {
                push_shdr64(&mut out, nm_dummy, 1, 0, 0, text_off as u64, 0, 0, 0, 0);
            }
            // .text
            push_shdr64(
                &mut out,
                nm_text,
                1,
                6,
                text_off as u64,
                text_off as u64,
                64,
                0,
                0,
                0,
            );
            // .dynamic
            push_shdr64(
                &mut out,
                nm_dynamic,
                6,
                3,
                dynamic_off as u64,
                dynamic_off as u64,
                dyn_bytes.len() as u64,
                2,
                0,
                16,
            );
            // .shstrtab
            push_shdr64(
                &mut out,
                nm_shstrtab,
                3,
                0,
                0,
                shstr_off as u64,
                shstr_bytes.len() as u64,
                0,
                0,
                0,
            );

            let eh_shnum = if use_ext_secs {
                0u16
            } else {
                total_sections as u16
            };
            let eh_shstr = if use_ext_secs {
                SHN_XINDEX
            } else {
                shstrtab_sec_idx as u16
            };
            (table_off, eh_shnum, eh_shstr)
        };

        // Write ELF64 header at offset 0 and Program Headers at offset 64.
        let ehdr_phnum = if self.force_extended_phnum {
            PN_XNUM
        } else {
            total_phdrs as u16
        };
        let e_machine: u16 = match self.arch {
            ElfArch::X86_64 => 62,
            ElfArch::I386 => 3,
            ElfArch::Aarch64 => 183,
            ElfArch::Arm => 40,
            ElfArch::Ppc64 => 21,
            ElfArch::S390x => 22,
            ElfArch::Riscv => 243,
            ElfArch::LoongArch => 258,
            ElfArch::Other(c) => c,
        };

        let mut hdr = Vec::with_capacity(ehdr_len + phdr_table_len);
        hdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        hdr.extend_from_slice(&[0u8; 8]);
        hdr.extend_from_slice(&3u16.to_le_bytes()); // ET_DYN
        hdr.extend_from_slice(&e_machine.to_le_bytes());
        hdr.extend_from_slice(&1u32.to_le_bytes());
        hdr.extend_from_slice(&0u64.to_le_bytes()); // e_entry
        hdr.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
        hdr.extend_from_slice(&shoff.to_le_bytes());
        hdr.extend_from_slice(&0u32.to_le_bytes());
        hdr.extend_from_slice(&64u16.to_le_bytes());
        hdr.extend_from_slice(&56u16.to_le_bytes());
        hdr.extend_from_slice(&ehdr_phnum.to_le_bytes());
        hdr.extend_from_slice(&64u16.to_le_bytes());
        hdr.extend_from_slice(&ehdr_shnum.to_le_bytes());
        hdr.extend_from_slice(&ehdr_shstrndx.to_le_bytes());

        // Phdr 0: PT_LOAD [0 .. load_end)
        push_phdr64(
            &mut hdr,
            1,
            5,
            0,
            0,
            load_end as u64,
            load_end as u64,
            0x1000,
        );
        // Phdr 1: PT_DYNAMIC
        push_phdr64(
            &mut hdr,
            2,
            6,
            dynamic_off as u64,
            dynamic_off as u64,
            dyn_bytes.len() as u64,
            dyn_bytes.len() as u64,
            8,
        );
        if let Some((ioff, ilen)) = interp_span {
            push_phdr64(
                &mut hdr,
                3,
                4,
                ioff as u64,
                ioff as u64,
                ilen as u64,
                ilen as u64,
                1,
            );
        }
        let written_phdrs = 2 + usize::from(interp_span.is_some());
        for _ in written_phdrs..(total_phdrs as usize) {
            push_phdr64(&mut hdr, 0, 0, 0, 0, 0, 0, 0); // PT_NULL
        }

        if let Some(prefix) = out.get_mut(..hdr.len()) {
            prefix.copy_from_slice(&hdr);
        }
        let _ = (ElfClass::Elf64, ElfEndian::Little);
        out
    }
}

struct StringTable {
    buf: Vec<u8>,
}

impl StringTable {
    fn new() -> Self {
        Self { buf: vec![0] }
    }

    fn insert(&mut self, s: &str) -> u32 {
        let off = self.buf.len() as u32;
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
        off
    }

    fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

const fn encode_bind(b: SymbolBind) -> u8 {
    match b {
        SymbolBind::Local => 0,
        SymbolBind::Global => 1,
        SymbolBind::Weak => 2,
        SymbolBind::GnuUnique => 10,
        SymbolBind::Other(v) => v & 0x0f,
    }
}

const fn encode_type(t: SymbolType) -> u8 {
    match t {
        SymbolType::NoType => 0,
        SymbolType::Object => 1,
        SymbolType::Func => 2,
        SymbolType::Section => 3,
        SymbolType::File => 4,
        SymbolType::Common => 5,
        SymbolType::Tls => 6,
        SymbolType::GnuIfunc => 10,
        SymbolType::Other(v) => v & 0x0f,
    }
}

fn align_to(buf: &mut Vec<u8>, align: usize) {
    while buf.len() % align != 0 {
        buf.push(0);
    }
}

fn push_elf64_sym(
    out: &mut Vec<u8>,
    name: u32,
    info: u8,
    other: u8,
    shndx: u16,
    val: u64,
    size: u64,
) {
    out.extend_from_slice(&name.to_le_bytes());
    out.push(info);
    out.push(other);
    out.extend_from_slice(&shndx.to_le_bytes());
    out.extend_from_slice(&val.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
}

fn push_verdef_single(out: &mut Vec<u8>, flags: u16, ndx: u16, name_off: u32, has_next: bool) {
    let vd_next: u32 = if has_next { 28 } else { 0 };
    out.extend_from_slice(&1u16.to_le_bytes()); // vd_version
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&ndx.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // vd_cnt = 1
    out.extend_from_slice(&0u32.to_le_bytes()); // vd_hash
    out.extend_from_slice(&20u32.to_le_bytes()); // vd_aux
    out.extend_from_slice(&vd_next.to_le_bytes());
    out.extend_from_slice(&name_off.to_le_bytes()); // vda_name
    out.extend_from_slice(&0u32.to_le_bytes()); // vda_next
}

fn push_dyn64(out: &mut Vec<u8>, tag: i64, val: u64) {
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&val.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn push_phdr64(
    out: &mut Vec<u8>,
    p_type: u32,
    p_flags: u32,
    p_off: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
) {
    out.extend_from_slice(&p_type.to_le_bytes());
    out.extend_from_slice(&p_flags.to_le_bytes());
    out.extend_from_slice(&p_off.to_le_bytes());
    out.extend_from_slice(&p_vaddr.to_le_bytes());
    out.extend_from_slice(&p_vaddr.to_le_bytes()); // p_paddr
    out.extend_from_slice(&p_filesz.to_le_bytes());
    out.extend_from_slice(&p_memsz.to_le_bytes());
    out.extend_from_slice(&p_align.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn push_shdr64(
    out: &mut Vec<u8>,
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_off: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_entsize: u64,
) {
    out.extend_from_slice(&sh_name.to_le_bytes());
    out.extend_from_slice(&sh_type.to_le_bytes());
    out.extend_from_slice(&sh_flags.to_le_bytes());
    out.extend_from_slice(&sh_addr.to_le_bytes());
    out.extend_from_slice(&sh_off.to_le_bytes());
    out.extend_from_slice(&sh_size.to_le_bytes());
    out.extend_from_slice(&sh_link.to_le_bytes());
    out.extend_from_slice(&sh_info.to_le_bytes());
    out.extend_from_slice(&8u64.to_le_bytes()); // sh_addralign
    out.extend_from_slice(&sh_entsize.to_le_bytes());
}
