//! Functional, extended-numbering (`SHN_XINDEX`/`PN_XNUM`), adversarial, and Linux-parity tests for `binvet-elf`.

use binvet_elf::{
    parse_elf, parse_elf_with_limits, ElfArch, ElfClass, ElfEndian, ElfError, ElfParseLimits,
    SectionHeaderMode, SymbolBind, SymbolType, SyntheticElfBuilder, SyntheticExport, PN_XNUM,
    SHN_LORESERVE, SHN_XINDEX,
};

#[test]
fn extended_sections_shn_xindex_and_symtab_shndx_roundtrip() {
    let mut builder = SyntheticElfBuilder::new(ElfArch::X86_64);
    builder.soname = Some("libext.so.1".to_string());
    builder.needed.push("libc.so.6".to_string());
    builder.force_extended_sections = true;
    builder.add_versioned_export("api_calc", "LIB_1.0", false);
    builder.add_versioned_export("api_calc", "LIB_2.0", true);
    builder.add_import(
        "memcpy",
        SymbolBind::Global,
        Some(("libc.so.6", "GLIBC_2.14", false)),
    );

    let bytes = builder.build();
    // Verify raw header indeed encoded e_shnum == 0 and e_shstrndx == SHN_XINDEX (0xffff).
    assert_eq!(bytes.get(60..62), Some(&0u16.to_le_bytes()[..]));
    assert_eq!(bytes.get(62..64), Some(&SHN_XINDEX.to_le_bytes()[..]));

    let parsed = parse_elf(&bytes);
    assert!(parsed.is_ok(), "extended ELF failed: {parsed:?}");
    if let Ok(elf) = parsed {
        assert!(matches!(
            elf.section_mode,
            SectionHeaderMode::Extended { count } if count > SHN_LORESERVE
        ));
        assert!(elf.used_shstrndx_xindex);
        assert_eq!(elf.soname.as_deref(), Some("libext.so.1"));
        assert!(elf.section_names.iter().any(|s| s == ".dynsym_shndx"));

        let exports: Vec<_> = elf.exported_symbols().collect();
        assert_eq!(exports.len(), 2);
        assert!(exports
            .iter()
            .all(|s| s.used_shn_xindex && s.resolved_shndx > SHN_LORESERVE));
        assert!(exports.iter().any(|s| {
            s.name == "api_calc" && s.version.as_deref() == Some("LIB_1.0") && !s.is_default_version
        }));
        assert!(exports.iter().any(|s| {
            s.name == "api_calc" && s.version.as_deref() == Some("LIB_2.0") && s.is_default_version
        }));
    }

    // Independent cross-check with Rust `object` crate.
    let obj_res = object::File::parse(bytes.as_slice());
    assert!(
        obj_res.is_ok(),
        "object crate rejected extended ELF: {obj_res:?}"
    );
}

#[test]
fn extended_program_headers_pn_xnum_with_sections_and_stub() {
    for sectionless in [false, true] {
        let mut builder = SyntheticElfBuilder::new(ElfArch::Aarch64);
        builder.soname = Some("libpnxnum.so.2".to_string());
        builder.sectionless = sectionless;
        builder.force_extended_phnum = true;
        builder.add_export_func("PyInit__fast");

        let bytes = builder.build();
        assert_eq!(bytes.get(56..58), Some(&PN_XNUM.to_le_bytes()[..]));

        let parsed = parse_elf(&bytes);
        assert!(
            parsed.is_ok(),
            "PN_XNUM sectionless={sectionless} failed: {parsed:?}"
        );
        if let Ok(elf) = parsed {
            assert!(elf.used_pn_xnum);
            assert!(elf.program_header_count > u32::from(PN_XNUM));
            assert_eq!(elf.arch, ElfArch::Aarch64);
            assert_eq!(elf.soname.as_deref(), Some("libpnxnum.so.2"));
            assert_eq!(elf.exported_symbols().count(), 1);
        }
    }
}

#[test]
fn disambiguate_zero_shnum_zero_shoff_vs_nonzero_shoff_anomalies() {
    // 1. Genuine sectionless (`e_shnum = 0, e_shoff = 0`) succeeds via PT_DYNAMIC.
    let mut clean_sstrip = SyntheticElfBuilder::new(ElfArch::X86_64);
    clean_sstrip.sectionless = true;
    clean_sstrip.soname = Some("libsstrip.so.1".to_string());
    clean_sstrip.rpaths.push("$ORIGIN/../pkg.libs".to_string());
    clean_sstrip.add_versioned_export("api_fn", "V_1", true);
    let sstrip_bytes = clean_sstrip.build();
    assert_eq!(sstrip_bytes.get(40..48), Some(&0u64.to_le_bytes()[..]));
    assert_eq!(sstrip_bytes.get(60..62), Some(&0u16.to_le_bytes()[..]));

    let ok_sstrip = parse_elf(&sstrip_bytes);
    assert!(ok_sstrip.is_ok(), "clean sectionless failed: {ok_sstrip:?}");
    if let Ok(elf) = ok_sstrip {
        assert_eq!(elf.section_mode, SectionHeaderMode::Sectionless);
        assert_eq!(elf.soname.as_deref(), Some("libsstrip.so.1"));
        assert_eq!(elf.rpaths, vec!["$ORIGIN/../pkg.libs".to_string()]);
        assert_eq!(elf.exported_symbols().count(), 1);
    }

    // 2. Adversarial `e_shnum == 0` with `e_shoff != 0` and `shdr[0].sh_size == 0` (without PN_XNUM)
    //    or `shdr[0].sh_size < SHN_LORESERVE` MUST be rejected as AnomalousZeroShnumNonZeroShoff!
    let mut standard = SyntheticElfBuilder::new(ElfArch::X86_64);
    standard.add_export_func("foo");
    let mut half_stripped = standard.build();
    // Overwrite only e_shnum = 0 and e_shstrndx = 0 while leaving e_shoff != 0!
    if let Some(s) = half_stripped.get_mut(60..64) {
        s.copy_from_slice(&[0, 0, 0, 0]);
    }
    let anom1 = parse_elf(&half_stripped);
    assert!(
        matches!(
            anom1,
            Err(ElfError::AnomalousZeroShnumNonZeroShoff { shdr0_size: 0, .. })
        ),
        "expected AnomalousZeroShnumNonZeroShoff(0), got {anom1:?}"
    );

    // Set shdr[0].sh_size = 9 (non-zero, yet < SHN_LORESERVE = 65280).
    let shoff = u64::from_le_bytes([
        half_stripped.get(40).copied().unwrap_or(0),
        half_stripped.get(41).copied().unwrap_or(0),
        half_stripped.get(42).copied().unwrap_or(0),
        half_stripped.get(43).copied().unwrap_or(0),
        half_stripped.get(44).copied().unwrap_or(0),
        half_stripped.get(45).copied().unwrap_or(0),
        half_stripped.get(46).copied().unwrap_or(0),
        half_stripped.get(47).copied().unwrap_or(0),
    ]) as usize;
    if let Some(s) = half_stripped.get_mut(shoff + 32..shoff + 40) {
        s.copy_from_slice(&9u64.to_le_bytes());
    }
    let anom2 = parse_elf(&half_stripped);
    assert!(
        matches!(
            anom2,
            Err(ElfError::AnomalousZeroShnumNonZeroShoff { shdr0_size: 9, .. })
        ),
        "expected AnomalousZeroShnumNonZeroShoff(9), got {anom2:?}"
    );

    // 3. `e_shnum == 0` with `e_shoff` pointing past EOF -> TruncatedExtendedShdrZero.
    let mut oob_shoff = sstrip_bytes.clone();
    if let Some(s) = oob_shoff.get_mut(40..48) {
        s.copy_from_slice(&0xffff_ff00u64.to_le_bytes());
    }
    if let Some(s) = oob_shoff.get_mut(58..60) {
        s.copy_from_slice(&64u16.to_le_bytes());
    }
    assert_eq!(
        parse_elf(&oob_shoff),
        Err(ElfError::TruncatedExtendedShdrZero)
    );

    // 4. `PN_XNUM` or `SHN_XINDEX` when `e_shoff == 0` -> ExtendedHeaderWithoutShdrZero.
    let mut bad_pn = sstrip_bytes.clone();
    if let Some(s) = bad_pn.get_mut(56..58) {
        s.copy_from_slice(&PN_XNUM.to_le_bytes());
    }
    assert_eq!(
        parse_elf(&bad_pn),
        Err(ElfError::ExtendedHeaderWithoutShdrZero("PN_XNUM"))
    );

    let mut bad_shstr = sstrip_bytes;
    if let Some(s) = bad_shstr.get_mut(62..64) {
        s.copy_from_slice(&SHN_XINDEX.to_le_bytes());
    }
    assert_eq!(
        parse_elf(&bad_shstr),
        Err(ElfError::ExtendedHeaderWithoutShdrZero("SHN_XINDEX"))
    );
}

#[test]
fn sht_vs_pt_dynamic_mismatch_and_version_anchor_filtering() {
    let mut builder = SyntheticElfBuilder::new(ElfArch::X86_64);
    builder.soname = Some("libsym.so.1".to_string());
    // Emit GNU ld style zero-size SHN_ABS STT_OBJECT version anchor alongside real export.
    builder.exports.push(SyntheticExport {
        name: "LIB_1.0".to_string(),
        bind: SymbolBind::Global,
        sym_type: SymbolType::Object,
        version: Some(("LIB_1.0".to_string(), true)),
        is_abs_anchor: true,
    });
    builder.add_versioned_export("real_fn", "LIB_1.0", true);
    builder.add_import(
        "getrandom",
        SymbolBind::Weak,
        Some(("libc.so.6", "GLIBC_2.25", true)),
    );

    let mut raw = builder.build();
    let parsed = parse_elf(&raw);
    assert!(parsed.is_ok());
    if let Ok(elf) = parsed {
        // SHN_ABS version anchor is preserved in `dynsyms` (`readelf` parity) and excluded from `exported_symbols()`.
        assert!(elf
            .dynsyms
            .iter()
            .any(|s| s.name == "LIB_1.0" && s.is_version_anchor));
        let exported: Vec<_> = elf.exported_symbols().collect();
        assert_eq!(exported.len(), 1);
        assert_eq!(exported.first().map(|s| s.name.as_str()), Some("real_fn"));

        let undef: Vec<_> = elf.undefined_symbols().collect();
        assert_eq!(undef.len(), 1);
        assert_eq!(undef.first().map(|s| s.bind), Some(SymbolBind::Weak));
        assert_eq!(undef.first().map(|s| s.is_verneed_weak), Some(true));
    }

    // Tamper `SHT_DYNSYM` (section #1) `sh_offset` by +8 bytes so it disagrees with `DT_SYMTAB`!
    let shoff = u64::from_le_bytes([
        raw.get(40).copied().unwrap_or(0),
        raw.get(41).copied().unwrap_or(0),
        raw.get(42).copied().unwrap_or(0),
        raw.get(43).copied().unwrap_or(0),
        raw.get(44).copied().unwrap_or(0),
        raw.get(45).copied().unwrap_or(0),
        raw.get(46).copied().unwrap_or(0),
        raw.get(47).copied().unwrap_or(0),
    ]) as usize;
    let sh1_sh_offset_pos = shoff + 64 + 24;
    if let Some(slot) = raw.get_mut(sh1_sh_offset_pos..sh1_sh_offset_pos + 8) {
        slot.copy_from_slice(&0x10u64.to_le_bytes());
    }
    let mismatch = parse_elf(&raw);
    assert!(
        matches!(
            mismatch,
            Err(ElfError::InconsistentSectionAndProgramHeaders { .. })
        ),
        "expected InconsistentSectionAndProgramHeaders, got {mismatch:?}"
    );
}

#[test]
fn elf32_little_endian_and_elf64_big_endian_headers_supported() {
    // Minimal ELF32 i386 ET_DYN (`e_shnum=0, e_shoff=0, e_phnum=0`).
    let mut elf32 = vec![0u8; 52];
    if let Some(s) = elf32.get_mut(..6) {
        s.copy_from_slice(&[0x7f, b'E', b'L', b'F', 1, 1]);
    }
    if let Some(s) = elf32.get_mut(16..18) {
        s.copy_from_slice(&3u16.to_le_bytes());
    }
    if let Some(s) = elf32.get_mut(18..20) {
        s.copy_from_slice(&3u16.to_le_bytes()); // EM_386
    }
    let p32 = parse_elf(&elf32);
    assert!(p32.is_ok());
    if let Ok(e) = p32 {
        assert_eq!(e.class, ElfClass::Elf32);
        assert_eq!(e.endian, ElfEndian::Little);
        assert_eq!(e.arch.policy_arch_name(e.class, e.endian), Some("i686"));
    }

    // Minimal ELF64 s390x big-endian ET_DYN (`e_shnum=0, e_shoff=0, e_phnum=0`).
    let mut elf64_be = vec![0u8; 64];
    if let Some(s) = elf64_be.get_mut(..6) {
        s.copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 2]);
    }
    if let Some(s) = elf64_be.get_mut(16..18) {
        s.copy_from_slice(&3u16.to_be_bytes());
    }
    if let Some(s) = elf64_be.get_mut(18..20) {
        s.copy_from_slice(&22u16.to_be_bytes()); // EM_S390
    }
    let p64 = parse_elf(&elf64_be);
    assert!(p64.is_ok());
    if let Ok(e) = p64 {
        assert_eq!(e.class, ElfClass::Elf64);
        assert_eq!(e.endian, ElfEndian::Big);
        assert_eq!(e.arch.policy_arch_name(e.class, e.endian), Some("s390x"));
    }
}

#[test]
fn deterministic_50k_elf_mutation_and_truncation_zero_panics() {
    let mut b1 = SyntheticElfBuilder::new(ElfArch::X86_64);
    b1.soname = Some("libfuzz.so.1".to_string());
    b1.needed.push("libc.so.6".to_string());
    b1.runpaths.push("$ORIGIN/../fuzz.libs".to_string());
    b1.add_versioned_export("fn_a", "V1", false);
    b1.add_versioned_export("fn_a", "V2", true);
    b1.add_import(
        "memfd_create",
        SymbolBind::Global,
        Some(("libc.so.6", "GLIBC_2.27", false)),
    );

    let mut b2 = b1.clone();
    b2.sectionless = true;

    let seeds = [b1.build(), b2.build()];
    let tight = ElfParseLimits {
        max_sections: 1024,
        max_program_headers: 1024,
        max_dynamic_symbols: 4096,
        max_version_entries: 512,
    };

    for seed in &seeds {
        for cut in 0..seed.len() {
            if let Some(prefix) = seed.get(..cut) {
                let _ = parse_elf_with_limits(prefix, &tight);
            }
        }
    }

    let mut state: u64 = 0x243f_6a88_85a3_08d3;
    let mut next_u64 = || -> u64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let mut buf = Vec::with_capacity(2048);
    for iter in 0..50_000usize {
        let Some(base) = seeds.get(iter % seeds.len()) else {
            continue;
        };
        buf.clear();
        buf.extend_from_slice(base);
        let n = 1 + ((next_u64() % 4) as usize);
        for _ in 0..n {
            if buf.is_empty() {
                break;
            }
            let pos = (next_u64() as usize) % buf.len();
            let flip = (next_u64() & 0xff) as u8;
            if let Some(slot) = buf.get_mut(pos) {
                *slot ^= flip;
            }
        }
        let _ = parse_elf_with_limits(&buf, &tight);
    }
}

#[test]
fn optional_linux_torture_and_real_pypi_parity() {
    if let Ok(torture_dir) = std::env::var("BINVET_LINUX_TORTURE_DIR") {
        let v1_path = std::path::Path::new(&torture_dir).join("libsymver_v1.so");
        let v2_path = std::path::Path::new(&torture_dir).join("libsymver_v2.so");
        let sstrip_path = std::path::Path::new(&torture_dir).join("libsymver_sstripped.so");
        let weak_path = std::path::Path::new(&torture_dir).join("libweak_v2.so");

        if let (Ok(v1_b), Ok(v2_b), Ok(ss_b), Ok(wk_b)) = (
            std::fs::read(&v1_path),
            std::fs::read(&v2_path),
            std::fs::read(&sstrip_path),
            std::fs::read(&weak_path),
        ) {
            let v1 = parse_elf(&v1_b);
            let v2 = parse_elf(&v2_b);
            let ss = parse_elf(&ss_b);
            let wk = parse_elf(&wk_b);
            assert!(v1.is_ok() && v2.is_ok() && ss.is_ok() && wk.is_ok());

            if let (Ok(e1), Ok(e2), Ok(ess), Ok(ewk)) = (v1, v2, ss, wk) {
                // Match GNU readelf 2.40: libsymver_v1 has 9 dynsym entries, 2 version anchors, 2 real api_calc exports (@LIB_1.0 and @@LIB_2.0).
                assert_eq!(e1.dynsyms.len(), 9);
                assert_eq!(e1.exported_symbols().count(), 2);
                // libsymver_v2 dropped api_calc@LIB_1.0 -> 1 real export left.
                assert_eq!(e2.exported_symbols().count(), 1);
                // Sectionless libsymver_sstripped.so (DT_GNU_HASH only, e_shnum=0, e_shoff=0) matches v1 100%!
                assert_eq!(ess.section_mode, SectionHeaderMode::Sectionless);
                assert_eq!(ess.soname, e1.soname);
                assert_eq!(ess.dynsyms.len(), e1.dynsyms.len());
                let keys1: Vec<_> = e1.exported_symbols().map(|s| s.versioned_key()).collect();
                let keysss: Vec<_> = ess.exported_symbols().map(|s| s.versioned_key()).collect();
                assert_eq!(keys1, keysss);
                // libweak_v2 has WEAK undefined getrandom.
                assert!(ewk
                    .undefined_symbols()
                    .any(|s| s.name == "getrandom" && s.bind == SymbolBind::Weak));
            }
        }
    }

    if let Ok(real_dir) = std::env::var("BINVET_REAL_CORPUS_DIR") {
        if let Ok(rd) = std::fs::read_dir(&real_dir) {
            let mut elf_count = 0usize;
            for entry in rd.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) != Some("whl") {
                    continue;
                }
                if let Ok(whl) = binvet_archive::inspect_wheel_path(
                    &p,
                    &binvet_archive::ArchiveLimits::default(),
                ) {
                    for elf_file in whl.elf_entries() {
                        let res = parse_elf(&elf_file.data);
                        assert!(
                            res.is_ok(),
                            "failed to parse real wheel ELF {} in {}: {res:?}",
                            elf_file.path,
                            p.display()
                        );
                        elf_count += 1;
                    }
                }
            }
            assert!(
                elf_count >= 12,
                "expected >= 12 real ELF objects, got {elf_count}"
            );
        }
    }
}
