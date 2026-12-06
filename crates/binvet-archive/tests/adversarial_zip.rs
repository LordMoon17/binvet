//! Comprehensive functional, ZIP64, Data Descriptor, `RECORD`, and adversarial tests for `binvet-archive`.

use binvet_archive::{
    crc32_ieee, deflate_raw, inspect_wheel_bytes, parse_wheel_filename, read_zip_bytes,
    urlsafe_b64_nopad_decode, urlsafe_b64_nopad_encode, ArchiveError, ArchiveLimits,
    DeterministicZipBuilder, EntryEncoding, WheelDiagnosticCode, CDFH_SIG, DATA_DESC_SIG,
    EOCD64_LOCATOR_SIG, EOCD64_SIG, EOCD_SIG, LFH_SIG,
};

fn build_data_descriptor_zip(
    name: &str,
    raw: &[u8],
    signed: bool,
    zip64: bool,
    tamper_dd_crc: bool,
) -> Vec<u8> {
    let payload = deflate_raw(raw);
    let crc = crc32_ieee(raw);
    let dd_crc = if tamper_dd_crc {
        crc ^ 0xdead_beef
    } else {
        crc
    };
    let comp = payload.len() as u64;
    let uncomp = raw.len() as u64;
    let name_b = name.as_bytes();
    let mut out = Vec::new();

    let lfh_extra: Vec<u8> = if zip64 {
        let mut ex = Vec::with_capacity(20);
        ex.extend_from_slice(&0x0001u16.to_le_bytes());
        ex.extend_from_slice(&16u16.to_le_bytes());
        ex.extend_from_slice(&0u64.to_le_bytes());
        ex.extend_from_slice(&0u64.to_le_bytes());
        ex
    } else {
        Vec::new()
    };

    out.extend_from_slice(&LFH_SIG.to_le_bytes());
    out.extend_from_slice(&(if zip64 { 45u16 } else { 20u16 }).to_le_bytes());
    out.extend_from_slice(&0x0008u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
    out.extend_from_slice(&(lfh_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(name_b);
    out.extend_from_slice(&lfh_extra);
    out.extend_from_slice(&payload);

    if signed {
        out.extend_from_slice(&DATA_DESC_SIG.to_le_bytes());
    }
    out.extend_from_slice(&dd_crc.to_le_bytes());
    if zip64 {
        out.extend_from_slice(&comp.to_le_bytes());
        out.extend_from_slice(&uncomp.to_le_bytes());
    } else {
        out.extend_from_slice(&(comp as u32).to_le_bytes());
        out.extend_from_slice(&(uncomp as u32).to_le_bytes());
    }

    let cd_off = out.len() as u64;
    let cd_extra: Vec<u8> = if zip64 {
        let mut ex = Vec::with_capacity(28);
        ex.extend_from_slice(&0x0001u16.to_le_bytes());
        ex.extend_from_slice(&24u16.to_le_bytes());
        ex.extend_from_slice(&uncomp.to_le_bytes());
        ex.extend_from_slice(&comp.to_le_bytes());
        ex.extend_from_slice(&0u64.to_le_bytes());
        ex
    } else {
        Vec::new()
    };

    let mut cd = Vec::new();
    cd.extend_from_slice(&CDFH_SIG.to_le_bytes());
    cd.extend_from_slice(&(if zip64 { 45u16 } else { 20u16 }).to_le_bytes());
    cd.extend_from_slice(&(if zip64 { 45u16 } else { 20u16 }).to_le_bytes());
    cd.extend_from_slice(&0x0008u16.to_le_bytes());
    cd.extend_from_slice(&8u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&crc.to_le_bytes());
    cd.extend_from_slice(&(if zip64 { u32::MAX } else { comp as u32 }).to_le_bytes());
    cd.extend_from_slice(&(if zip64 { u32::MAX } else { uncomp as u32 }).to_le_bytes());
    cd.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
    cd.extend_from_slice(&(cd_extra.len() as u16).to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u32.to_le_bytes());
    cd.extend_from_slice(&(if zip64 { u32::MAX } else { 0u32 }).to_le_bytes());
    cd.extend_from_slice(name_b);
    cd.extend_from_slice(&cd_extra);

    let cd_size = cd.len() as u64;
    out.extend_from_slice(&cd);

    if zip64 {
        let z64_off = out.len() as u64;
        out.extend_from_slice(&EOCD64_SIG.to_le_bytes());
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&1u64.to_le_bytes());
        out.extend_from_slice(&1u64.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());

        out.extend_from_slice(&EOCD64_LOCATOR_SIG.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&z64_off.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());

        out.extend_from_slice(&EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&u16::MAX.to_le_bytes());
        out.extend_from_slice(&u16::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
    } else {
        out.extend_from_slice(&EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&(cd_size as u32).to_le_bytes());
        out.extend_from_slice(&(cd_off as u32).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
    }

    out
}

fn build_zip64_standard_entry(name: &str, raw: &[u8]) -> Vec<u8> {
    let payload = deflate_raw(raw);
    let crc = crc32_ieee(raw);
    let comp = payload.len() as u64;
    let uncomp = raw.len() as u64;
    let name_b = name.as_bytes();

    let mut lfh_extra = Vec::with_capacity(20);
    lfh_extra.extend_from_slice(&0x0001u16.to_le_bytes());
    lfh_extra.extend_from_slice(&16u16.to_le_bytes());
    lfh_extra.extend_from_slice(&uncomp.to_le_bytes());
    lfh_extra.extend_from_slice(&comp.to_le_bytes());

    let mut out = Vec::new();
    out.extend_from_slice(&LFH_SIG.to_le_bytes());
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
    out.extend_from_slice(&(lfh_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(name_b);
    out.extend_from_slice(&lfh_extra);
    out.extend_from_slice(&payload);

    let cd_off = out.len() as u64;
    let mut cd_extra = Vec::with_capacity(28);
    cd_extra.extend_from_slice(&0x0001u16.to_le_bytes());
    cd_extra.extend_from_slice(&24u16.to_le_bytes());
    cd_extra.extend_from_slice(&uncomp.to_le_bytes());
    cd_extra.extend_from_slice(&comp.to_le_bytes());
    cd_extra.extend_from_slice(&0u64.to_le_bytes());

    let mut cd = Vec::new();
    cd.extend_from_slice(&CDFH_SIG.to_le_bytes());
    cd.extend_from_slice(&45u16.to_le_bytes());
    cd.extend_from_slice(&45u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&8u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&crc.to_le_bytes());
    cd.extend_from_slice(&u32::MAX.to_le_bytes());
    cd.extend_from_slice(&u32::MAX.to_le_bytes());
    cd.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
    cd.extend_from_slice(&(cd_extra.len() as u16).to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u32.to_le_bytes());
    cd.extend_from_slice(&u32::MAX.to_le_bytes());
    cd.extend_from_slice(name_b);
    cd.extend_from_slice(&cd_extra);

    let cd_size = cd.len() as u64;
    out.extend_from_slice(&cd);

    let z64_off = out.len() as u64;
    out.extend_from_slice(&EOCD64_SIG.to_le_bytes());
    out.extend_from_slice(&44u64.to_le_bytes());
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&1u64.to_le_bytes());
    out.extend_from_slice(&1u64.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());

    out.extend_from_slice(&EOCD64_LOCATOR_SIG.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&z64_off.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());

    out.extend_from_slice(&EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&u16::MAX.to_le_bytes());
    out.extend_from_slice(&u16::MAX.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn valid_standard_and_zip64_roundtrip() {
    let mut builder = DeterministicZipBuilder::new();
    builder.add_file(
        "pkg/__init__.py",
        b"x = 1\n".to_vec(),
        EntryEncoding::Stored,
    );
    builder.add_file(
        "pkg/ext.so",
        b"\x7fELF\x02\x01\x01\x00test-payload-repeated-test-payload".to_vec(),
        EntryEncoding::Deflate,
    );
    let raw = builder.finish_zip();
    let parsed = read_zip_bytes(&raw, &ArchiveLimits::default());
    assert!(parsed.is_ok(), "unexpected error: {parsed:?}");
    if let Ok(arch) = parsed {
        assert!(!arch.is_zip64_trailer);
        assert_eq!(arch.files.len(), 2);
        assert_eq!(
            arch.files.first().map(|f| f.path.as_str()),
            Some("pkg/__init__.py")
        );
    }

    let z64_raw = build_zip64_standard_entry("pkg/big.so", &[0x5au8; 80_000]);
    let z64_res = read_zip_bytes(&z64_raw, &ArchiveLimits::default());
    assert!(z64_res.is_ok(), "ZIP64 failed: {z64_res:?}");
    if let Ok(arch) = z64_res {
        assert!(arch.is_zip64_trailer);
        assert_eq!(arch.files.len(), 1);
        assert_eq!(arch.files.first().map(|f| f.is_zip64), Some(true));
        assert_eq!(arch.files.first().map(|f| f.data.len()), Some(80_000));
    }
}

#[test]
fn data_descriptors_signed_and_unsigned_32_and_64_bit() {
    for (signed, zip64) in [(true, false), (false, false), (true, true), (false, true)] {
        let raw = build_data_descriptor_zip(
            "pkg/dd.so",
            b"hello-data-descriptor-world",
            signed,
            zip64,
            false,
        );
        let res = read_zip_bytes(&raw, &ArchiveLimits::default());
        assert!(
            res.is_ok(),
            "Data Descriptor signed={signed} zip64={zip64} failed: {res:?}"
        );
        if let Ok(arch) = res {
            let first = arch.files.first();
            assert_eq!(first.map(|f| f.has_data_descriptor), Some(true));
            assert_eq!(first.map(|f| f.is_zip64), Some(zip64));
            assert_eq!(
                first.map(|f| f.data.as_slice()),
                Some(b"hello-data-descriptor-world".as_slice())
            );
        }

        let bad = build_data_descriptor_zip(
            "pkg/dd.so",
            b"hello-data-descriptor-world",
            signed,
            zip64,
            true,
        );
        let bad_res = read_zip_bytes(&bad, &ArchiveLimits::default());
        assert_eq!(
            bad_res,
            Err(ArchiveError::DataDescriptorMismatch {
                entry: "pkg/dd.so".to_string()
            })
        );
    }
}

#[test]
fn adversarial_duplicate_and_malformed_paths_rejected() {
    let bad_paths: &[&[u8]] = &[
        b"/etc/passwd",
        b"../evil.so",
        b"pkg/../../evil.so",
        b"pkg/./mod.so",
        b"pkg\\mod.so",
        b"C:mod.so",
        b"pkg//mod.so",
        b"pkg/mod\0.so",
        b"pkg/mod\x1f.so",
        &[0xff, 0xfe, b'.', b's', b'o'],
    ];

    for &bad in bad_paths {
        let mut raw = DeterministicZipBuilder::new()
            .add_file("a".repeat(bad.len()), b"ok".to_vec(), EntryEncoding::Stored)
            .finish_zip();
        if let Some(lfh_slice) = raw.get_mut(30..30 + bad.len()) {
            lfh_slice.copy_from_slice(bad);
        }
        let cd_name_start = 30 + bad.len() + 2 + 46;
        if let Some(cd_slice) = raw.get_mut(cd_name_start..cd_name_start + bad.len()) {
            cd_slice.copy_from_slice(bad);
        }
        let res = read_zip_bytes(&raw, &ArchiveLimits::default());
        assert!(
            matches!(res, Err(ArchiveError::MalformedPath { .. })),
            "expected MalformedPath for {bad:?}, got {res:?}"
        );
    }

    for (p1, p2) in [("pkg/a.so", "pkg/a.so"), ("pkg/a.so", "pkg/a.so/")] {
        let mut b = DeterministicZipBuilder::new();
        b.add_file(p1, Vec::new(), EntryEncoding::Stored);
        b.add_file(p2, Vec::new(), EntryEncoding::Stored);
        let res = read_zip_bytes(&b.finish_zip(), &ArchiveLimits::default());
        assert!(
            matches!(res, Err(ArchiveError::DuplicateEntry { .. })),
            "expected DuplicateEntry for ({p1}, {p2}), got {res:?}"
        );
    }
}

#[test]
fn adversarial_overlapping_spans_and_trailer_anomalies_rejected() {
    let mut inner_lfh = Vec::new();
    inner_lfh.extend_from_slice(&LFH_SIG.to_le_bytes());
    inner_lfh.extend_from_slice(&20u16.to_le_bytes());
    inner_lfh.extend_from_slice(&0u16.to_le_bytes());
    inner_lfh.extend_from_slice(&0u16.to_le_bytes());
    inner_lfh.extend_from_slice(&0u16.to_le_bytes());
    inner_lfh.extend_from_slice(&0u16.to_le_bytes());
    let inner_crc = crc32_ieee(b"Z");
    inner_lfh.extend_from_slice(&inner_crc.to_le_bytes());
    inner_lfh.extend_from_slice(&1u32.to_le_bytes());
    inner_lfh.extend_from_slice(&1u32.to_le_bytes());
    inner_lfh.extend_from_slice(&8u16.to_le_bytes());
    inner_lfh.extend_from_slice(&0u16.to_le_bytes());
    inner_lfh.extend_from_slice(b"pkg/x.py");
    inner_lfh.extend_from_slice(b"Z");

    let mut poly = DeterministicZipBuilder::new();
    poly.add_file("pkg/outer.bin", inner_lfh, EntryEncoding::Stored);
    poly.add_file("pkg/x.py", b"Z".to_vec(), EntryEncoding::Stored);
    let mut poly_bytes = poly.finish_zip();
    let eocd_pos = poly_bytes.len() - 22;
    let cd_off = u32::from_le_bytes([
        poly_bytes.get(eocd_pos + 16).copied().unwrap_or(0),
        poly_bytes.get(eocd_pos + 17).copied().unwrap_or(0),
        poly_bytes.get(eocd_pos + 18).copied().unwrap_or(0),
        poly_bytes.get(eocd_pos + 19).copied().unwrap_or(0),
    ]) as usize;
    let cd2_off = cd_off + (46 + 13);
    if let Some(slot) = poly_bytes.get_mut(cd2_off + 42..cd2_off + 46) {
        slot.copy_from_slice(&43u32.to_le_bytes());
    }
    let overlap_res = read_zip_bytes(&poly_bytes, &ArchiveLimits::default());
    assert!(
        matches!(overlap_res, Err(ArchiveError::OverlappingSpans { .. })),
        "expected OverlappingSpans, got {overlap_res:?}"
    );

    let mut trailing = DeterministicZipBuilder::new()
        .add_file("pkg/one.py", b"same".to_vec(), EntryEncoding::Stored)
        .finish_zip();
    trailing.extend_from_slice(b"SMUGGLED");
    assert_eq!(
        read_zip_bytes(&trailing, &ArchiveLimits::default()),
        Err(ArchiveError::TrailingBytesAfterEocd { trailing: 8 })
    );

    let mut missing_z64 = DeterministicZipBuilder::new()
        .add_file("pkg/a.py", b"1".to_vec(), EntryEncoding::Stored)
        .finish_zip();
    let eocd = missing_z64.len() - 22;
    if let Some(s) = missing_z64.get_mut(eocd + 10..eocd + 12) {
        s.copy_from_slice(&u16::MAX.to_le_bytes());
    }
    assert_eq!(
        read_zip_bytes(&missing_z64, &ArchiveLimits::default()),
        Err(ArchiveError::MissingZip64Structures)
    );

    let mut bad_z64 = build_zip64_standard_entry("pkg/z.so", b"zip64-payload");
    let eocd_z = bad_z64.len() - 22;
    if let Some(s) = bad_z64.get_mut(eocd_z + 8..eocd_z + 12) {
        s.copy_from_slice(&[2, 0, 2, 0]);
    }
    assert_eq!(
        read_zip_bytes(&bad_z64, &ArchiveLimits::default()),
        Err(ArchiveError::InconsistentZip64Eocd("entries_on_disk"))
    );
}

#[test]
fn adversarial_decompression_bombs_and_header_lies_bounded() {
    let zeros = vec![0u8; 200_000];
    let bomb = DeterministicZipBuilder::new()
        .add_file("pkg/bomb.so", zeros, EntryEncoding::Deflate)
        .finish_zip();
    let tight_limits = ArchiveLimits {
        max_archive_bytes: 10 * 1024 * 1024,
        max_entries: 128,
        max_entry_uncompressed_bytes: 64 * 1024,
        max_total_uncompressed_bytes: 128 * 1024,
    };
    assert_eq!(
        read_zip_bytes(&bomb, &tight_limits),
        Err(ArchiveError::EntryUncompressedLimitExceeded {
            entry: "pkg/bomb.so".to_string(),
            limit: 64 * 1024,
        })
    );

    let mut multi = DeterministicZipBuilder::new();
    multi.add_file("pkg/1.bin", vec![b'A'; 50_000], EntryEncoding::Deflate);
    multi.add_file("pkg/2.bin", vec![b'B'; 50_000], EntryEncoding::Deflate);
    multi.add_file("pkg/3.bin", vec![b'C'; 50_000], EntryEncoding::Deflate);
    assert_eq!(
        read_zip_bytes(&multi.finish_zip(), &tight_limits),
        Err(ArchiveError::TotalUncompressedLimitExceeded { limit: 128 * 1024 })
    );

    let mut fake_4gib = build_zip64_standard_entry("pkg/lie.so", b"tiny");
    let four_gib: u64 = 4 * 1024 * 1024 * 1024;
    let lfh_z64_uncomp = 30 + 10 + 4;
    if let Some(s) = fake_4gib.get_mut(lfh_z64_uncomp..lfh_z64_uncomp + 8) {
        s.copy_from_slice(&four_gib.to_le_bytes());
    }
    let mut cd_pos = None;
    for off in 50..fake_4gib.len().saturating_sub(46) {
        if fake_4gib.get(off..off + 4) == Some(&CDFH_SIG.to_le_bytes()) {
            cd_pos = Some(off);
            break;
        }
    }
    if let Some(cp) = cd_pos {
        let cd_z64_uncomp = cp + 46 + 10 + 4;
        if let Some(s) = fake_4gib.get_mut(cd_z64_uncomp..cd_z64_uncomp + 8) {
            s.copy_from_slice(&four_gib.to_le_bytes());
        }
    }
    assert!(matches!(
        read_zip_bytes(&fake_4gib, &ArchiveLimits::default()),
        Err(ArchiveError::EntryUncompressedLimitExceeded { .. })
    ));
}

#[test]
fn wheel_record_and_tag_mismatch_diagnostics() {
    let valid_whl = DeterministicZipBuilder::build_wheel(
        "demo_pkg",
        "1.2.0",
        &["cp312-abi3-manylinux_2_17_x86_64"],
        Some(">=3.12"),
        &[("demo_pkg/_core.abi3.so", b"\x7fELF\x02\x01\x01\x00stub")],
    );
    let expanded_whl = DeterministicZipBuilder::build_wheel(
        "demo_pkg",
        "1.2.0",
        &[
            "cp312-abi3-manylinux_2_17_x86_64",
            "cp312-abi3-manylinux2014_x86_64",
        ],
        Some(">=3.12"),
        &[("demo_pkg/_core.abi3.so", b"\x7fELF\x02\x01\x01\x00stub")],
    );
    let ok_wheel = inspect_wheel_bytes(
        "demo_pkg-1.2.0-cp312-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
        &expanded_whl,
        &ArchiveLimits::default(),
    );
    assert!(ok_wheel.is_ok());
    if let Ok(w) = ok_wheel {
        assert!(
            w.diagnostics.is_empty(),
            "expected clean diagnostics, got {:?}",
            w.diagnostics
        );
        assert_eq!(w.elf_entries().count(), 1);
        assert_eq!(w.metadata.requires_python.as_deref(), Some(">=3.12"));
    }

    let mismatch = inspect_wheel_bytes(
        "demo_pkg-1.2.0-cp312-abi3-manylinux_2_28_x86_64.whl",
        &valid_whl,
        &ArchiveLimits::default(),
    );
    assert!(mismatch.is_ok());
    if let Ok(w) = mismatch {
        assert!(w
            .diagnostics
            .iter()
            .any(|d| d.code == WheelDiagnosticCode::WheelTagMetadataMismatch));
    }

    let mut unlisted_builder = DeterministicZipBuilder::new();
    let wheel_body = b"Wheel-Version: 1.0\nTag: cp312-cp312-manylinux_2_17_x86_64\n\n";
    let meta_body = b"Metadata-Version: 2.1\nName: demo_pkg\nVersion: 1.0.0\n\n";
    let record_body = String::from("demo_pkg-1.0.0.dist-info/METADATA,sha256=")
        + &urlsafe_b64_nopad_encode(&sha2_digest(meta_body))
        + &format!(",{}\n", meta_body.len())
        + "demo_pkg-1.0.0.dist-info/WHEEL,sha256="
        + &urlsafe_b64_nopad_encode(&sha2_digest(wheel_body))
        + &format!(",{}\n", wheel_body.len())
        + "demo_pkg-1.0.0.dist-info/RECORD,,\n";
    unlisted_builder.add_file(
        "demo_pkg/stealth.so",
        b"\x7fELF\x02\x01\x01\x00hidden".to_vec(),
        EntryEncoding::Deflate,
    );
    unlisted_builder.add_file(
        "demo_pkg-1.0.0.dist-info/METADATA",
        meta_body.to_vec(),
        EntryEncoding::Deflate,
    );
    unlisted_builder.add_file(
        "demo_pkg-1.0.0.dist-info/WHEEL",
        wheel_body.to_vec(),
        EntryEncoding::Deflate,
    );
    unlisted_builder.add_file(
        "demo_pkg-1.0.0.dist-info/RECORD",
        record_body.into_bytes(),
        EntryEncoding::Deflate,
    );
    let unlisted_res = inspect_wheel_bytes(
        "demo_pkg-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
        &unlisted_builder.finish_zip(),
        &ArchiveLimits::default(),
    );
    assert!(unlisted_res.is_ok());
    if let Ok(w) = unlisted_res {
        assert!(w
            .diagnostics
            .iter()
            .any(|d| d.code == WheelDiagnosticCode::UnlistedBinaryNotInRecord));
    }

    let sample = b"\x00\xff\x10\x20\x30binvet-record-digest!!";
    let encoded = urlsafe_b64_nopad_encode(sample);
    assert_eq!(
        urlsafe_b64_nopad_decode(&encoded).as_deref(),
        Some(sample.as_slice())
    );
    assert!(parse_wheel_filename("not_a_wheel.tar.gz").is_err());
}

fn sha2_digest(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

#[test]
fn deterministic_100k_mutation_and_truncation_campaign_zero_panics() {
    let seeds = [
        DeterministicZipBuilder::build_wheel(
            "fuzz_pkg",
            "0.1.0",
            &["cp312-cp312-manylinux_2_17_x86_64"],
            Some(">=3.10"),
            &[(
                "fuzz_pkg/_ext.so",
                b"\x7fELF\x02\x01\x01\x00abcdef0123456789",
            )],
        ),
        build_zip64_standard_entry("fuzz_pkg/z64.so", b"zip64-seed-content"),
        build_data_descriptor_zip("fuzz_pkg/dd.so", b"dd-seed-content", true, false, false),
        build_data_descriptor_zip("fuzz_pkg/dd64.so", b"dd64-seed-content", false, true, false),
    ];

    let limits = ArchiveLimits {
        max_archive_bytes: 1024 * 1024,
        max_entries: 64,
        max_entry_uncompressed_bytes: 64 * 1024,
        max_total_uncompressed_bytes: 128 * 1024,
    };

    for seed in &seeds {
        for cut in 0..seed.len() {
            if let Some(prefix) = seed.get(..cut) {
                let _ = read_zip_bytes(prefix, &limits);
            }
        }
    }

    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_u64 = || -> u64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let mut scratch = Vec::with_capacity(1024);
    for iter in 0..100_000usize {
        let Some(base) = seeds.get(iter % seeds.len()) else {
            continue;
        };
        scratch.clear();
        scratch.extend_from_slice(base);
        let mutations = 1 + ((next_u64() % 4) as usize);
        for _ in 0..mutations {
            if scratch.is_empty() {
                break;
            }
            let pos = (next_u64() as usize) % scratch.len();
            let val = (next_u64() & 0xff) as u8;
            if let Some(b) = scratch.get_mut(pos) {
                *b ^= val;
            }
        }
        let _ = read_zip_bytes(&scratch, &limits);
    }
}

#[test]
fn optional_real_pypi_wheels_extract_and_verify_record_cleanly() {
    let Ok(dir) = std::env::var("BINVET_REAL_CORPUS_DIR") else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    let mut checked = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("whl") {
            continue;
        }
        let res = binvet_archive::inspect_wheel_path(&path, &ArchiveLimits::default());
        assert!(
            res.is_ok(),
            "real PyPI wheel {} failed to parse: {res:?}",
            path.display()
        );
        if let Ok(wheel) = res {
            assert!(
                wheel.diagnostics.is_empty(),
                "real PyPI wheel {} produced unexpected diagnostics: {:?}",
                path.display(),
                wheel.diagnostics
            );
            checked += 1;
        }
    }
    assert!(checked >= 10, "expected >= 10 real wheels, got {checked}");
}
