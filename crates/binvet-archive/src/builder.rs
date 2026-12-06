//! Deterministic in-memory ZIP and PEP 427 `.whl` archive builder for offline tests.

use sha2::{Digest, Sha256};
use zlib_rs::{compress_bound, compress_slice, DeflateConfig, ReturnCode};

use crate::util::{crc32_ieee, urlsafe_b64_nopad_encode};
use crate::zip::{CDFH_SIG, EOCD_SIG, LFH_SIG};

/// Compression mode when constructing synthetic ZIP / `.whl` entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryEncoding {
    /// Method `0` (`STORED`).
    Stored,
    /// Method `8` (raw `DEFLATE`).
    Deflate,
}

/// Deterministic `.whl` / `.zip` archive builder.
#[derive(Debug, Default, Clone)]
pub struct DeterministicZipBuilder {
    entries: Vec<(String, Vec<u8>, EntryEncoding)>,
}

impl DeterministicZipBuilder {
    /// Create an empty archive builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a file entry (`STORED` or `DEFLATE`).
    pub fn add_file(
        &mut self,
        path: impl Into<String>,
        data: impl Into<Vec<u8>>,
        encoding: EntryEncoding,
    ) -> &mut Self {
        self.entries.push((path.into(), data.into(), encoding));
        self
    }

    /// Encode as a standard valid PKWARE ZIP byte vector.
    pub fn finish_zip(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();

        for (name, raw, encoding) in &self.entries {
            let lfh_off = out.len() as u32;
            let crc = crc32_ieee(raw);
            let (method, payload) = match encoding {
                EntryEncoding::Stored => (0u16, raw.clone()),
                EntryEncoding::Deflate => (8u16, deflate_raw(raw)),
            };
            let comp_len = payload.len() as u32;
            let uncomp_len = raw.len() as u32;
            let name_bytes = name.as_bytes();
            let name_len = name_bytes.len() as u16;

            // Local File Header (30 bytes + name)
            out.extend_from_slice(&LFH_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // mtime
            out.extend_from_slice(&0u16.to_le_bytes()); // mdate
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&comp_len.to_le_bytes());
            out.extend_from_slice(&uncomp_len.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&payload);

            // Central Directory File Header (46 bytes + name)
            cd.extend_from_slice(&CDFH_SIG.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&0u16.to_le_bytes()); // flags
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // mtime
            cd.extend_from_slice(&0u16.to_le_bytes()); // mdate
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&comp_len.to_le_bytes());
            cd.extend_from_slice(&uncomp_len.to_le_bytes());
            cd.extend_from_slice(&name_len.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attr
            cd.extend_from_slice(&0u32.to_le_bytes()); // external attr
            cd.extend_from_slice(&lfh_off.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        let count = self.entries.len() as u16;
        out.extend_from_slice(&cd);

        // Standard EOCD (22 bytes)
        out.extend_from_slice(&EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    /// Build a complete, valid PEP 427 `.whl` adding `.dist-info/METADATA`, `WHEEL`, and `RECORD`.
    pub fn build_wheel(
        distribution: &str,
        version: &str,
        tags: &[&str],
        requires_python: Option<&str>,
        payload_files: &[(&str, &[u8])],
    ) -> Vec<u8> {
        let dist_info = format!("{distribution}-{version}.dist-info");
        let mut meta = format!("Metadata-Version: 2.1\nName: {distribution}\nVersion: {version}\n");
        if let Some(req_py) = requires_python {
            meta.push_str(&format!("Requires-Python: {req_py}\n"));
        }
        meta.push('\n');

        let mut wheel_doc =
            String::from("Wheel-Version: 1.0\nGenerator: binvet-test\nRoot-Is-Purelib: false\n");
        for tag in tags {
            wheel_doc.push_str(&format!("Tag: {tag}\n"));
        }
        wheel_doc.push('\n');

        let mut builder = Self::new();
        let mut record_lines = Vec::new();

        for &(path, bytes) in payload_files {
            builder.add_file(path, bytes.to_vec(), EntryEncoding::Deflate);
            record_lines.push(format_record_row(path, bytes));
        }

        let meta_path = format!("{dist_info}/METADATA");
        let wheel_path = format!("{dist_info}/WHEEL");
        let record_path = format!("{dist_info}/RECORD");

        builder.add_file(&meta_path, meta.as_bytes().to_vec(), EntryEncoding::Deflate);
        record_lines.push(format_record_row(&meta_path, meta.as_bytes()));

        builder.add_file(
            &wheel_path,
            wheel_doc.as_bytes().to_vec(),
            EntryEncoding::Deflate,
        );
        record_lines.push(format_record_row(&wheel_path, wheel_doc.as_bytes()));

        record_lines.push(format!("{record_path},,"));
        let record_body = record_lines.join("\n") + "\n";
        builder.add_file(
            &record_path,
            record_body.into_bytes(),
            EntryEncoding::Deflate,
        );

        builder.finish_zip()
    }
}

fn format_record_row(path: &str, data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let b64 = urlsafe_b64_nopad_encode(&digest);
    format!("{path},sha256={b64},{}", data.len())
}

/// Compress raw bytes with raw `DEFLATE` (`window_bits = -15`).
pub fn deflate_raw(input: &[u8]) -> Vec<u8> {
    let bound = compress_bound(input.len()).saturating_add(32);
    let mut dst = vec![0u8; bound];
    let cfg = DeflateConfig {
        level: 6,
        window_bits: -15,
        ..DeflateConfig::default()
    };
    let (written, code) = compress_slice(&mut dst, input, cfg);
    if code == ReturnCode::Ok {
        let len = written.len();
        dst.truncate(len);
        dst
    } else {
        Vec::new()
    }
}
