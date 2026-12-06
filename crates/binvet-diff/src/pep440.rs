//! `PEP 440` version parsing, ordering, prerelease classification, and `Requires-Python` floor checks.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

/// Prerelease phase kind (`a` < `b` < `rc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PreKind {
    /// Alpha (`a` / `alpha`).
    Alpha,
    /// Beta (`b` / `beta`).
    Beta,
    /// Release candidate (`c` / `rc` / `pre` / `preview`).
    Rc,
}

/// Parsed `PEP 440` version for release ordering and channel selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pep440Version {
    /// Raw version string.
    pub raw: String,
    /// Epoch (`0` unless `N!` prefix).
    pub epoch: u32,
    /// Numeric release segment (`1.17.1` -> `[1, 17, 1]`).
    pub release: Vec<u32>,
    /// Optional prerelease phase and number.
    pub pre: Option<(PreKind, u32)>,
    /// Optional post-release number (`postN`).
    pub post: Option<u32>,
    /// Optional developmental release number (`devN`).
    pub dev: Option<u32>,
}

impl Pep440Version {
    /// Parse a normalized or unnormalized `PEP 440` version string.
    pub fn parse(input: &str) -> Option<Self> {
        let trimmed = input.trim().strip_prefix('v').unwrap_or(input.trim());
        if trimmed.is_empty() {
            return None;
        }
        // Strip local version `+...` for public release ordering.
        let public = trimmed.split('+').next().unwrap_or(trimmed);
        let (epoch, rest) = if let Some((ep_s, r)) = public.split_once('!') {
            (ep_s.parse::<u32>().ok()?, r)
        } else {
            (0, public)
        };

        // Extract numeric release prefix (`digits(.digits)*`).
        let mut idx = 0usize;
        let bytes = rest.as_bytes();
        while idx < bytes.len() {
            let b = bytes.get(idx).copied().unwrap_or(0);
            if b.is_ascii_digit()
                || (b == b'.'
                    && bytes
                        .get(idx + 1)
                        .copied()
                        .is_some_and(|nb| nb.is_ascii_digit()))
            {
                idx += 1;
            } else {
                break;
            }
        }
        if idx == 0 {
            return None;
        }

        let rel_str = rest.get(..idx)?;
        let mut release = Vec::new();
        for seg in rel_str.split('.') {
            release.push(seg.parse::<u32>().ok()?);
        }

        let mut tail = rest.get(idx..)?.to_ascii_lowercase();
        let mut pre: Option<(PreKind, u32)> = None;
        let mut post: Option<u32> = None;
        let mut dev: Option<u32> = None;

        while !tail.is_empty() {
            let clean = tail.trim_start_matches(['.', '-', '_']);
            if clean.is_empty() {
                break;
            }
            if let Some((num, rem)) = consume_tag_num(clean, &["post", "rev", "r"]) {
                post = Some(num);
                tail = rem.to_string();
            } else if let Some((num, rem)) = consume_tag_num(clean, &["dev"]) {
                dev = Some(num);
                tail = rem.to_string();
            } else if let Some((num, rem)) = consume_tag_num(clean, &["rc", "preview", "pre", "c"])
            {
                pre = Some((PreKind::Rc, num));
                tail = rem.to_string();
            } else if let Some((num, rem)) = consume_tag_num(clean, &["alpha", "a"]) {
                pre = Some((PreKind::Alpha, num));
                tail = rem.to_string();
            } else if let Some((num, rem)) = consume_tag_num(clean, &["beta", "b"]) {
                pre = Some((PreKind::Beta, num));
                tail = rem.to_string();
            } else {
                return None;
            }
        }

        Some(Self {
            raw: input.trim().to_string(),
            epoch,
            release,
            pre,
            post,
            dev,
        })
    }

    /// True if this version is an alpha, beta, release candidate, or developmental prerelease (`PEP 440`).
    pub const fn is_prerelease(&self) -> bool {
        self.pre.is_some() || self.dev.is_some()
    }

    fn normalized_release_key(&self) -> Vec<u32> {
        let mut v = self.release.clone();
        while v.len() > 1 && v.last() == Some(&0) {
            let _ = v.pop();
        }
        v
    }
}

fn consume_tag_num<'a>(input: &'a str, prefixes: &[&str]) -> Option<(u32, &'a str)> {
    for &p in prefixes {
        if let Some(after) = input.strip_prefix(p) {
            let after_sep = after.strip_prefix(['.', '-', '_']).unwrap_or(after);
            let digits_len = after_sep.bytes().take_while(|b| b.is_ascii_digit()).count();
            let num = if digits_len == 0 {
                0
            } else {
                after_sep.get(..digits_len)?.parse::<u32>().ok()?
            };
            let rem = after_sep.get(digits_len..)?;
            return Some((num, rem));
        }
    }
    None
}

impl Ord for Pep440Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| {
                self.normalized_release_key()
                    .cmp(&other.normalized_release_key())
            })
            .then_with(|| pep440_phase_rank(self).cmp(&pep440_phase_rank(other)))
    }
}

impl PartialOrd for Pep440Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Map `(pre, post, dev)` into a total-order tuple matching `PEP 440` Sorting Rules:
/// `.devN` < `aN.devM` < `aN` < `aN.postP` < `final` < `final.postP.devM` < `final.postP`.
fn pep440_phase_rank(v: &Pep440Version) -> (u8, Option<PreKind>, u32, u8, u32, u8, u32) {
    let (pre_bucket, pre_kind, pre_num) = match (v.pre, v.post, v.dev) {
        // Pure dev release before any pre/final (`1.0.dev1` < `1.0a1`)
        (None, None, Some(_)) => (0u8, None, 0),
        // Pre-release (`1.0a1`, `1.0b1`, `1.0rc1`)
        (Some((k, n)), _, _) => (1u8, Some(k), n),
        // Final or post-release (`1.0`, `1.0.post1`)
        (None, _, _) => (2u8, None, 0),
    };
    let (post_bucket, post_num) = match v.post {
        None => (0u8, 0),
        Some(p) => (1u8, p),
    };
    let (dev_bucket, dev_num) = match v.dev {
        Some(d) => (0u8, d),
        None => (1u8, 0),
    };
    (
        pre_bucket,
        pre_kind,
        pre_num,
        post_bucket,
        post_num,
        dev_bucket,
        dev_num,
    )
}

/// Evaluate whether a `Requires-Python` specifier permits CPython `3.<minor>`.
pub fn requires_python_allows_py3(spec_opt: Option<&str>, minor: u32) -> bool {
    let Some(spec) = spec_opt else {
        return true;
    };
    let target = (3u32, minor, 99u32); // latest patch of 3.<minor>
    for clause in spec.split(',') {
        let c = clause.trim();
        if c.is_empty() {
            continue;
        }
        if let Some(v) = c.strip_prefix(">=") {
            if let Some(req) = parse_simple_py_ver(v) {
                if target < req {
                    return false;
                }
            }
        } else if let Some(v) = c.strip_prefix("~=") {
            if let Some(req) = parse_simple_py_ver(v) {
                if target < req || target.0 != req.0 {
                    return false;
                }
            }
        } else if let Some(v) = c.strip_prefix('>') {
            if let Some(req) = parse_simple_py_ver(v) {
                if (3, minor) <= (req.0, req.1) {
                    return false;
                }
            }
        } else if let Some(v) = c.strip_prefix("!=") {
            let v_clean = v.trim();
            if let Some(wildcard) = v_clean.strip_suffix(".*") {
                if let Some((maj, min, _)) = parse_simple_py_ver(wildcard) {
                    if (3, minor) == (maj, min) {
                        return false;
                    }
                }
            }
        } else if let Some(v) = c.strip_prefix('<') {
            let v_clean = v.strip_prefix('=').unwrap_or(v);
            let inclusive = v.starts_with('=');
            if let Some((maj, min, _)) = parse_simple_py_ver(v_clean) {
                if inclusive {
                    if (3, minor) > (maj, min) {
                        return false;
                    }
                } else if (3, minor) >= (maj, min) {
                    return false;
                }
            }
        }
    }
    true
}

fn parse_simple_py_ver(raw: &str) -> Option<(u32, u32, u32)> {
    let clean = raw.trim().trim_matches(['"', '\'']);
    let mut parts = clean.split('.');
    let maj = parts.next()?.parse::<u32>().ok()?;
    let min = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    let pat = parts.next().unwrap_or("0").parse::<u32>().unwrap_or(0);
    Some((maj, min, pat))
}
