use anyhow::{bail, Context, Result};
use colored::Colorize;
use md5::{Digest as Md5Digest, Md5};
use sha2::Sha256;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgo {
    Sha256,
    Md5,
}

pub fn compute_hash(path: &Path, algo: HashAlgo) -> Result<String> {
    let file = File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut buf = [0u8; 64 * 1024];

    match algo {
        HashAlgo::Sha256 => {
            let mut hasher = Sha256::new();
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(hex::encode(hasher.finalize()))
        }
        HashAlgo::Md5 => {
            let mut hasher = Md5::new();
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(hex::encode(hasher.finalize()))
        }
    }
}

/// Looks for sidecar files like `<file>.sha256`, `<file>.md5`, `SHA256SUMS`, `MD5SUMS`
/// in the same directory and extracts the expected hash for `<file>`.
pub fn find_sidecar_hash(file: &Path) -> Result<Option<(HashAlgo, String, String)>> {
    let file_name = file
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let parent = file.parent().unwrap_or_else(|| Path::new("."));

    let candidates = [
        (
            Path::new(&format!("{}.sha256", file.display())).to_path_buf(),
            HashAlgo::Sha256,
        ),
        (
            Path::new(&format!("{}.md5", file.display())).to_path_buf(),
            HashAlgo::Md5,
        ),
        (parent.join("SHA256SUMS"), HashAlgo::Sha256),
        (parent.join("MD5SUMS"), HashAlgo::Md5),
    ];

    for (cand, algo) in candidates {
        if cand.is_file() {
            let content = fs::read_to_string(&cand)?;
            if let Some(hash) = parse_checksum_content(&content, &file_name) {
                return Ok(Some((algo, hash, cand.display().to_string())));
            }
        }
    }

    Ok(None)
}

fn parse_checksum_content(content: &str, target_filename: &str) -> Option<String> {
    let lines: Vec<&str> = content
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    // Single-line bare hash file
    if lines.len() == 1 && !lines[0].contains(' ') && !lines[0].contains('\t') {
        return Some(lines[0].to_ascii_lowercase());
    }

    for line in lines {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        if let Some(name) = parts.next() {
            let clean_name = name.trim_start_matches('*');
            if clean_name == target_filename
                || Path::new(clean_name)
                    .file_name()
                    .map(|n| n.to_string_lossy() == target_filename)
                    .unwrap_or(false)
            {
                return Some(hash.to_ascii_lowercase());
            }
        } else {
            return Some(hash.to_ascii_lowercase());
        }
    }

    None
}

pub fn verify_integrity(
    file: &Path,
    sha256: Option<&str>,
    md5: Option<&str>,
    require_match: bool,
) -> Result<()> {
    if !file.is_file() {
        bail!("File does not exist: {}", file.display());
    }

    let (algo, expected, source_label) = if let Some(h) = sha256 {
        (HashAlgo::Sha256, h.trim().to_ascii_lowercase(), "flag --sha256".to_string())
    } else if let Some(h) = md5 {
        (HashAlgo::Md5, h.trim().to_ascii_lowercase(), "flag --md5".to_string())
    } else if let Some((algo, hash, sidecar)) = find_sidecar_hash(file)? {
        (algo, hash, format!("file {}", sidecar))
    } else if require_match {
        let actual_sha = compute_hash(file, HashAlgo::Sha256)?;
        println!(
            "{} No .sha256/.md5 sidecar or explicit hash provided.",
            "ℹ".blue().bold()
        );
        println!("SHA-256 ({}): {}", file.display(), actual_sha);
        return Ok(());
    } else {
        return Ok(());
    };

    let actual = compute_hash(file, algo)?;
    let algo_name = match algo {
        HashAlgo::Sha256 => "SHA-256",
        HashAlgo::Md5 => "MD5",
    };

    if actual == expected {
        println!(
            "{} {} verified ({} from {}): {}",
            "✓".green().bold(),
            file.display(),
            algo_name,
            source_label,
            actual.green()
        );
        Ok(())
    } else {
        bail!(
            "✗ {} integrity check failed for {} ({}):\n  Expected: {}\n  Actual:   {}",
            algo_name,
            file.display(),
            source_label,
            expected,
            actual
        );
    }
}
