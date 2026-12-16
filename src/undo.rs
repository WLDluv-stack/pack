use anyhow::{bail, Context, Result};
use colored::Colorize;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Clone)]
pub struct UndoRecord {
    pub archive: PathBuf,
    pub created_files: Vec<PathBuf>,
    pub created_dirs: Vec<PathBuf>,
}

pub fn undo_log_path() -> PathBuf {
    if let Ok(custom) = std::env::var("PACK_UNDO_LOG") {
        if !custom.is_empty() {
            return PathBuf::from(custom);
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("pack").join("last_extract.log");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home)
                .join(".cache")
                .join("pack")
                .join("last_extract.log");
        }
    }
    PathBuf::from("/tmp/pack_last_extract.log")
}

fn to_abs(p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    }
}

pub fn save_undo_record(record: &UndoRecord) -> Result<()> {
    let log_path = undo_log_path();
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = File::create(&log_path)
        .with_context(|| format!("Failed to write undo log at {}", log_path.display()))?;

    writeln!(file, "ARCHIVE\t{}", to_abs(&record.archive).display())?;
    for d in &record.created_dirs {
        writeln!(file, "DIR\t{}", to_abs(d).display())?;
    }
    for f in &record.created_files {
        writeln!(file, "FILE\t{}", to_abs(f).display())?;
    }
    Ok(())
}

pub fn run_undo() -> Result<()> {
    let log_path = undo_log_path();
    if !log_path.is_file() {
        bail!("No extraction history found to undo.");
    }

    let file = File::open(&log_path)?;
    let reader = BufReader::new(file);

    let mut archive = PathBuf::new();
    let mut dirs = Vec::new();
    let mut files = Vec::new();

    for line in reader.lines() {
        let line = line?;
        if let Some((kind, path_str)) = line.split_once('\t') {
            match kind {
                "ARCHIVE" => archive = PathBuf::from(path_str),
                "DIR" => dirs.push(PathBuf::from(path_str)),
                "FILE" => files.push(PathBuf::from(path_str)),
                _ => {}
            }
        }
    }

    let mut removed_files = 0usize;
    for f in &files {
        if (f.is_file() || f.is_symlink()) && fs::remove_file(f).is_ok() {
            removed_files += 1;
        }
    }

    let mut removed_dirs = 0usize;
    for d in dirs.iter().rev() {
        if d.is_dir() && fs::remove_dir(d).is_ok() {
            removed_dirs += 1;
        }
    }

    let _ = fs::remove_file(&log_path);

    println!(
        "{} Undid extraction of {} (removed {} files, {} empty directories)",
        "✓".green().bold(),
        archive.display(),
        removed_files,
        removed_dirs
    );

    Ok(())
}
