mod archive;
mod build;
mod check;
mod cli;
mod diff;
mod encoding;
mod inspect;
mod progress;
mod interactive;
mod security;
mod undo;

use archive::{
    extract_archive, is_supported_archive, list_entries, preview_destination, ArchiveEntry,
    ExtractOptions, ExtractionReport,
};
use check::verify_integrity;
use clap::{CommandFactory, Parser};
use cli::{print_completions, Cli, Commands};
use colored::Colorize;
use globset::{Glob, GlobSet, GlobSetBuilder};
use inspect::{classify_structure, print_tree, StructureKind};
use interactive::select_entries_interactively;
use rayon::prelude::*;
use security::{check_zip_bomb, validate_safe_path};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    if let Err(err) = run() {
        eprintln!("{} {:#}", "Error:".red().bold(), err);
        std::process::exit(1);
    }
}

fn run() -> anyhow::Result<()> {
    let mut cli = Cli::parse();

    if let Some(shell) = cli.completions {
        print_completions(shell);
        return Ok(());
    }

    if let Some(cmd) = cli.command {
        match cmd {
            Commands::Build {
                sources,
                output,
                clean,
                fast,
                level,
                force,
                no_progress,
            } => {
                return build::build_archive(&sources, output, clean, fast, level, force, no_progress);
            }
            Commands::Check { file, sha256, md5 } => {
                return verify_integrity(&file, sha256.as_deref(), md5.as_deref(), true);
            }
            Commands::Undo => {
                return undo::run_undo();
            }
            Commands::Diff {
                archive,
                target_dir,
                clean_os,
                wrap,
            } => {
                return diff::run_diff(&archive, target_dir.as_deref(), clean_os, wrap);
            }
        }
    }

    if cli.inputs.is_empty() {
        Cli::command().print_help()?;
        println!();
        return Ok(());
    }

    let (archives, mut patterns) = split_archives_and_patterns(&cli.inputs);
    patterns.extend(cli.patterns.clone());

    let glob_set = build_glob_set(&patterns)?;
    let base_out = cli
        .output_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("."));

    if cli.list {
        for (idx, arch) in archives.iter().enumerate() {
            if idx > 0 {
                println!();
            }
            let entries = list_entries(arch)?;
            let plan = classify_structure(&entries, cli.clean_os, cli.wrap);
            let file_size = fs::metadata(arch).map(|m| m.len()).unwrap_or(0);
            print_tree(
                &entries,
                &plan,
                &arch.display().to_string(),
                file_size,
            );
        }
        return Ok(());
    }

    if cli.interactive {
        for arch in &archives {
            if let Some(report) =
                process_single_archive(arch, &cli, &base_out, glob_set.as_ref(), true)?
            {
                let _ = undo::save_undo_record(&report.undo_record);
                print_single_report(&report);
            }
        }
        return Ok(());
    }

    if archives.len() == 1 {
        if let Some(report) =
            process_single_archive(&archives[0], &cli, &base_out, glob_set.as_ref(), false)?
        {
            let _ = undo::save_undo_record(&report.undo_record);
            print_single_report(&report);
        }
        return Ok(());
    }

    cli.no_progress = true;
    println!(
        "{} Processing {} archives in parallel...",
        "⚡".cyan().bold(),
        archives.len()
    );

    let results: Vec<(PathBuf, anyhow::Result<Option<ExtractionReport>>)> = archives
        .par_iter()
        .map(|arch| {
            let res = process_single_archive(arch, &cli, &base_out, glob_set.as_ref(), false);
            (arch.clone(), res)
        })
        .collect();

    println!("\n{}", "Extraction summary:".bold());
    let mut had_error = false;
    let mut batch_undo = undo::UndoRecord {
        archive: PathBuf::from(format!("{} archives", archives.len())),
        ..Default::default()
    };

    for (arch, res) in results {
        match res {
            Ok(Some(report)) => {
                println!(
                    "  {} {} → {} ({} files, {})",
                    "✓".green().bold(),
                    arch.display(),
                    report.destination.display().to_string().cyan(),
                    report.files_extracted,
                    short_kind(&report.kind)
                );
                batch_undo
                    .created_dirs
                    .extend(report.undo_record.created_dirs);
                batch_undo
                    .created_files
                    .extend(report.undo_record.created_files);
            }
            Ok(None) => {
                println!("  {} {} (skipped)", "-".dimmed(), arch.display());
            }
            Err(e) => {
                had_error = true;
                println!("  {} {}: {}", "✗".red().bold(), arch.display(), e);
            }
        }
    }

    if !cli.dry_run && (!batch_undo.created_files.is_empty() || !batch_undo.created_dirs.is_empty())
    {
        let _ = undo::save_undo_record(&batch_undo);
    }

    if had_error {
        anyhow::bail!("Some archives could not be extracted.");
    }

    Ok(())
}

fn split_archives_and_patterns(inputs: &[String]) -> (Vec<PathBuf>, Vec<String>) {
    let mut archives = Vec::new();
    let mut patterns = Vec::new();

    for (idx, item) in inputs.iter().enumerate() {
        let p = PathBuf::from(item);
        if idx == 0 || p.is_file() || is_supported_archive(&p) {
            archives.push(p);
        } else {
            patterns.push(item.clone());
        }
    }

    (archives, patterns)
}

fn build_glob_set(patterns: &[String]) -> anyhow::Result<Option<GlobSet>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        builder.add(Glob::new(pat)?);

        if !pat.contains('/') {
            builder.add(Glob::new(&format!("**/{}", pat))?);
        }
    }
    Ok(Some(builder.build()?))
}

fn filter_by_glob(entries: &[ArchiveEntry], glob: &GlobSet) -> HashSet<PathBuf> {
    let mut set = HashSet::new();
    for entry in entries {
        if entry.is_dir {
            continue;
        }
        if let Ok(safe) = validate_safe_path(&entry.path) {
            if glob.is_match(&safe) {
                set.insert(safe);
            }
        }
    }
    set
}

fn process_single_archive(
    arch: &Path,
    cli: &Cli,
    base_out: &Path,
    glob_set: Option<&GlobSet>,
    interactive: bool,
) -> anyhow::Result<Option<ExtractionReport>> {
    if !arch.is_file() {
        anyhow::bail!("File not found: {}", arch.display());
    }

    verify_integrity(arch, cli.sha256.as_deref(), cli.md5.as_deref(), false)?;

    let entries = list_entries(arch)?;

    for e in &entries {
        validate_safe_path(&e.path)?;
    }

    let archive_size = fs::metadata(arch).map(|m| m.len()).unwrap_or(0);
    let total_uncompressed: u64 = entries
        .iter()
        .filter(|e| !e.is_dir)
        .map(|e| e.uncompressed_size)
        .fold(0u64, |acc, x| acc.saturating_add(x));

    check_zip_bomb(total_uncompressed, archive_size, cli.max_mb, cli.yes)?;

    let selected: Option<HashSet<PathBuf>> = if interactive {
        match select_entries_interactively(&entries, cli.clean_os)? {
            Some(s) => Some(s),
            None => return Ok(None),
        }
    } else {
        glob_set.map(|gs| filter_by_glob(&entries, gs))
    };

    if let Some(ref sel) = selected {
        if sel.is_empty() {
            println!(
                "{} No matching files to extract in {}.",
                "ℹ".yellow(),
                arch.display()
            );
            return Ok(None);
        }
    }

    let plan = classify_structure(&entries, cli.clean_os, cli.wrap);

    if cli.dry_run {
        let dest = preview_destination(arch, &entries, &plan, base_out, cli.force, cli.clean_os)?;
        let file_count = match &selected {
            Some(s) => s.len(),
            None => entries.iter().filter(|e| !e.is_dir).count(),
        };
        println!(
            "{} [DRY RUN] {} → {} ({} files, {})",
            "ℹ".blue().bold(),
            arch.display(),
            dest.display().to_string().cyan(),
            file_count,
            short_kind(&plan.kind)
        );
        return Ok(None);
    }

    let report = extract_archive(ExtractOptions {
        archive_path: arch,
        entries: &entries,
        plan: &plan,
        base_output_dir: base_out,
        selected_paths: selected.as_ref(),
        force: cli.force,
        clean_os: cli.clean_os,
        fix_perms: cli.fix_perms,
        no_progress: cli.no_progress,
    })?;

    if cli.remove_source {
        fs::remove_file(arch)?;
    }

    Ok(Some(report))
}

fn short_kind(kind: &StructureKind) -> &'static str {
    match kind {
        StructureKind::Tarbomb => "Tarbomb wrapped",
        StructureKind::RedundantWrapper { .. } => "Wrapper unwrapped",
        StructureKind::Clean => "Clean structure",
    }
}

fn print_single_report(report: &ExtractionReport) {
    println!(
        "{} {} → {} ({} files, {})",
        "✓".green().bold(),
        report.archive.display(),
        report.destination.display().to_string().cyan().bold(),
        report.files_extracted,
        short_kind(&report.kind)
    );
}
