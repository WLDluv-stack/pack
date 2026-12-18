use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::{generate, Shell};
use std::io;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "pack",
    version,
    about = "No-surprise archive extractor: inspect, protect, and extract archives smartly.",
    long_about = "pack inspects the internal structure of an archive before extracting anything to disk.\n\
                  It prevents tarbombs and redundant nested folders, blocks Zip Slip attacks,\n\
                  detects Zip Bombs, and supports selective/parallel extraction, building with .packignore, and checksum verification."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,

    #[arg(value_name = "ARCHIVE_OR_PATTERN", help = "Archive files to process (and optional glob patterns when passing a single archive)")]
    pub inputs: Vec<String>,

    #[arg(short = 'l', long = "list", help = "Show internal tree structure with sizes and compression ratio without extracting")]
    pub list: bool,

    #[arg(short = 'n', long = "dry-run", help = "Simulate extraction (show plan and destination without writing to disk)")]
    pub dry_run: bool,

    #[arg(short = 'i', long = "interactive", help = "Interactive terminal selector to choose which files to extract")]
    pub interactive: bool,

    #[arg(short = 'p', long = "pattern", value_name = "GLOB", help = "Glob patterns of files to extract (e.g. -p \"*.pdf\")")]
    pub patterns: Vec<String>,

    #[arg(short = 'C', long = "dir", value_name = "DIR", help = "Target directory to extract into (defaults to current directory)")]
    pub output_dir: Option<PathBuf>,

    #[arg(short = 'w', long = "wrap", help = "Always wrap extracted contents in a clean folder named after the archive")]
    pub wrap: bool,

    #[arg(short = 'f', long = "force", help = "Overwrite existing files/folders instead of renaming to \"name (1)\"")]
    pub force: bool,

    #[arg(short = 'y', long = "yes", help = "Automatically confirm prompts (e.g. Zip Bomb warnings)")]
    pub yes: bool,

    #[arg(long = "max-mb", default_value_t = 1024, help = "Maximum uncompressed size in MB before prompting for confirmation (default 1024 MB)")]
    pub max_mb: u64,

    #[arg(long = "clean-os", default_value_t = true, action = clap::ArgAction::Set, help = "Ignore OS metadata junk (__MACOSX, .DS_Store, Thumbs.db, ._*)")]
    pub clean_os: bool,

    #[arg(long = "fix-perms", default_value_t = true, action = clap::ArgAction::Set, help = "Fix broken Windows permissions (e.g. text files marked 777 -> 644)")]
    pub fix_perms: bool,

    #[arg(long = "rm", help = "Delete the original archive only if extraction succeeds without errors")]
    pub remove_source: bool,

    #[arg(long = "sha256", value_name = "HASH", help = "Verify SHA-256 checksum before extracting")]
    pub sha256: Option<String>,

    #[arg(long = "md5", value_name = "HASH", help = "Verify MD5 checksum before extracting")]
    pub md5: Option<String>,

    #[arg(long = "no-progress", help = "Disable the progress bar shown for large archives on interactive terminals")]
    pub no_progress: bool,

    #[arg(long = "completions", value_enum, value_name = "SHELL", help = "Generate shell completion script (zsh, bash, fish)")]
    pub completions: Option<CompletionShell>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    #[command(visible_alias = "c", alias = "compress", about = "Compress files or folders quickly (aliases: `pack c`, `pack compress`)")]
    Build {
        #[arg(required = true, help = "Source files or folders to compress")]
        sources: Vec<PathBuf>,

        #[arg(short = 'o', long = "output", help = "Output archive path (e.g. project.tar.gz, backup.zip, archive.tar.zst)")]
        output: Option<PathBuf>,

        #[arg(long = "clean", help = "Clean profile: omit .git, node_modules, __pycache__, target, dist, binaries, and OS junk")]
        clean: bool,

        #[arg(long = "fast", help = "Fast mode: prioritize compression speed (level 1, multithreaded when supported)")]
        fast: bool,

        #[arg(long = "level", value_name = "1..9", help = "Compression level (1 = fastest, 9 = smallest)")]
        level: Option<u32>,

        #[arg(short = 'f', long = "force", help = "Overwrite output file if it already exists")]
        force: bool,

        #[arg(long = "no-progress", help = "Disable the progress bar shown for large archives on interactive terminals")]
        no_progress: bool,
    },

    #[command(about = "Verify SHA-256 or MD5 integrity of a file (via explicit hash or .sha256/.md5 sidecar)")]
    Check {
        #[arg(help = "File to verify")]
        file: PathBuf,

        #[arg(long = "sha256", help = "Expected SHA-256 hash")]
        sha256: Option<String>,

        #[arg(long = "md5", help = "Expected MD5 hash")]
        md5: Option<String>,
    },

    #[command(about = "Undo the last extraction by removing only the files and empty directories it created")]
    Undo,

    #[command(about = "Compare archive contents against local files before overwriting")]
    Diff {
        #[arg(help = "Archive to inspect")]
        archive: PathBuf,

        #[arg(help = "Target local directory to compare against (defaults to current directory)")]
        target_dir: Option<PathBuf>,

        #[arg(long = "clean-os", default_value_t = true, action = clap::ArgAction::Set, help = "Ignore OS metadata junk (__MACOSX, .DS_Store, Thumbs.db, ._*)")]
        clean_os: bool,

        #[arg(short = 'w', long = "wrap", help = "Compare as if wrapped in a clean folder named after the archive")]
        wrap: bool,
    },
}

#[derive(ValueEnum, Clone, Debug)]
pub enum CompletionShell {
    Bash,
    Zsh,
    Fish,
}

pub fn print_completions(shell: CompletionShell) {
    let mut cmd = Cli::command();
    let s = match shell {
        CompletionShell::Bash => Shell::Bash,
        CompletionShell::Zsh => Shell::Zsh,
        CompletionShell::Fish => Shell::Fish,
    };
    generate(s, &mut cmd, "pack", &mut io::stdout());
}
