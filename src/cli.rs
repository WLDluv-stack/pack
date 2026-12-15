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

    /// Archive files to process (and optional glob patterns when passing a single archive)
    #[arg(value_name = "ARCHIVE_OR_PATTERN")]
    pub inputs: Vec<String>,

    /// Show internal tree structure with sizes and compression ratio without extracting
    #[arg(short = 'l', long = "list")]
    pub list: bool,

    /// Interactive terminal selector to choose which files to extract
    #[arg(short = 'i', long = "interactive")]
    pub interactive: bool,

    /// Glob patterns of files to extract (e.g. -p "*.pdf")
    #[arg(short = 'p', long = "pattern", value_name = "GLOB")]
    pub patterns: Vec<String>,

    /// Target directory to extract into (defaults to current directory)
    #[arg(short = 'C', long = "dir", value_name = "DIR")]
    pub output_dir: Option<PathBuf>,

    /// Always wrap extracted contents in a clean folder named after the archive
    #[arg(short = 'w', long = "wrap")]
    pub wrap: bool,

    /// Overwrite existing files/folders instead of renaming to "name (1)"
    #[arg(short = 'f', long = "force")]
    pub force: bool,

    /// Automatically confirm prompts (e.g. Zip Bomb warnings)
    #[arg(short = 'y', long = "yes")]
    pub yes: bool,

    /// Maximum uncompressed size in MB before prompting for confirmation (default 1024 MB)
    #[arg(long = "max-mb", default_value_t = 1024)]
    pub max_mb: u64,

    /// Ignore OS metadata junk (__MACOSX, .DS_Store, Thumbs.db, ._*)
    #[arg(long = "clean-os", default_value_t = true, action = clap::ArgAction::Set)]
    pub clean_os: bool,

    /// Fix broken Windows permissions (e.g. text files marked 777 -> 644)
    #[arg(long = "fix-perms", default_value_t = true, action = clap::ArgAction::Set)]
    pub fix_perms: bool,

    /// Delete the original archive only if extraction succeeds without errors
    #[arg(long = "rm")]
    pub remove_source: bool,

    /// Verify SHA-256 checksum before extracting
    #[arg(long = "sha256", value_name = "HASH")]
    pub sha256: Option<String>,

    /// Verify MD5 checksum before extracting
    #[arg(long = "md5", value_name = "HASH")]
    pub md5: Option<String>,

    /// Generate shell completion script (zsh, bash, fish)
    #[arg(long = "completions", value_enum, value_name = "SHELL")]
    pub completions: Option<CompletionShell>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Compress a folder using .packignore or the --clean profile
    Build {
        /// Source folder or file to compress
        source: PathBuf,

        /// Output archive path (e.g. project.tar.gz, backup.zip). Defaults to <folder>.tar.gz
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,

        /// Clean profile: omit .git, node_modules, __pycache__, target, dist, binaries, and OS junk
        #[arg(long = "clean")]
        clean: bool,

        /// Overwrite output file if it already exists
        #[arg(short = 'f', long = "force")]
        force: bool,
    },

    /// Verify SHA-256 or MD5 integrity of a file (via explicit hash or .sha256/.md5 sidecar)
    Check {
        /// File to verify
        file: PathBuf,

        /// Expected SHA-256 hash
        #[arg(long = "sha256")]
        sha256: Option<String>,

        /// Expected MD5 hash
        #[arg(long = "md5")]
        md5: Option<String>,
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
