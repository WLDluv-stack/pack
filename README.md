# pack

A terminal archive extractor and packer written in Rust. Before extracting anything, `pack` inspects the archive's internal structure: it prevents tarbombs and redundant nested folders, blocks Zip Slip attacks, detects Zip Bombs, and lets you extract only what you need.

![pack -l showing the tree inside a zip archive](assets/screenshot-list.png)

| Extraction without a duplicated folder | Pack and verify |
| :---: | :---: |
| ![Extracting with pack](assets/screenshot-extract.png) | ![pack build and pack check](assets/screenshot-build.png) |

## Features

- **Inspect first (`-l`):** view the internal tree with file sizes and compression ratios without extracting anything. The structure is classified as clean, a tarbomb, or a redundant folder.
- **No surprises when extracting:** if the archive contains loose files (a tarbomb), they are wrapped in a folder named after the archive; if it contains a duplicated folder (`project/project/…`), the redundant levels are skipped. With `-w`, contents are always wrapped in a clean folder.
- **Security:** blocks `..` and absolute paths (Zip Slip) before extracting anything, and never recreates archive symlinks or hardlinks — zip and tar links pointing outside the destination are blocked outright. Also warns about disproportionately large archives (Zip Bombs), with a configurable limit through `--max-mb` and automatic confirmation through `-y`.
- **Selective extraction:** use glob patterns (`-p "*.pdf"`, repeatable), an interactive terminal selector (`-i`), or patterns passed after the archive.
- **Automatic cleanup:** ignores operating-system junk (`__MACOSX`, `.DS_Store`, `Thumbs.db`, `._*`) and fixes broken Windows permissions (777 → 644); both can be disabled with `--clean-os false` and `--fix-perms false`.
- **Never overwrites by default:** if the destination already exists, it is renamed to `name (1)`; use `-f` to overwrite. With `--rm`, the original archive is deleted only if extraction succeeds.
- **Packing (`build`):** creates `.zip`, `.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, or `.tar.zst` archives from one or more files/folders (aliases: `pack c`, `pack compress`) while respecting a `.packignore` file (`.gitignore`-style syntax) or the `--clean` profile, which skips `.git`, `node_modules`, `target`, `__pycache__`, binaries, and operating-system junk. Use `--fast` for speed or `--level 1..9` to pick the compression level.
- **Verification (`check`):** checks SHA-256 or MD5 integrity using an explicit hash or a sidecar file (`.sha256` / `.md5`). You can also verify before extracting with `--sha256` / `--md5`.
- **Undo (`undo`):** removes only the files and empty directories created by the last extraction, leaving everything that was already there untouched.
- **Diff (`diff`):** compares an archive against local files before overwriting, reporting which files are new, modified, or identical.
- **Format detection by content:** archives are recognized by their magic bytes, not just the extension, so a misnamed file still extracts correctly. Single-file `.gz`, `.bz2`, `.xz`, and `.zst` are supported too.
- **Filename encoding repair:** zip entries with legacy encodings (CP437/Latin-1 mojibake, common in old Windows zips) are decoded back to the correct names.
- **Progress bar for large archives:** when extracting or building more than 10 MB on an interactive terminal, a progress bar on stderr shows percent, bytes, speed, and ETA; it stays out of scripts and pipes, and `--no-progress` turns it off.
- **Shell completions:** generate scripts for zsh, bash, or fish with `--completions`.

## Supported formats

- **Extract and inspect:** `.zip`, `.tar`, `.tar.gz` / `.tgz`, `.tar.bz2` / `.tbz2` / `.tbz`, `.tar.xz` / `.txz`, `.tar.zst` / `.tar.zstd` / `.tzst`, and single-file `.gz`, `.bz2`, `.xz`, `.zst`. Also `.7z` and `.rar` if `7z` (p7zip) or `unrar` is available in your `PATH`. The format is detected from the file content (magic bytes), so the extension doesn't have to match.
- **Create with `build`:** `.zip`, `.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, and `.tar.zst` (based on the output extension).

## Installation

**Prebuilt binary (Linux x86_64):** if you don't have Rust installed, download `pack-linux-x86_64` from the [latest release](https://github.com/WLDluv-stack/pack/releases/latest), make it executable, and put it anywhere in your `PATH`. It's a static binary (`x86_64-unknown-linux-musl`) with no dependencies.

**macOS (Homebrew):**

```bash
brew tap WLDluv-stack/tap
brew install pack
```

**From source:** requirement: **Rust** (with `cargo`). Clone the repo and build:

```bash
git clone https://github.com/WLDluv-stack/pack.git
cd pack
./install.sh
```

This installs the `pack` command into `~/.local/bin`. Or, if you prefer, use Cargo directly:

```bash
cargo install --path .
```

Make sure `~/.local/bin` is in your `PATH` so you can run `pack` from anywhere.

## Usage

```bash
# Inspect the tree without extracting
pack -l project.zip

# Extract (wraps tarbombs and skips redundant folders automatically)
pack project.zip
pack archive.tar.gz -C ~/Downloads

# Extract only some files
pack -p "*.pdf" documents.zip
pack -i project.zip            # interactive selector

# Always extract into a clean folder
pack -w project.zip

# Verify the checksum before extracting
pack --sha256 <hash> project.zip

# Pack a folder (respects .packignore)
pack build project
pack build project --clean -o project.tar.gz
pack build project -o backup.zip

# Pack several sources, fast or at a chosen level (alias: pack c)
pack c project docs -o bundle.zip --fast
pack build project -o project.tar.zst --level 9

# Compare an archive against local files before overwriting
pack diff project.zip ~/Downloads

# Undo the last extraction
pack undo

# Verify integrity (explicit hash or .sha256/.md5 sidecar)
pack check project.tar.gz --sha256 <hash>
pack check project.tar.gz

# Completions for your shell
pack --completions zsh > ~/.zsh/completions/_pack
pack --completions bash > ~/.local/share/bash-completion/completions/pack
pack --completions fish > ~/.config/fish/completions/pack.fish
```

## License

GPL-3.0. Made by WlD.
