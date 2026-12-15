#!/usr/bin/env bash
# pack installer: builds the release binary and installs it
# as `pack` in ~/.local/bin so it can be used from anywhere.
set -e

cd "$(dirname "$0")"

if ! command -v cargo >/dev/null 2>&1; then
    if [ -x "$HOME/.cargo/bin/cargo" ]; then
        export PATH="$HOME/.cargo/bin:$PATH"
    else
        echo "  ! cargo not found. Install Rust with rustup:" >&2
        echo "      curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
        exit 1
    fi
fi

echo ":: Building pack (release)…"
cargo build --release

echo ":: Installing to ~/.local/bin/pack"
install -Dm755 target/release/pack "$HOME/.local/bin/pack"

echo "  ✓ pack installed: $HOME/.local/bin/pack"
case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *)
        echo "  ! ~/.local/bin is not in your PATH. Add this to your ~/.zshrc or ~/.bashrc:"
        echo "      export PATH=\"\$HOME/.local/bin:\$PATH\""
        ;;
esac
echo "Done! Try it with: pack --help"
