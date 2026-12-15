#!/usr/bin/env bash
# Instalador de pack: compila en release e instala el
# binario como `pack` en ~/.local/bin para usarlo desde cualquier sitio.
set -e

cd "$(dirname "$0")"

if ! command -v cargo >/dev/null 2>&1; then
    if [ -x "$HOME/.cargo/bin/cargo" ]; then
        export PATH="$HOME/.cargo/bin:$PATH"
    else
        echo "  ! No se encontró cargo. Instala Rust con rustup:" >&2
        echo "      curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
        exit 1
    fi
fi

echo ":: Compilando pack (release)…"
cargo build --release

echo ":: Instalando en ~/.local/bin/pack"
install -Dm755 target/release/pack "$HOME/.local/bin/pack"

echo "  ✓ pack instalado: $HOME/.local/bin/pack"
case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *)
        echo "  ! ~/.local/bin no está en tu PATH. Añade esto a tu ~/.zshrc o ~/.bashrc:"
        echo "      export PATH=\"\$HOME/.local/bin:\$PATH\""
        ;;
esac
echo "¡Listo! Pruébalo con: pack --help"
