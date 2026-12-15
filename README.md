# pack

Extractor y empaquetador de archivos para la terminal, escrito en Rust. Antes de extraer nada, `pack` inspecciona la estructura interna del archivo: evita tarbombs y carpetas anidadas redundantes, bloquea ataques Zip Slip, detecta Zip Bombs y permite extraer solo lo que necesitas.

![pack -l mostrando el árbol de un zip](assets/screenshot-list.png)

| Extracción sin carpeta duplicada | Empaquetar y verificar |
| :---: | :---: |
| ![Extracción con pack](assets/screenshot-extract.png) | ![pack build y pack check](assets/screenshot-build.png) |

## Características

- **Inspección previa (`-l`):** árbol interno con tamaños y ratio de compresión, sin extraer nada. Marca la estructura como limpia, tarbomb o carpeta redundante.
- **Sin sorpresas al extraer:** si el archivo trae archivos sueltos (tarbomb), los envuelve en una carpeta con el nombre del archivo; si trae la carpeta duplicada (`proyecto/proyecto/…`), salta los niveles redundantes. Con `-w` siempre envuelve en una carpeta limpia.
- **Seguridad:** bloquea rutas con `..` (Zip Slip) y avisa ante archivos desproporcionados (Zip Bomb), con límite configurable con `--max-mb` y confirmación automática con `-y`.
- **Extracción selectiva:** por patrones glob (`-p "*.pdf"`, repetible), con selector interactivo en terminal (`-i`) o pasando patrones tras el archivo.
- **Limpieza automática:** ignora basura de sistema operativo (`__MACOSX`, `.DS_Store`, `Thumbs.db`, `._*`) y corrige permisos rotos de Windows (777 → 644); ambos se pueden desactivar con `--clean-os false` y `--fix-perms false`.
- **Sin pisar nada:** si el destino ya existe, renombra a `nombre (1)`; con `-f` sobrescribe. Con `--rm` borra el archivo original solo si la extracción salió bien.
- **Empaquetar (`build`):** crea `.zip`, `.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz` o `.tar.zst` respetando un `.packignore` (sintaxis tipo `.gitignore`) o el perfil `--clean`, que omite `.git`, `node_modules`, `target`, `__pycache__`, binarios y basura de sistema operativo.
- **Verificar (`check`):** integridad SHA-256 o MD5 con hash explícito o archivo sidecar (`.sha256` / `.md5`). También puedes verificar antes de extraer con `--sha256` / `--md5`.
- **Completions de shell:** genera el script para zsh, bash o fish con `--completions`.

## Formatos soportados

- **Extraer e inspeccionar:** `.zip`, `.tar`, `.tar.gz` / `.tgz`, `.tar.bz2` / `.tbz2` / `.tbz`, `.tar.xz` / `.txz`, `.tar.zst` / `.tar.zstd` / `.tzst`. Además `.7z` y `.rar` si tienes `7z` (p7zip) o `unrar` en el `PATH`.
- **Crear con `build`:** `.zip`, `.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz` y `.tar.zst` (según la extensión de la salida).

## Instalación

Requisito: **Rust** (con `cargo`). Compila e instala el comando `pack` en `~/.local/bin`:

```bash
./install.sh
```

O, si prefieres, con Cargo directamente:

```bash
cargo install --path .
```

Asegúrate de que `~/.local/bin` esté en tu `PATH` para poder correr `pack` desde cualquier sitio.

## Uso

```bash
# Inspeccionar el árbol sin extraer
pack -l proyecto.zip

# Extraer (envuelve tarbombs y salta carpetas redundantes solo)
pack proyecto.zip
pack archivo.tar.gz -C ~/Descargas

# Extraer solo algunos archivos
pack -p "*.pdf" documentos.zip
pack -i proyecto.zip            # selector interactivo

# Siempre dentro de una carpeta limpia
pack -w proyecto.zip

# Verificar el checksum antes de extraer
pack --sha256 <hash> proyecto.zip

# Empaquetar una carpeta (respeta .packignore)
pack build proyecto
pack build proyecto --clean -o proyecto.tar.gz
pack build proyecto -o respaldo.zip

# Verificar integridad (hash explícito o sidecar .sha256/.md5)
pack check proyecto.tar.gz --sha256 <hash>
pack check proyecto.tar.gz

# Completions para tu shell
pack --completions zsh > ~/.zsh/completions/_pack
pack --completions bash > ~/.local/share/bash-completion/completions/pack
pack --completions fish > ~/.config/fish/completions/pack.fish
```

## Licencia

GPL-3.0. Hecho por WlD.
