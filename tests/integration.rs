use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::process::Command;
use tar::Builder;
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn pack_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pack")
}

fn create_tarbomb_zip(path: &Path) {
    let f = File::create(path).unwrap();
    let mut zip = ZipWriter::new(f);
    let opts = SimpleFileOptions::default();

    zip.start_file("readme.txt", opts).unwrap();
    zip.write_all(b"hello tarbomb").unwrap();

    zip.start_file("doc.pdf", opts).unwrap();
    zip.write_all(b"%PDF-1.4 fake").unwrap();

    zip.start_file("sub/nested.txt", opts).unwrap();
    zip.write_all(b"nested").unwrap();

    zip.finish().unwrap();
}

fn create_redundant_targz(path: &Path) {
    let f = File::create(path).unwrap();
    let enc = GzEncoder::new(f, Compression::default());
    let mut tar = Builder::new(enc);

    let data1 = b"file one";
    let mut h1 = tar::Header::new_gnu();
    h1.set_size(data1.len() as u64);
    h1.set_mode(0o644);
    h1.set_cksum();
    tar.append_data(&mut h1, "outer/inner/real/one.txt", &data1[..])
        .unwrap();

    let data2 = b"file two";
    let mut h2 = tar::Header::new_gnu();
    h2.set_size(data2.len() as u64);
    h2.set_mode(0o644);
    h2.set_cksum();
    tar.append_data(&mut h2, "outer/inner/real/two.txt", &data2[..])
        .unwrap();

    tar.into_inner().unwrap().finish().unwrap();
}

fn create_clean_zip_with_macos_junk(path: &Path) {
    let f = File::create(path).unwrap();
    let mut zip = ZipWriter::new(f);
    let opts = SimpleFileOptions::default();

    zip.start_file("mi_proyecto/main.rs", opts).unwrap();
    zip.write_all(b"fn main() {}").unwrap();

    zip.start_file("mi_proyecto/Cargo.toml", opts).unwrap();
    zip.write_all(b"[package]").unwrap();

    zip.start_file("__MACOSX/._main.rs", opts).unwrap();
    zip.write_all(b"junk").unwrap();

    zip.start_file("mi_proyecto/.DS_Store", opts).unwrap();
    zip.write_all(b"junk").unwrap();

    zip.finish().unwrap();
}

fn create_zipslip_zip(path: &Path) {
    let f = File::create(path).unwrap();
    let mut zip = ZipWriter::new(f);
    let opts = SimpleFileOptions::default();

    zip.start_file("../../evil.txt", opts).unwrap();
    zip.write_all(b"pwned").unwrap();
    zip.finish().unwrap();
}

#[test]
fn test_tarbomb_wraps_in_clean_folder() {
    let tmp = TempDir::new().unwrap();
    let arch = tmp.path().join("paquete.zip");
    create_tarbomb_zip(&arch);

    let out = Command::new(pack_bin())
        .arg(&arch)
        .arg("-C")
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "pack failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(tmp.path().join("paquete/readme.txt").is_file());
    assert!(tmp.path().join("paquete/doc.pdf").is_file());
    assert!(tmp.path().join("paquete/sub/nested.txt").is_file());
    assert!(!tmp.path().join("readme.txt").exists());
}

#[test]
fn test_redundant_wrapper_strips_empty_levels() {
    let tmp = TempDir::new().unwrap();
    let arch = tmp.path().join("anidado.tar.gz");
    create_redundant_targz(&arch);

    let out = Command::new(pack_bin())
        .arg(&arch)
        .arg("-C")
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "pack failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(tmp.path().join("real/one.txt").is_file());
    assert!(tmp.path().join("real/two.txt").is_file());
    assert!(!tmp.path().join("outer").exists());
}

#[test]
fn test_collision_renames_and_clean_os_ignores_junk() {
    let tmp = TempDir::new().unwrap();
    let arch = tmp.path().join("proj.zip");
    create_clean_zip_with_macos_junk(&arch);

    // First extraction -> mi_proyecto/
    let out1 = Command::new(pack_bin())
        .arg(&arch)
        .arg("-C")
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(out1.status.success());
    assert!(tmp.path().join("mi_proyecto/main.rs").is_file());
    assert!(!tmp.path().join("__MACOSX").exists());
    assert!(!tmp.path().join("mi_proyecto/.DS_Store").exists());

    // Second extraction without --force -> mi_proyecto (1)/
    let out2 = Command::new(pack_bin())
        .arg(&arch)
        .arg("-C")
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert!(tmp.path().join("mi_proyecto (1)/main.rs").is_file());
}

#[test]
fn test_selective_glob_and_rm() {
    let tmp = TempDir::new().unwrap();
    let arch = tmp.path().join("docs.zip");
    create_tarbomb_zip(&arch);

    let out = Command::new(pack_bin())
        .arg(&arch)
        .arg("*.pdf")
        .arg("-C")
        .arg(tmp.path())
        .arg("--rm")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "pack failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(tmp.path().join("docs/doc.pdf").is_file());
    assert!(!tmp.path().join("docs/readme.txt").exists());
    assert!(!arch.exists(), "source archive should be deleted with --rm");
}

#[test]
fn test_zip_slip_is_blocked() {
    let tmp = TempDir::new().unwrap();
    let arch = tmp.path().join("evil.zip");
    create_zipslip_zip(&arch);

    let out = Command::new(pack_bin())
        .arg(&arch)
        .arg("-C")
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(!out.status.success(), "Zip Slip must be rejected");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Zip Slip"), "stderr was: {}", stderr);
}

#[test]
fn test_list_tree_does_not_extract() {
    let tmp = TempDir::new().unwrap();
    let arch = tmp.path().join("preview.zip");
    create_tarbomb_zip(&arch);

    let out = Command::new(pack_bin())
        .arg("-l")
        .arg(&arch)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("TARBOMB"));
    assert!(stdout.contains("doc.pdf"));
    assert!(!tmp.path().join("preview").exists());
}

#[test]
fn test_build_clean_and_packignore_and_check() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("myapp");
    fs::create_dir_all(src.join("src")).unwrap();
    fs::create_dir_all(src.join("node_modules/pkg")).unwrap();
    fs::create_dir_all(src.join(".git")).unwrap();

    fs::write(src.join("src/main.rs"), "fn main() {}").unwrap();
    fs::write(src.join("secret.key"), "top-secret").unwrap();
    fs::write(src.join(".packignore"), "*.key\n").unwrap();
    fs::write(src.join("node_modules/pkg/index.js"), "module.exports = {}").unwrap();
    fs::write(src.join(".git/HEAD"), "ref: refs/heads/main").unwrap();

    let out_arch = tmp.path().join("myapp.tar.gz");
    let build_out = Command::new(pack_bin())
        .arg("build")
        .arg(&src)
        .arg("-o")
        .arg(&out_arch)
        .arg("--clean")
        .output()
        .unwrap();
    assert!(
        build_out.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&build_out.stderr)
    );
    assert!(out_arch.is_file());

    // List built archive to verify exclusions
    let list_out = Command::new(pack_bin())
        .arg("-l")
        .arg(&out_arch)
        .output()
        .unwrap();
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_stdout.contains("main.rs"));
    assert!(!list_stdout.contains("secret.key"));
    assert!(!list_stdout.contains("node_modules"));
    assert!(!list_stdout.contains(".git"));

    // Compute sha256 and test `pack check`
    let bytes = fs::read(&out_arch).unwrap();
    let hash = hex::encode(Sha256::digest(&bytes));

    let check_ok = Command::new(pack_bin())
        .arg("check")
        .arg(&out_arch)
        .arg("--sha256")
        .arg(&hash)
        .output()
        .unwrap();
    assert!(check_ok.status.success());

    let check_bad = Command::new(pack_bin())
        .arg("check")
        .arg(&out_arch)
        .arg("--sha256")
        .arg("0000000000000000000000000000000000000000000000000000000000000000")
        .output()
        .unwrap();
    assert!(!check_bad.status.success());
}

#[test]
fn test_completions_generation() {
    let out = Command::new(pack_bin())
        .arg("--completions")
        .arg("zsh")
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("#compdef pack"));
}

fn add_zip_file(zip: &mut ZipWriter<File>, name: &str, content: &str) {
    zip.start_file(name, SimpleFileOptions::default()).unwrap();
    zip.write_all(content.as_bytes()).unwrap();
}

fn add_zip_symlink(zip: &mut ZipWriter<File>, name: &str, target: &str) {
    zip.add_symlink(name, target, SimpleFileOptions::default())
        .unwrap();
}

#[test]
fn test_zip_symlink_absolute_target_is_blocked() {
    let tmp = TempDir::new().unwrap();
    let arch = tmp.path().join("abs-link.zip");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();

    let f = File::create(&arch).unwrap();
    let mut zip = ZipWriter::new(f);
    add_zip_file(&mut zip, "good.txt", "good");
    add_zip_symlink(&mut zip, "link", &outside.to_string_lossy());
    add_zip_file(&mut zip, "link/evil.txt", "pwned");
    zip.finish().unwrap();

    let dest = tmp.path().join("dest");
    let out = Command::new(pack_bin())
        .arg(&arch)
        .arg("-C")
        .arg(&dest)
        .output()
        .unwrap();
    assert!(!out.status.success(), "absolute symlink must be rejected");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Unsafe link blocked"),
        "stderr was: {}",
        stderr
    );
    assert!(!outside.join("evil.txt").exists(), "nothing may escape");
}

#[test]
fn test_zip_symlink_dotdot_target_is_blocked() {
    let tmp = TempDir::new().unwrap();
    let arch = tmp.path().join("dotdot-link.zip");

    let f = File::create(&arch).unwrap();
    let mut zip = ZipWriter::new(f);
    add_zip_file(&mut zip, "good.txt", "good");
    add_zip_symlink(&mut zip, "link", "../../outside");
    add_zip_file(&mut zip, "link/evil.txt", "pwned");
    zip.finish().unwrap();

    let dest = tmp.path().join("dest");
    let out = Command::new(pack_bin())
        .arg(&arch)
        .arg("-C")
        .arg(&dest)
        .output()
        .unwrap();
    assert!(!out.status.success(), "'..' symlink must be rejected");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Unsafe link blocked"),
        "stderr was: {}",
        stderr
    );
    assert!(
        stderr.contains("../../outside"),
        "stderr was: {}",
        stderr
    );
}

#[test]
fn test_zip_unsafe_symlink_extracts_nothing() {
    let tmp = TempDir::new().unwrap();
    let arch = tmp.path().join("atomic.zip");

    // The good file comes first: upfront validation must still abort
    // before anything (not even good.txt) is extracted.
    let f = File::create(&arch).unwrap();
    let mut zip = ZipWriter::new(f);
    add_zip_file(&mut zip, "good.txt", "good");
    add_zip_symlink(&mut zip, "link", "/tmp/outside");
    add_zip_file(&mut zip, "link/evil.txt", "pwned");
    zip.finish().unwrap();

    let dest = tmp.path().join("dest");
    let out = Command::new(pack_bin())
        .arg(&arch)
        .arg("-C")
        .arg(&dest)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        !dest.exists() || fs::read_dir(&dest).unwrap().next().is_none(),
        "destination must stay empty, found: {:?}",
        dest.read_dir().map(|d| d.count())
    );
    assert!(!tmp.path().join("good.txt").exists());
}

#[test]
fn test_zip_safe_symlink_is_skipped_not_created() {
    let tmp = TempDir::new().unwrap();
    let arch = tmp.path().join("safe-link.zip");

    let f = File::create(&arch).unwrap();
    let mut zip = ZipWriter::new(f);
    add_zip_file(&mut zip, "app/real.txt", "real");
    add_zip_symlink(&mut zip, "app/link", "inner");
    zip.finish().unwrap();

    let out = Command::new(pack_bin())
        .arg(&arch)
        .arg("-C")
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "pack failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(tmp.path().join("app/real.txt").is_file());
    assert!(
        fs::symlink_metadata(tmp.path().join("app/link")).is_err(),
        "safe symlink must be skipped, not created"
    );
}

#[test]
fn test_zip_entries_through_safe_symlink_stay_inside() {
    let tmp = TempDir::new().unwrap();
    let arch = tmp.path().join("through-link.zip");

    let f = File::create(&arch).unwrap();
    let mut zip = ZipWriter::new(f);
    add_zip_symlink(&mut zip, "app/link", "inner");
    add_zip_file(&mut zip, "app/link/evil.txt", "inside");
    add_zip_file(&mut zip, "app/real.txt", "real");
    zip.finish().unwrap();

    let out = Command::new(pack_bin())
        .arg(&arch)
        .arg("-C")
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "pack failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let link_path = tmp.path().join("app/link");
    let meta = fs::symlink_metadata(&link_path).unwrap();
    assert!(meta.is_dir(), "link path must become a real directory");
    assert!(!meta.file_type().is_symlink(), "must not be a symlink");
    assert_eq!(
        fs::read_to_string(link_path.join("evil.txt")).unwrap(),
        "inside"
    );
    assert!(tmp.path().join("app/real.txt").is_file());
}
