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

#[test]
fn test_mojibake_repair_on_zip_extract() {
    let tmp = TempDir::new().unwrap();
    let arch = tmp.path().join("music.zip");

    let f = File::create(&arch).unwrap();
    let mut zip = ZipWriter::new(f);
    let opts = SimpleFileOptions::default();

    zip.start_file("canci\u{251C}\u{2502}n.mp3", opts).unwrap();
    zip.write_all(b"mp3data").unwrap();
    zip.start_file("a\u{00C3}\u{00B1}o.txt", opts).unwrap();
    zip.write_all(b"2026").unwrap();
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

    assert!(tmp.path().join("music/canción.mp3").is_file());
    assert!(tmp.path().join("music/año.txt").is_file());
}

#[test]
fn test_magic_bytes_and_nontraditional_containers() {
    let tmp = TempDir::new().unwrap();

    let bin_arch = tmp.path().join("respaldo.bin");
    create_tarbomb_zip(&bin_arch);

    let out_bin = Command::new(pack_bin())
        .arg(&bin_arch)
        .arg("-C")
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(
        out_bin.status.success(),
        "pack .bin failed: {}",
        String::from_utf8_lossy(&out_bin.stderr)
    );
    assert!(tmp.path().join("respaldo/readme.txt").is_file());

    let docx_arch = tmp.path().join("report.docx");
    create_tarbomb_zip(&docx_arch);

    let out_docx = Command::new(pack_bin())
        .arg(&docx_arch)
        .arg("-C")
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(
        out_docx.status.success(),
        "pack .docx failed: {}",
        String::from_utf8_lossy(&out_docx.stderr)
    );
    assert!(tmp.path().join("report/doc.pdf").is_file());
}

#[test]
fn test_undo_last_extraction_preserves_existing_files() {
    let tmp = TempDir::new().unwrap();
    let undo_log = tmp.path().join("undo.log");

    let keep = tmp.path().join("keep_me.txt");
    fs::write(&keep, "important").unwrap();

    let arch = tmp.path().join("bundle.zip");
    create_tarbomb_zip(&arch);

    let out = Command::new(pack_bin())
        .env("PACK_UNDO_LOG", &undo_log)
        .arg(&arch)
        .arg("-C")
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(tmp.path().join("bundle/readme.txt").is_file());

    let undo_out = Command::new(pack_bin())
        .env("PACK_UNDO_LOG", &undo_log)
        .arg("undo")
        .output()
        .unwrap();
    assert!(
        undo_out.status.success(),
        "undo failed: {}",
        String::from_utf8_lossy(&undo_out.stderr)
    );

    assert!(!tmp.path().join("bundle/readme.txt").exists());
    assert!(!tmp.path().join("bundle").exists());
    assert!(keep.is_file(), "pre-existing file must not be touched");
}

#[test]
fn test_diff_compares_archive_against_local_files() {
    let tmp = TempDir::new().unwrap();
    let local_proj = tmp.path().join("proj");
    fs::create_dir_all(&local_proj).unwrap();
    fs::write(local_proj.join("same.txt"), "unchanged").unwrap();
    fs::write(local_proj.join("changed.txt"), "old content").unwrap();

    let arch = tmp.path().join("proj_v2.zip");
    let f = File::create(&arch).unwrap();
    let mut zip = ZipWriter::new(f);
    let opts = SimpleFileOptions::default();

    zip.start_file("proj/same.txt", opts).unwrap();
    zip.write_all(b"unchanged").unwrap();

    zip.start_file("proj/changed.txt", opts).unwrap();
    zip.write_all(b"new content!").unwrap();

    zip.start_file("proj/added.txt", opts).unwrap();
    zip.write_all(b"brand new").unwrap();
    zip.finish().unwrap();

    let out = Command::new(pack_bin())
        .arg("diff")
        .arg(&arch)
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "diff failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("1 new, 1 modified, 1 identical"), "stdout: {}", stdout);

    let out_direct = Command::new(pack_bin())
        .arg("diff")
        .arg(&arch)
        .arg(&local_proj)
        .output()
        .unwrap();
    assert!(out_direct.status.success());
    let stdout_direct = String::from_utf8_lossy(&out_direct.stdout);
    assert!(
        stdout_direct.contains("1 new, 1 modified, 1 identical"),
        "stdout_direct: {}",
        stdout_direct
    );
}

#[test]
fn test_single_gz_and_dry_run() {
    let tmp = TempDir::new().unwrap();
    let gz_path = tmp.path().join("dump.sql.gz");
    {
        let f = File::create(&gz_path).unwrap();
        let mut enc = GzEncoder::new(f, Compression::default());
        enc.write_all(b"SELECT 1;\n").unwrap();
        enc.finish().unwrap();
    }

    let dry = Command::new(pack_bin())
        .arg("-n")
        .arg(&gz_path)
        .arg("-C")
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(dry.status.success());
    let dry_stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_stdout.contains("DRY RUN"), "dry_stdout: {}", dry_stdout);
    assert!(!tmp.path().join("dump.sql").exists());

    let out = Command::new(pack_bin())
        .arg(&gz_path)
        .arg("-C")
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "single gz failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(tmp.path().join("dump.sql")).unwrap(),
        "SELECT 1;\n"
    );
}

#[test]
fn test_fast_compress_multi_sources_and_single_zst() {
    let tmp = TempDir::new().unwrap();
    let dir_a = tmp.path().join("folder_a");
    fs::create_dir_all(&dir_a).unwrap();
    fs::write(dir_a.join("a.txt"), "hello a").unwrap();

    let file_b = tmp.path().join("b.txt");
    fs::write(&file_b, "hello b").unwrap();

    let out_zst = tmp.path().join("fast_bundle.tar.zst");
    let comp = Command::new(pack_bin())
        .arg("c")
        .arg(&dir_a)
        .arg(&file_b)
        .arg("--fast")
        .arg("-o")
        .arg(&out_zst)
        .output()
        .unwrap();
    assert!(
        comp.status.success(),
        "pack c failed: {}",
        String::from_utf8_lossy(&comp.stderr)
    );
    assert!(out_zst.is_file());

    let list = Command::new(pack_bin())
        .arg("-l")
        .arg(&out_zst)
        .output()
        .unwrap();
    let list_out = String::from_utf8_lossy(&list.stdout);
    assert!(list_out.contains("a.txt"));
    assert!(list_out.contains("b.txt"));

    let single_zst = tmp.path().join("b.txt.zst");
    let comp_single = Command::new(pack_bin())
        .arg("c")
        .arg(&file_b)
        .arg("--fast")
        .arg("-o")
        .arg(&single_zst)
        .output()
        .unwrap();
    assert!(comp_single.status.success());
    assert!(single_zst.is_file());

    let extract_dir = tmp.path().join("extracted");
    let ext = Command::new(pack_bin())
        .arg(&single_zst)
        .arg("-C")
        .arg(&extract_dir)
        .output()
        .unwrap();
    assert!(ext.status.success());
    assert_eq!(
        fs::read_to_string(extract_dir.join("b.txt")).unwrap(),
        "hello b"
    );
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
