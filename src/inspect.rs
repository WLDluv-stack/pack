use crate::archive::ArchiveEntry;
use crate::security::{format_bytes, is_os_junk, validate_safe_path};
use colored::Colorize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StructureKind {
    /// Multiple loose files/folders at archive root -> wrap in `<clean_name>/`
    Tarbomb,
    /// Nested single-child directories (`a/b/c/...`) -> strip redundant levels
    RedundantWrapper { strip_levels: usize },
    /// Single root folder with useful content (or single file) -> extract as-is
    Clean,
}

#[derive(Debug, Clone)]
pub struct StructurePlan {
    pub kind: StructureKind,
    pub strip_levels: usize,
    pub wrap_in_folder: bool,
}

#[derive(Default)]
struct DirNode {
    dirs: BTreeMap<String, DirNode>,
    files: BTreeSet<String>,
}

impl DirNode {
    fn insert(&mut self, components: &[String], is_dir: bool) {
        if components.is_empty() {
            return;
        }
        if components.len() == 1 {
            if is_dir {
                self.dirs.entry(components[0].clone()).or_default();
            } else {
                self.files.insert(components[0].clone());
            }
            return;
        }
        let child = self.dirs.entry(components[0].clone()).or_default();
        child.insert(&components[1..], is_dir);
    }
}

/// Inspects archive entries and classifies the internal structure.
pub fn classify_structure(
    entries: &[ArchiveEntry],
    clean_os: bool,
    force_wrap: bool,
) -> StructurePlan {
    let mut root = DirNode::default();

    for entry in entries {
        let safe = match validate_safe_path(&entry.path) {
            Ok(p) if !p.as_os_str().is_empty() => p,
            _ => continue,
        };
        if clean_os && is_os_junk(&safe) {
            continue;
        }
        let comps: Vec<String> = safe
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => Some(s.to_string_lossy().to_string()),
                _ => None,
            })
            .collect();
        root.insert(&comps, entry.is_dir);
    }

    let root_count = root.dirs.len() + root.files.len();
    if root_count == 0 {
        return StructurePlan {
            kind: StructureKind::Clean,
            strip_levels: 0,
            wrap_in_folder: false,
        };
    }

    // Multiple items at root -> Tarbomb
    if root_count > 1 || (root.files.len() == 1 && !root.dirs.is_empty()) {
        return StructurePlan {
            kind: StructureKind::Tarbomb,
            strip_levels: 0,
            wrap_in_folder: true,
        };
    }

    // Single file at root
    if root.files.len() == 1 && root.dirs.is_empty() {
        return StructurePlan {
            kind: StructureKind::Clean,
            strip_levels: 0,
            wrap_in_folder: force_wrap,
        };
    }

    // Single directory at root: walk down redundant single-directory chain
    let mut depth = 0usize;
    let mut curr = &root;
    while curr.files.is_empty() && curr.dirs.len() == 1 {
        depth += 1;
        let (_, next) = curr.dirs.iter().next().unwrap();
        curr = next;
    }

    if depth <= 1 {
        StructurePlan {
            kind: StructureKind::Clean,
            strip_levels: 0,
            wrap_in_folder: force_wrap,
        }
    } else if force_wrap {
        // Strip all redundant levels and wrap in `<clean_name>/`
        StructurePlan {
            kind: StructureKind::RedundantWrapper {
                strip_levels: depth,
            },
            strip_levels: depth,
            wrap_in_folder: true,
        }
    } else {
        // Keep the innermost folder that holds the actual files so we don't create a tarbomb
        let strip = if curr.files.len() == 1 && curr.dirs.is_empty() {
            depth
        } else {
            depth - 1
        };
        StructurePlan {
            kind: StructureKind::RedundantWrapper {
                strip_levels: strip,
            },
            strip_levels: strip,
            wrap_in_folder: false,
        }
    }
}

/// Computes the relative destination path for an entry given `strip_levels`.
pub fn apply_strip_levels(clean_path: &std::path::Path, strip_levels: usize) -> Option<PathBuf> {
    if strip_levels == 0 {
        return Some(clean_path.to_path_buf());
    }
    let comps: Vec<_> = clean_path.components().collect();
    if comps.len() <= strip_levels {
        return None;
    }
    let mut out = PathBuf::new();
    for c in &comps[strip_levels..] {
        out.push(c.as_os_str());
    }
    Some(out)
}

#[derive(Default)]
struct TreePrintNode {
    children: BTreeMap<String, TreePrintNode>,
    is_dir: bool,
    uncompressed: u64,
    compressed: Option<u64>,
}

impl TreePrintNode {
    fn insert(&mut self, comps: &[String], entry: &ArchiveEntry) {
        if comps.is_empty() {
            return;
        }
        let child = self.children.entry(comps[0].clone()).or_default();
        if comps.len() == 1 {
            child.is_dir = entry.is_dir;
            child.uncompressed = entry.uncompressed_size;
            child.compressed = entry.compressed_size;
        } else {
            child.is_dir = true;
            child.insert(&comps[1..], entry);
        }
    }
}

/// Prints a formatted tree view (`pack -l`) of the archive without extracting anything.
pub fn print_tree(
    entries: &[ArchiveEntry],
    plan: &StructurePlan,
    archive_name: &str,
    archive_file_size: u64,
) {
    let mut root = TreePrintNode::default();
    let mut total_uncompressed: u64 = 0;
    let mut file_count: usize = 0;
    let mut dir_count: usize = 0;

    for entry in entries {
        let comps: Vec<String> = entry
            .path
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => Some(s.to_string_lossy().to_string()),
                _ => None,
            })
            .collect();
        if comps.is_empty() {
            continue;
        }
        if entry.is_dir {
            dir_count += 1;
        } else {
            file_count += 1;
            total_uncompressed = total_uncompressed.saturating_add(entry.uncompressed_size);
        }
        root.insert(&comps, entry);
    }

    let badge = match &plan.kind {
        StructureKind::Tarbomb => "TARBOMB → will wrap in clean folder".yellow().bold(),
        StructureKind::RedundantWrapper { strip_levels } => format!(
            "REDUNDANT WRAPPER → skipping {} levels",
            strip_levels
        )
        .cyan()
        .bold(),
        StructureKind::Clean => "CLEAN STRUCTURE".green().bold(),
    };

    println!("{}  [{}]", archive_name.bold(), badge);
    print_node(&root, "");

    let ratio_str = if total_uncompressed > 0 && archive_file_size > 0 {
        let saved = 100.0 * (1.0 - (archive_file_size as f64 / total_uncompressed as f64));
        format!("{:.1}% saved", saved)
    } else {
        "N/A".to_string()
    };

    println!(
        "\n{} files, {} folders | Uncompressed: {} | Compressed: {} ({})",
        file_count,
        dir_count,
        format_bytes(total_uncompressed).bold(),
        format_bytes(archive_file_size).bold(),
        ratio_str
    );
}

fn print_node(node: &TreePrintNode, prefix: &str) {
    let total = node.children.len();
    for (idx, (name, child)) in node.children.iter().enumerate() {
        let is_last = idx + 1 == total;
        let connector = if is_last { "└── " } else { "├── " };
        let next_prefix = if is_last {
            format!("{}    ", prefix)
        } else {
            format!("{}│   ", prefix)
        };

        if child.is_dir && child.children.is_empty() || (!child.children.is_empty()) {
            println!("{}{}{}/", prefix, connector, name.blue().bold());
            print_node(child, &next_prefix);
        } else {
            let size_str = format_bytes(child.uncompressed);
            let ratio = match child.compressed {
                Some(comp) if child.uncompressed > 0 => {
                    let pct = 100.0 * (1.0 - (comp as f64 / child.uncompressed as f64));
                    format!(" ({:.0}%)", pct)
                }
                _ => String::new(),
            };
            println!(
                "{}{}{}  {}{}",
                prefix,
                connector,
                name,
                size_str.dimmed(),
                ratio.dimmed()
            );
        }
    }
}
