use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use rayon::prelude::*;
use walkdir::{DirEntry, WalkDir};

use crate::patterns::{self, LootCategory};

/// Maximum file size to scan content (10 MB)
const MAX_CONTENT_SCAN_SIZE: u64 = 10 * 1024 * 1024;

/// Maximum content to read for secret scanning (first 1 MB)
const MAX_CONTENT_READ: usize = 1024 * 1024;

/// A finding from the scanner
#[derive(Debug, Clone)]
pub struct Finding {
    pub path: PathBuf,
    pub category: LootCategory,
    pub description: String,
    pub score: u32,
    pub content_matches: Vec<(String, String)>, // (pattern_name, redacted_match)
    pub file_size: u64,
}

/// Scanner configuration
#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub scan_content: bool,
    pub follow_symlinks: bool,
    pub max_depth: Option<usize>,
    pub skip_hidden: bool,
    pub exclude_dirs: Vec<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            scan_content: true,
            follow_symlinks: false,
            max_depth: None,
            skip_hidden: false,
            exclude_dirs: vec![
                "node_modules".to_string(),
                ".git".to_string(),
                "__pycache__".to_string(),
                "target".to_string(),
                "venv".to_string(),
                ".venv".to_string(),
            ],
        }
    }
}

/// Statistics from a scan
#[derive(Debug, Default)]
pub struct ScanStats {
    pub files_scanned: AtomicUsize,
    pub dirs_scanned: AtomicUsize,
    pub findings_count: AtomicUsize,
    pub bytes_scanned: AtomicUsize,
}

/// Main scanner
pub struct Scanner {
    config: ScanConfig,
}

impl Scanner {
    pub fn new(config: ScanConfig) -> Self {
        Self { config }
    }

    /// Scan a directory tree for loot
    pub fn scan<P: AsRef<Path>>(
        &self,
        root: P,
        stats: &Arc<ScanStats>,
    ) -> Vec<Finding> {
        let root = root.as_ref();

        let walker = WalkDir::new(root)
            .follow_links(self.config.follow_symlinks)
            .into_iter()
            .filter_entry(|e| self.should_scan(e));

        // Apply max depth if configured
        let walker: Box<dyn Iterator<Item = _>> = match self.config.max_depth {
            Some(depth) => Box::new(
                WalkDir::new(root)
                    .max_depth(depth)
                    .follow_links(self.config.follow_symlinks)
                    .into_iter()
                    .filter_entry(|e| self.should_scan(e)),
            ),
            None => Box::new(walker),
        };

        // Collect entries first, then process in parallel
        let entries: Vec<_> = walker.filter_map(|e| e.ok()).collect();

        entries
            .par_iter()
            .filter_map(|entry| {
                if entry.file_type().is_dir() {
                    stats.dirs_scanned.fetch_add(1, Ordering::Relaxed);
                    return None;
                }

                stats.files_scanned.fetch_add(1, Ordering::Relaxed);
                self.analyze_entry(entry, stats)
            })
            .inspect(|_| {
                stats.findings_count.fetch_add(1, Ordering::Relaxed);
            })
            .collect()
    }

    /// Check if an entry should be scanned
    fn should_scan(&self, entry: &DirEntry) -> bool {
        let name = entry.file_name().to_string_lossy();

        // Skip hidden files/dirs if configured
        if self.config.skip_hidden && name.starts_with('.') && name.len() > 1 {
            // But don't skip certain important hidden files
            let keep_hidden = [
                ".env",
                ".aws",
                ".ssh",
                ".kube",
                ".docker",
                ".git-credentials",
                ".netrc",
                ".pgpass",
            ];
            if !keep_hidden.iter().any(|k| name.starts_with(k)) {
                return false;
            }
        }

        // Skip excluded directories
        if entry.file_type().is_dir() {
            if self.config.exclude_dirs.iter().any(|d| name == *d) {
                return false;
            }
        }

        true
    }

    /// Analyze a single file entry
    fn analyze_entry(&self, entry: &DirEntry, stats: &Arc<ScanStats>) -> Option<Finding> {
        let path = entry.path();
        let metadata = entry.metadata().ok()?;
        let file_size = metadata.len();

        let filename = path.file_name()?.to_string_lossy();
        let extension = path.extension().map(|e| e.to_string_lossy().to_string());

        let mut score = 0u32;
        let mut category = None;
        let mut description = String::new();
        let mut content_matches = Vec::new();

        // Check filename patterns
        if let Some((cat, desc)) = patterns::match_filename(&filename) {
            score = cat.base_score();
            category = Some(cat);
            description = desc.to_string();
        }

        // Check extension patterns
        if category.is_none() {
            if let Some(ext) = &extension {
                if let Some((cat, desc)) = patterns::match_extension(ext) {
                    score = cat.base_score();
                    category = Some(cat);
                    description = desc.to_string();
                }
            }
        }

        // Scan content for secrets if enabled and file is not too large
        if self.config.scan_content && file_size > 0 && file_size <= MAX_CONTENT_SCAN_SIZE {
            if should_scan_content(&filename, extension.as_deref()) {
                if let Some(content) = read_file_content(path) {
                    stats
                        .bytes_scanned
                        .fetch_add(content.len(), Ordering::Relaxed);

                    let matches = patterns::scan_content(&content);
                    for (pattern, redacted) in matches {
                        score = score.max(pattern.category.base_score());
                        score += pattern.score_boost;

                        if category.is_none() || pattern.category.base_score() > category.unwrap().base_score() {
                            category = Some(pattern.category);
                            description = pattern.name.to_string();
                        }

                        content_matches.push((pattern.name.to_string(), redacted));
                    }
                }
            }
        }

        // Only return a finding if we matched something
        let category = category?;

        Some(Finding {
            path: path.to_path_buf(),
            category,
            description,
            score,
            content_matches,
            file_size,
        })
    }
}

/// Determine if a file's content should be scanned for secrets
fn should_scan_content(filename: &str, extension: Option<&str>) -> bool {
    // Always scan certain files
    let always_scan = [
        ".env",
        "config",
        "settings",
        "credentials",
        "secrets",
        ".rc",
    ];

    if always_scan.iter().any(|s| filename.contains(s)) {
        return true;
    }

    // Scan text-based extensions
    let scannable = [
        "json", "yaml", "yml", "toml", "ini", "conf", "cfg", "config", "properties",
        "env", "sh", "bash", "zsh", "ps1", "bat", "cmd", "py", "rb", "js", "ts",
        "go", "rs", "java", "php", "txt", "md", "xml", "pem", "key",
    ];

    extension.map_or(false, |ext| scannable.contains(&ext.to_lowercase().as_str()))
}

/// Read file content (up to MAX_CONTENT_READ bytes)
fn read_file_content(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut buffer = vec![0u8; MAX_CONTENT_READ];
    let bytes_read = file.read(&mut buffer).ok()?;
    buffer.truncate(bytes_read);

    // Try to convert to string, return None if binary
    String::from_utf8(buffer).ok()
}
