use std::io::{self, Write};

use colored::Colorize;
use serde::Serialize;

use crate::scanner::{Finding, ScanStats};

/// Output format
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Pretty,
    Json,
    Csv,
}

impl std::str::FromStr for OutputFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "pretty" | "text" => Ok(OutputFormat::Pretty),
            "json" => Ok(OutputFormat::Json),
            "csv" => Ok(OutputFormat::Csv),
            _ => Err(format!("Unknown format: {}", s)),
        }
    }
}

/// JSON-serializable finding
#[derive(Serialize)]
struct JsonFinding {
    path: String,
    category: String,
    description: String,
    score: u32,
    content_matches: Vec<JsonContentMatch>,
    file_size: u64,
}

#[derive(Serialize)]
struct JsonContentMatch {
    pattern: String,
    match_preview: String,
}

#[derive(Serialize)]
struct JsonOutput {
    findings: Vec<JsonFinding>,
    stats: JsonStats,
}

#[derive(Serialize)]
struct JsonStats {
    files_scanned: usize,
    directories_scanned: usize,
    findings_count: usize,
    bytes_scanned: usize,
}

/// Print findings in the specified format
pub fn print_findings(
    findings: &[Finding],
    stats: &ScanStats,
    format: OutputFormat,
) -> io::Result<()> {
    let stdout = io::stdout();
    let mut handle = stdout.lock();

    match format {
        OutputFormat::Pretty => print_pretty(&mut handle, findings, stats),
        OutputFormat::Json => print_json(&mut handle, findings, stats),
        OutputFormat::Csv => print_csv(&mut handle, findings),
    }
}

fn print_pretty<W: Write>(w: &mut W, findings: &[Finding], stats: &ScanStats) -> io::Result<()> {
    writeln!(w)?;
    writeln!(w, "{}", "═══ LOOT ROACH FINDINGS ═══".bold().green())?;
    writeln!(w)?;

    if findings.is_empty() {
        writeln!(w, "{}", "No loot found.".yellow())?;
    } else {
        for finding in findings {
            print_finding_pretty(w, finding)?;
        }
    }

    writeln!(w)?;
    writeln!(w, "{}", "─── Statistics ───".dimmed())?;
    writeln!(
        w,
        "Files scanned:    {}",
        stats.files_scanned.load(std::sync::atomic::Ordering::Relaxed)
    )?;
    writeln!(
        w,
        "Dirs scanned:     {}",
        stats.dirs_scanned.load(std::sync::atomic::Ordering::Relaxed)
    )?;
    writeln!(w, "Findings:         {}", findings.len())?;
    writeln!(
        w,
        "Bytes scanned:    {}",
        format_bytes(stats.bytes_scanned.load(std::sync::atomic::Ordering::Relaxed))
    )?;

    Ok(())
}

fn print_finding_pretty<W: Write>(w: &mut W, finding: &Finding) -> io::Result<()> {
    let score_color = match finding.score {
        0..=30 => "blue",
        31..=60 => "yellow",
        61..=90 => "red",
        _ => "magenta",
    };

    let score_str = format!("[{:3}]", finding.score);
    let score_colored = match score_color {
        "blue" => score_str.blue(),
        "yellow" => score_str.yellow(),
        "red" => score_str.red(),
        _ => score_str.magenta(),
    };

    let category = format!("[{}]", finding.category.as_str());

    writeln!(
        w,
        "{} {} {}",
        score_colored.bold(),
        category.cyan(),
        finding.path.display()
    )?;

    writeln!(w, "     └─ {}", finding.description.dimmed())?;

    for (pattern, redacted) in &finding.content_matches {
        writeln!(
            w,
            "        {} {} {}",
            "├─".dimmed(),
            pattern.yellow(),
            redacted.dimmed()
        )?;
    }

    Ok(())
}

fn print_json<W: Write>(w: &mut W, findings: &[Finding], stats: &ScanStats) -> io::Result<()> {
    let output = JsonOutput {
        findings: findings
            .iter()
            .map(|f| JsonFinding {
                path: f.path.display().to_string(),
                category: f.category.as_str().to_string(),
                description: f.description.clone(),
                score: f.score,
                content_matches: f
                    .content_matches
                    .iter()
                    .map(|(p, m)| JsonContentMatch {
                        pattern: p.clone(),
                        match_preview: m.clone(),
                    })
                    .collect(),
                file_size: f.file_size,
            })
            .collect(),
        stats: JsonStats {
            files_scanned: stats.files_scanned.load(std::sync::atomic::Ordering::Relaxed),
            directories_scanned: stats.dirs_scanned.load(std::sync::atomic::Ordering::Relaxed),
            findings_count: findings.len(),
            bytes_scanned: stats.bytes_scanned.load(std::sync::atomic::Ordering::Relaxed),
        },
    };

    writeln!(w, "{}", serde_json::to_string_pretty(&output).unwrap())?;
    Ok(())
}

fn print_csv<W: Write>(w: &mut W, findings: &[Finding]) -> io::Result<()> {
    writeln!(w, "score,category,description,path,file_size,content_matches")?;

    for finding in findings {
        let content_summary = if finding.content_matches.is_empty() {
            String::new()
        } else {
            finding
                .content_matches
                .iter()
                .map(|(p, _)| p.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        };

        writeln!(
            w,
            "{},{},{:?},{:?},{},\"{}\"",
            finding.score,
            finding.category.as_str(),
            finding.description,
            finding.path.display(),
            finding.file_size,
            content_summary.replace('"', "\"\"")
        )?;
    }

    Ok(())
}

fn format_bytes(bytes: usize) -> String {
    const KB: usize = 1024;
    const MB: usize = KB * 1024;
    const GB: usize = MB * 1024;

    if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.2} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.2} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} bytes", bytes)
    }
}

/// Print a progress update
pub fn print_progress(files: usize, findings: usize) {
    eprint!(
        "\r{} {} files scanned, {} findings found",
        "⟳".green(),
        files,
        findings
    );
}

/// Clear the progress line
pub fn clear_progress() {
    eprint!("\r{}\r", " ".repeat(60));
}
