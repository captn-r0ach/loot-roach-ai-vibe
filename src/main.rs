use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use clap::Parser;
use colored::Colorize;

use loot_roach::{output, scorer, OutputFormat, ScanConfig, ScanStats, Scanner};

#[derive(Parser, Debug)]
#[command(
    name = "loot-roach",
    about = "🪳 Sniff through filesystems, collecting loot. The tastiest loot floats to the top.",
    version,
    after_help = "EXAMPLES:\n  \
        loot-roach /home/user              Scan a directory\n  \
        loot-roach . --top 20              Show top 20 findings\n  \
        loot-roach /etc --no-content       Skip content scanning\n  \
        loot-roach . -o json > report.json Export as JSON"
)]
struct Args {
    /// Directory to scan
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Output format (pretty, json, csv)
    #[arg(short = 'o', long, default_value = "pretty")]
    format: String,

    /// Show only top N findings
    #[arg(short = 't', long)]
    top: Option<usize>,

    /// Minimum score threshold to include in output
    #[arg(short = 'm', long, default_value = "0")]
    min_score: u32,

    /// Disable content scanning (only match by filename/extension)
    #[arg(long)]
    no_content: bool,

    /// Follow symbolic links
    #[arg(short = 'L', long)]
    follow_symlinks: bool,

    /// Maximum directory depth to scan
    #[arg(short = 'd', long)]
    max_depth: Option<usize>,

    /// Skip hidden files and directories
    #[arg(long)]
    skip_hidden: bool,

    /// Additional directories to exclude (comma-separated)
    #[arg(short = 'e', long, value_delimiter = ',')]
    exclude: Vec<String>,

    /// Quiet mode (no progress output)
    #[arg(short = 'q', long)]
    quiet: bool,
}

fn main() {
    let args = Args::parse();

    // Parse output format
    let format: OutputFormat = args.format.parse().unwrap_or_else(|e| {
        eprintln!("{}: {}", "Error".red().bold(), e);
        std::process::exit(1);
    });

    // Validate path
    if !args.path.exists() {
        eprintln!(
            "{}: Path does not exist: {}",
            "Error".red().bold(),
            args.path.display()
        );
        std::process::exit(1);
    }

    // Build scan config
    let mut config = ScanConfig {
        scan_content: !args.no_content,
        follow_symlinks: args.follow_symlinks,
        max_depth: args.max_depth,
        skip_hidden: args.skip_hidden,
        ..Default::default()
    };

    // Add additional exclusions
    config.exclude_dirs.extend(args.exclude);

    // Print banner (unless quiet or non-pretty output)
    if !args.quiet && format == OutputFormat::Pretty {
        print_banner();
        eprintln!(
            "{} {}",
            "Scanning:".dimmed(),
            args.path.canonicalize().unwrap_or(args.path.clone()).display()
        );
        eprintln!();
    }

    // Create scanner and stats
    let scanner = Scanner::new(config);
    let stats = Arc::new(ScanStats::default());
    let start = Instant::now();

    // Run the scan
    let mut findings = scanner.scan(&args.path, &stats);

    // Refine scores
    for finding in &mut findings {
        scorer::refine_score(finding);
    }

    // Rank by score
    scorer::rank_findings(&mut findings);

    // Filter by minimum score
    let findings = scorer::filter_by_score(findings, args.min_score);

    // Limit to top N if requested
    let findings: Vec<_> = match args.top {
        Some(n) => scorer::top_findings(&findings, n).to_vec(),
        None => findings,
    };

    let duration = start.elapsed();

    // Clear progress and print results
    if !args.quiet && format == OutputFormat::Pretty {
        output::clear_progress();
    }

    if let Err(e) = output::print_findings(&findings, &stats, format) {
        eprintln!("{}: Failed to write output: {}", "Error".red().bold(), e);
        std::process::exit(1);
    }

    // Print timing (pretty mode only)
    if !args.quiet && format == OutputFormat::Pretty {
        eprintln!();
        eprintln!(
            "{} {:.2}s",
            "Completed in".dimmed(),
            duration.as_secs_f64()
        );
    }
}

fn print_banner() {
    let banner = r#"
    ╭─────────────────────────────────╮
    │         🪳 LOOT ROACH 🪳        │
    │   Release the roach. Find loot. │
    ╰─────────────────────────────────╯
    "#;
    eprintln!("{}", banner.green());
}
