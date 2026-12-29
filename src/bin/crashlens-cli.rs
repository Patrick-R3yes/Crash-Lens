//! Command-line companion to the CrashLens window, for scripts and quick checks.

use crashlens::fileinfo::DriverLocator;
use crashlens::record::{self, CrashRecord};
use std::io::Write;
use std::path::PathBuf;

const HELP: &str = "CrashLens command line

USAGE:
    crashlens-cli [OPTIONS] [FILES OR FOLDERS...]

With no files, reads the Windows crash dump folders (C:\\Windows\\Minidump, MEMORY.DMP).

OPTIONS:
    -f, --format <table|json|csv|html>   Output format (default: table)
    -o, --out <FILE>                     Write to a file instead of the console
        --windows-dir <DIR>              Windows folder to look up driver files in
                                         (e.g. a mounted disk from the crashed PC)
        --details                        In table mode, also show suspects and parameters
        --make-samples <DIR>             Write synthetic sample dumps for trying CrashLens out
    -h, --help                           Show this help
    -V, --version                        Show the version
";

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> anyhow::Result<()> {
    let mut format = "table".to_string();
    let mut out: Option<PathBuf> = None;
    let mut windows_dir: Option<PathBuf> = None;
    let mut details = false;
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut args = std::env::args_os().skip(1);
    while let Some(a) = args.next() {
        let s = a.to_string_lossy().to_string();
        match s.as_str() {
            "-h" | "--help" => {
                print!("{HELP}");
                return Ok(());
            }
            "-V" | "--version" => {
                println!("crashlens {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "-f" | "--format" => {
                format = args
                    .next()
                    .map(|v| v.to_string_lossy().to_lowercase())
                    .unwrap_or_default()
            }
            "-o" | "--out" => out = args.next().map(PathBuf::from),
            "--windows-dir" => windows_dir = args.next().map(PathBuf::from),
            "--details" => details = true,
            "--make-samples" => {
                let dir = args
                    .next()
                    .map(PathBuf::from)
                    .ok_or_else(|| anyhow::anyhow!("--make-samples needs a folder"))?;
                std::fs::create_dir_all(&dir)?;
                for (name, bytes) in crashlens::synth::sample_set() {
                    std::fs::write(dir.join(&name), bytes)?;
                }
                println!("Wrote synthetic sample dumps to {}", dir.display());
                return Ok(());
            }
            _ if s.starts_with('-') => anyhow::bail!("unknown option {s} (try --help)"),
            _ => inputs.push(PathBuf::from(a)),
        }
    }
    if inputs.is_empty() {
        inputs = record::default_dump_locations();
        if inputs.is_empty() {
            anyhow::bail!(
                "no dump files given and no Windows crash dump folder found (try --help)"
            );
        }
    }
    let locator = match windows_dir {
        Some(d) => DriverLocator::new(Some(d)),
        None => DriverLocator::system_default(),
    };
    let paths = record::collect_paths(&inputs);
    let loaded = record::load_all(&paths, &locator);
    for (p, e) in &loaded.errors {
        eprintln!("skipped {}: {e}", p.display());
    }
    let refs: Vec<&CrashRecord> = loaded.records.iter().collect();
    let mut sink: Box<dyn Write> = match &out {
        Some(p) => Box::new(std::io::BufWriter::new(std::fs::File::create(p)?)),
        None => Box::new(std::io::stdout().lock()),
    };
    match format.as_str() {
        "json" => crashlens::export::to_json(&refs, &mut sink)?,
        "csv" => crashlens::export::to_csv(&refs, &mut sink)?,
        "html" => crashlens::export::to_html(&refs, &mut sink)?,
        "table" | "" => print_table(&refs, details, &mut sink)?,
        other => anyhow::bail!("unknown format {other}"),
    }
    sink.flush()?;
    if let Some(p) = out {
        eprintln!("Wrote {} crash(es) to {}", refs.len(), p.display());
    }
    Ok(())
}

fn print_table(records: &[&CrashRecord], details: bool, w: &mut dyn Write) -> anyhow::Result<()> {
    if records.is_empty() {
        writeln!(w, "No crash dumps found.")?;
        return Ok(());
    }
    writeln!(
        w,
        "{:<19}  {:<40}  {:<26}  {:<6}  FILE",
        "TIME", "STOP CODE", "LIKELY CAUSE", "CONF."
    )?;
    for r in records {
        writeln!(
            w,
            "{:<19}  {:<40}  {:<26}  {:<6}  {}",
            r.time_local(),
            truncate(
                &format!("{} ({})", r.analysis.bugcheck_name, r.code_hex()),
                40
            ),
            truncate(&r.analysis.culprit_label, 26),
            r.analysis.confidence.label(),
            r.dump.file_name
        )?;
        if details {
            writeln!(w, "    {}", r.analysis.explanation)?;
            for p in &r.analysis.params {
                writeln!(
                    w,
                    "    P{} {}  {}{}",
                    p.index + 1,
                    r.dump.hex(p.value),
                    p.label,
                    p.meaning
                        .as_ref()
                        .map(|m| format!(" = {m}"))
                        .unwrap_or_default()
                )?;
            }
            for s in r.analysis.suspects.iter().take(4) {
                writeln!(
                    w,
                    "    suspect {:<22} {:>5.1}  {}",
                    s.name,
                    s.score,
                    s.tier.label()
                )?;
            }
            for warn in &r.dump.warnings {
                writeln!(w, "    note: {warn}")?;
            }
            writeln!(w)?;
        }
    }
    let groups = record::group(&records.iter().map(|r| (*r).clone()).collect::<Vec<_>>());
    if groups.len() < records.len() {
        writeln!(w, "\nRepeat crashes:")?;
        for g in groups.iter().filter(|g| g.count > 1) {
            writeln!(w, "  {} x{}  ({})", g.culprit, g.count, g.bugcheck)?;
        }
    }
    Ok(())
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n - 1).collect();
        t.push('…');
        t
    }
}
