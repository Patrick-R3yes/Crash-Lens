//! CSV, JSON and HTML reports.

use crate::record::{CrashRecord, group};
use serde::Serialize;
use std::io::Write;

#[derive(Serialize)]
struct Row<'a> {
    file: &'a str,
    crash_time: String,
    bugcheck_name: &'a str,
    bugcheck_code: String,
    parameter_1: String,
    parameter_2: String,
    parameter_3: String,
    parameter_4: String,
    likely_cause: &'a str,
    confidence: &'static str,
    category: &'static str,
    crash_address: String,
    culprit_file_version: String,
    culprit_company: String,
    process: String,
    windows: String,
    architecture: String,
    processors: u32,
    dump_type: String,
    file_size: u64,
    explanation: &'a str,
}

fn row(r: &CrashRecord) -> Row<'_> {
    let f = r.culprit_file();
    Row {
        file: &r.dump.file_name,
        crash_time: r.time_local(),
        bugcheck_name: &r.analysis.bugcheck_name,
        bugcheck_code: r.code_hex(),
        parameter_1: r.dump.hex(r.dump.params[0]),
        parameter_2: r.dump.hex(r.dump.params[1]),
        parameter_3: r.dump.hex(r.dump.params[2]),
        parameter_4: r.dump.hex(r.dump.params[3]),
        likely_cause: &r.analysis.culprit_label,
        confidence: r.analysis.confidence.label(),
        category: r.analysis.category.label(),
        crash_address: r
            .crash_symbol
            .clone()
            .unwrap_or_else(|| r.analysis.crash_address_text.clone()),
        culprit_file_version: f.and_then(|f| f.file_version.clone()).unwrap_or_default(),
        culprit_company: f.and_then(|f| f.company.clone()).unwrap_or_default(),
        process: r.dump.process_name.clone().unwrap_or_default(),
        windows: r.os_label(),
        architecture: r.dump.arch.label(),
        processors: r.dump.processors,
        dump_type: r.dump.kind.label(),
        file_size: r.dump.file_size,
        explanation: &r.analysis.explanation,
    }
}

pub fn to_csv(records: &[&CrashRecord], out: impl Write) -> anyhow::Result<()> {
    let mut w = csv::Writer::from_writer(out);
    for r in records {
        w.serialize(row(r))?;
    }
    w.flush()?;
    Ok(())
}

pub fn to_json(records: &[&CrashRecord], out: impl Write) -> anyhow::Result<()> {
    #[derive(Serialize)]
    struct Doc<'a> {
        generator: String,
        crashes: Vec<&'a CrashRecord>,
    }
    let doc = Doc {
        generator: format!("CrashLens {}", env!("CARGO_PKG_VERSION")),
        crashes: records.to_vec(),
    };
    serde_json::to_writer_pretty(out, &doc)?;
    Ok(())
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn to_html(records: &[&CrashRecord], mut out: impl Write) -> anyhow::Result<()> {
    let owned: Vec<CrashRecord> = records.iter().map(|r| (*r).clone()).collect();
    let groups = group(&owned);
    let generated = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();
    let mut h = String::new();
    h += r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CrashLens report</title><style>
:root{--bg:#f6f7fb;--card:#fff;--ink:#1b1f2a;--muted:#5d6678;--line:#e3e6ee;--accent:#3b6ef5;--hi:#1f9d55;--med:#c27c0e;--lo:#c0392b}
@media (prefers-color-scheme:dark){:root{--bg:#12151c;--card:#1b2029;--ink:#e8ebf2;--muted:#9aa3b5;--line:#2a313d;--accent:#7aa2ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 "Segoe UI",system-ui,sans-serif}
main{max-width:1100px;margin:0 auto;padding:32px 20px}h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 10px}
.muted{color:var(--muted)}.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:12px 0}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);font-weight:600}
code,.mono{font-family:Consolas,"Cascadia Mono",monospace;font-size:13px}
.pill{display:inline-block;padding:1px 8px;border-radius:99px;font-size:12px;font-weight:600;border:1px solid var(--line)}
.High{color:var(--hi)}.Medium{color:var(--med)}.Low{color:var(--lo)}
.stats{display:flex;gap:12px;flex-wrap:wrap}.stat{flex:1;min-width:160px}.stat b{display:block;font-size:22px}
ul{margin:6px 0 0 18px;padding:0}
</style></head><body><main>"#;
    h += &format!(
        "<h1>CrashLens report</h1><div class=muted>{} crash{} &middot; generated {}</div>",
        records.len(),
        if records.len() == 1 { "" } else { "es" },
        esc(&generated)
    );

    let latest = records.iter().filter_map(|r| r.time()).max();
    h += "<div class=stats>";
    h += &format!(
        "<div class='card stat'><span class=muted>Crashes</span><b>{}</b></div>",
        records.len()
    );
    h += &format!(
        "<div class='card stat'><span class=muted>Distinct causes</span><b>{}</b></div>",
        groups.len()
    );
    if let Some(g) = groups.first() {
        h += &format!(
            "<div class='card stat'><span class=muted>Most frequent</span><b style='font-size:15px'>{} &times;{}</b><span class=muted>{}</span></div>",
            esc(&g.culprit),
            g.count,
            esc(&g.bugcheck)
        );
    }
    if let Some(t) = latest {
        h += &format!(
            "<div class='card stat'><span class=muted>Latest crash</span><b style='font-size:15px'>{}</b></div>",
            t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M")
        );
    }
    h += "</div>";

    h += "<h2>Repeat crashes</h2><div class=card><table><tr><th>Likely cause</th><th>Stop code</th><th>Count</th><th>First</th><th>Last</th></tr>";
    for g in &groups {
        let f = |t: Option<chrono::DateTime<chrono::Utc>>| {
            t.map(|t| {
                t.with_timezone(&chrono::Local)
                    .format("%Y-%m-%d")
                    .to_string()
            })
            .unwrap_or_default()
        };
        h += &format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&g.culprit),
            esc(&g.bugcheck),
            g.count,
            f(g.first),
            f(g.last)
        );
    }
    h += "</table></div>";

    h += "<h2>All crashes</h2><div class=card><table><tr><th>Time</th><th>Stop code</th><th>Likely cause</th><th>Confidence</th><th>Crash address</th><th>File</th></tr>";
    for (i, r) in records.iter().enumerate() {
        h += &format!(
            "<tr><td>{}</td><td><a href='#c{i}'>{}</a><div class='muted mono'>{}</div></td><td>{}</td><td><span class='pill {}'>{}</span></td><td class=mono>{}</td><td class=mono>{}</td></tr>",
            esc(&r.time_local()),
            esc(&r.analysis.bugcheck_name),
            r.code_hex(),
            esc(&r.analysis.culprit_label),
            r.analysis.confidence.label(),
            r.analysis.confidence.label(),
            esc(&r
                .crash_symbol
                .clone()
                .unwrap_or_else(|| r.analysis.crash_address_text.clone())),
            esc(&r.dump.file_name)
        );
    }
    h += "</table></div>";

    for (i, r) in records.iter().enumerate() {
        let a = &r.analysis;
        h += &format!(
            "<div class=card id='c{i}'><h2 style='margin-top:0'>{} <span class=muted mono>{}</span></h2>",
            esc(&a.bugcheck_name),
            r.code_hex()
        );
        h += &format!(
            "<div class=muted>{} &middot; {} &middot; {}</div>",
            esc(&r.time_local()),
            esc(&r.os_label()),
            esc(&r.dump.file_name)
        );
        h += &format!(
            "<p><b>Likely cause:</b> {} <span class='pill {}'>{} confidence</span></p><p>{}</p><p class=muted>{}</p>",
            esc(&a.culprit_label),
            a.confidence.label(),
            a.confidence.label(),
            esc(&a.explanation),
            esc(a.info.summary)
        );
        if !a.info.advice.is_empty() {
            h += "<b>What to try</b><ul>";
            for tip in a.info.advice {
                h += &format!("<li>{}</li>", esc(tip));
            }
            h += "</ul>";
        }
        h += "<table style='margin-top:12px'><tr><th>Parameter</th><th>Value</th><th>Meaning</th></tr>";
        for p in &a.params {
            h += &format!(
                "<tr><td>{}. {}</td><td class=mono>{}</td><td class=mono>{}</td></tr>",
                p.index + 1,
                esc(&p.label),
                r.dump.hex(p.value),
                esc(p.meaning.as_deref().unwrap_or(""))
            );
        }
        h += "</table>";
        if !a.suspects.is_empty() {
            h += "<table style='margin-top:12px'><tr><th>Suspect</th><th>Kind</th><th>Score</th><th>Why</th></tr>";
            for s in a.suspects.iter().take(6) {
                h += &format!(
                    "<tr><td class=mono>{}</td><td>{}</td><td>{:.1}</td><td>{}</td></tr>",
                    esc(&s.name),
                    s.tier.label(),
                    s.score,
                    esc(&s.reasons.join(" "))
                );
            }
            h += "</table>";
        }
        if !r.dump.warnings.is_empty() {
            h += "<p class=muted>Notes: ";
            h += &esc(&r.dump.warnings.join("; "));
            h += "</p>";
        }
        h += "</div>";
    }
    h += "<p class=muted>Made with CrashLens. Likely causes are an informed guess from the small dump; confirm with WinDbg for important cases.</p></main></body></html>";
    out.write_all(h.as_bytes())?;
    Ok(())
}
