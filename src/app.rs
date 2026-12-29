//! The CrashLens desktop window.

use crate::analysis::{Confidence, Culprit, Tier};
use crate::bugcheck::Category;
use crate::fileinfo::DriverLocator;
use crate::record::{self, CrashRecord, Group, LoadResult};
use egui::{Color32, CornerRadius, FontId, Margin, RichText, Stroke, Vec2};
use egui_extras::{Column, TableBuilder};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Theme
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Palette {
    bg: Color32,
    card: Color32,
    line: Color32,
    ink: Color32,
    muted: Color32,
    accent: Color32,
}

impl Palette {
    fn dark() -> Self {
        Palette {
            bg: Color32::from_rgb(0x11, 0x14, 0x1B),
            card: Color32::from_rgb(0x1A, 0x1F, 0x29),
            line: Color32::from_rgb(0x2A, 0x31, 0x3D),
            ink: Color32::from_rgb(0xE8, 0xEB, 0xF2),
            muted: Color32::from_rgb(0x95, 0x9E, 0xB0),
            accent: Color32::from_rgb(0x6E, 0x9B, 0xFF),
        }
    }
    fn light() -> Self {
        Palette {
            bg: Color32::from_rgb(0xF4, 0xF6, 0xFA),
            card: Color32::WHITE,
            line: Color32::from_rgb(0xE1, 0xE5, 0xEE),
            ink: Color32::from_rgb(0x1B, 0x1F, 0x2A),
            muted: Color32::from_rgb(0x5D, 0x66, 0x78),
            accent: Color32::from_rgb(0x2F, 0x62, 0xEB),
        }
    }
}

fn category_color(c: Category) -> Color32 {
    match c {
        Category::Driver => Color32::from_rgb(0x8B, 0x5C, 0xF6),
        Category::Hardware => Color32::from_rgb(0xEF, 0x44, 0x44),
        Category::Graphics => Color32::from_rgb(0x10, 0xB9, 0x81),
        Category::Memory => Color32::from_rgb(0xF5, 0x9E, 0x0B),
        Category::Storage => Color32::from_rgb(0x06, 0xB6, 0xD4),
        Category::Power => Color32::from_rgb(0xEA, 0xB3, 0x08),
        Category::FileSystem => Color32::from_rgb(0x0E, 0xA5, 0xE9),
        Category::Corruption => Color32::from_rgb(0xF9, 0x73, 0x16),
        Category::System => Color32::from_rgb(0x64, 0x74, 0x8B),
        Category::Manual | Category::Unknown => Color32::from_rgb(0x94, 0xA3, 0xB8),
    }
}

fn confidence_color(c: Confidence) -> Color32 {
    match c {
        Confidence::High => Color32::from_rgb(0x22, 0xA0, 0x6B),
        Confidence::Medium => Color32::from_rgb(0xD9, 0x93, 0x2B),
        Confidence::Low => Color32::from_rgb(0xE5, 0x48, 0x4D),
    }
}

fn apply_theme(ctx: &egui::Context, dark: bool) {
    let p = if dark {
        Palette::dark()
    } else {
        Palette::light()
    };
    let mut v = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    v.panel_fill = p.bg;
    v.window_fill = p.card;
    v.extreme_bg_color = if dark {
        Color32::from_rgb(0x0D, 0x10, 0x16)
    } else {
        Color32::from_rgb(0xFA, 0xFB, 0xFD)
    };
    v.faint_bg_color = if dark {
        Color32::from_rgb(0x1E, 0x24, 0x2F)
    } else {
        Color32::from_rgb(0xF6, 0xF8, 0xFC)
    };
    v.window_corner_radius = CornerRadius::same(12);
    v.menu_corner_radius = CornerRadius::same(10);
    v.window_stroke = Stroke::new(1.0, p.line);
    v.hyperlink_color = p.accent;
    v.selection.bg_fill = p.accent.gamma_multiply(if dark { 0.35 } else { 0.22 });
    v.selection.stroke = Stroke::new(1.0, p.accent);
    for w in [
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
        &mut v.widgets.noninteractive,
    ] {
        w.corner_radius = CornerRadius::same(8);
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.line);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.ink);
    v.widgets.inactive.weak_bg_fill = if dark {
        Color32::from_rgb(0x24, 0x2B, 0x37)
    } else {
        Color32::from_rgb(0xEC, 0xEF, 0xF5)
    };
    v.widgets.inactive.bg_fill = v.widgets.inactive.weak_bg_fill;
    v.widgets.inactive.bg_stroke = Stroke::NONE;
    v.widgets.hovered.weak_bg_fill = if dark {
        Color32::from_rgb(0x2E, 0x36, 0x45)
    } else {
        Color32::from_rgb(0xE2, 0xE7, 0xF0)
    };
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.accent.gamma_multiply(0.6));
    v.grid.striped = true;
    v.table.striped = true;
    ctx.set_visuals(v);
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = Vec2::new(8.0, 6.0);
        s.spacing.button_padding = Vec2::new(12.0, 6.0);
        s.spacing.interact_size.y = 28.0;
        use egui::TextStyle::*;
        s.text_styles.insert(Body, FontId::proportional(14.0));
        s.text_styles.insert(Button, FontId::proportional(14.0));
        s.text_styles.insert(Small, FontId::proportional(12.0));
        s.text_styles.insert(Heading, FontId::proportional(22.0));
        s.text_styles.insert(Monospace, FontId::monospace(13.0));
    });
}

/// Use Segoe UI on Windows for a native look; keep egui's fonts elsewhere.
fn install_fonts(ctx: &egui::Context) {
    let candidates: Vec<PathBuf> = if cfg!(windows) {
        let root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        vec![root.join("Fonts").join("segoeui.ttf")]
    } else {
        vec![
            PathBuf::from("/usr/share/fonts/truetype/inter/Inter-Regular.ttf"),
            PathBuf::from("/usr/share/fonts/opentype/inter/Inter-Regular.otf"),
        ]
    };
    for p in candidates {
        if let Ok(bytes) = std::fs::read(&p) {
            ctx.add_font(egui::epaint::text::FontInsert::new(
                "ui",
                egui::FontData::from_owned(bytes),
                vec![egui::epaint::text::InsertFontFamily {
                    family: egui::FontFamily::Proportional,
                    priority: egui::epaint::text::FontPriority::Highest,
                }],
            ));
            break;
        }
    }
    if cfg!(windows) {
        let root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        for name in ["CascadiaMono.ttf", "consola.ttf"] {
            if let Ok(bytes) = std::fs::read(root.join("Fonts").join(name)) {
                ctx.add_font(egui::epaint::text::FontInsert::new(
                    "mono",
                    egui::FontData::from_owned(bytes),
                    vec![egui::epaint::text::InsertFontFamily {
                        family: egui::FontFamily::Monospace,
                        priority: egui::epaint::text::FontPriority::Highest,
                    }],
                ));
                break;
            }
        }
    }
}

pub fn app_icon() -> egui::IconData {
    let n = 64u32;
    egui::IconData {
        rgba: icon_rgba(n),
        width: n,
        height: n,
    }
}

/// The app icon (blue rounded square with a white magnifier) at any size.
pub fn icon_rgba(n: u32) -> Vec<u8> {
    let s = n as f32 / 64.0;
    let mut rgba = vec![0u8; (n * n * 4) as usize];
    let c = n as f32 / 2.0;
    // 4x4 supersampling for smooth edges.
    for y in 0..n {
        for x in 0..n {
            let mut cover_bg = 0.0f32;
            let mut cover_fg = 0.0f32;
            for sy in 0..4 {
                for sx in 0..4 {
                    let fx = x as f32 + (sx as f32 + 0.5) / 4.0;
                    let fy = y as f32 + (sy as f32 + 0.5) / 4.0;
                    let r = 14.0 * s;
                    let dx = (fx - c).abs() - (c - r - 2.0 * s);
                    let dy = (fy - c).abs() - (c - r - 2.0 * s);
                    let d = (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt() - r;
                    if d < 0.0 {
                        cover_bg += 1.0 / 16.0;
                        let (lx, ly) = (fx / s, fy / s);
                        let dist = ((lx - 28.0).powi(2) + (ly - 28.0).powi(2)).sqrt();
                        let on_ring = (dist - 13.0).abs() < 3.2;
                        let along = (lx - 28.0 + ly - 28.0) / 2.0_f32.sqrt();
                        let across = (lx - ly).abs() / 2.0_f32.sqrt();
                        let on_handle = along > 15.0 && along < 30.0 && across < 3.5;
                        if on_ring || on_handle {
                            cover_fg += 1.0 / 16.0;
                        }
                    }
                }
            }
            let i = ((y * n + x) * 4) as usize;
            if cover_bg > 0.0 {
                let t = y as f32 / n as f32;
                let bg = [
                    0x2F as f32 * (1.0 - t) + 0x6E as f32 * t,
                    0x62 as f32 * (1.0 - t) + 0x9B as f32 * t,
                    235.0,
                ];
                let f = (cover_fg / cover_bg).clamp(0.0, 1.0);
                for k in 0..3 {
                    rgba[i + k] = (bg[k] * (1.0 - f) + 255.0 * f) as u8;
                }
                rgba[i + 3] = (cover_bg * 255.0) as u8;
            }
        }
    }
    rgba
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(PartialEq, Clone, Copy)]
enum View {
    Crashes,
    Groups,
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Overview,
    Drivers,
    Stack,
    Fixes,
    Details,
}

#[derive(PartialEq, Clone, Copy)]
enum SortCol {
    Time,
    Code,
    Cause,
    Confidence,
    File,
}

pub struct CrashLensApp {
    records: Vec<CrashRecord>,
    groups: Vec<Group>,
    errors: Vec<(PathBuf, String)>,
    sources: Vec<PathBuf>,
    samples: bool,
    needs_admin: bool,
    selected: Option<usize>,
    search: String,
    category: Option<Category>,
    group_filter: Option<String>,
    view: View,
    tab: Tab,
    sort: SortCol,
    sort_desc: bool,
    driver_search: String,
    drivers_on_stack_only: bool,
    hide_microsoft: bool,
    dark: bool,
    locator: Arc<DriverLocator>,
    loading: Option<Receiver<LoadResult>>,
    toast: Option<(String, Instant)>,
    show_about: bool,
    pending_fix: Option<(usize, crate::fixes::Fix)>,
    restore_first: bool,
    fix_log: Vec<(String, String, bool)>,
    fix_rx: Option<Receiver<(String, Result<(), String>)>>,
}

impl CrashLensApp {
    pub fn new(cc: &eframe::CreationContext<'_>, initial: Vec<PathBuf>) -> Self {
        install_fonts(&cc.egui_ctx);
        let dark = cc
            .egui_ctx
            .input(|i| i.raw.system_theme)
            .map(|t| t == egui::Theme::Dark)
            .unwrap_or(true);
        apply_theme(&cc.egui_ctx, dark);
        let mut app = CrashLensApp {
            records: Vec::new(),
            groups: Vec::new(),
            errors: Vec::new(),
            sources: Vec::new(),
            samples: false,
            needs_admin: false,
            selected: None,
            search: String::new(),
            category: None,
            group_filter: None,
            view: View::Crashes,
            tab: Tab::Overview,
            sort: SortCol::Time,
            sort_desc: true,
            driver_search: String::new(),
            drivers_on_stack_only: false,
            hide_microsoft: false,
            dark,
            locator: Arc::new(DriverLocator::system_default()),
            loading: None,
            toast: None,
            show_about: false,
            pending_fix: None,
            restore_first: true,
            fix_log: Vec::new(),
            fix_rx: None,
        };
        let sources = if initial.is_empty() {
            record::default_dump_locations()
        } else {
            initial
        };
        if sources.is_empty() && cfg!(windows) {
            // The folder may exist but be hidden from non-admin users.
            let root = std::env::var_os("SystemRoot")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
            app.sources = vec![root.join("Minidump")];
            app.check_permissions();
        } else {
            app.load(sources);
        }
        app
    }

    fn palette(&self) -> Palette {
        if self.dark {
            Palette::dark()
        } else {
            Palette::light()
        }
    }

    fn check_permissions(&mut self) {
        self.needs_admin = self.sources.iter().any(|s| {
            s.is_dir() && matches!(std::fs::read_dir(s), Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied)
        });
    }

    fn load(&mut self, sources: Vec<PathBuf>) {
        self.sources = sources.clone();
        self.samples = false;
        self.check_permissions();
        let locator = self.locator.clone();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let paths = record::collect_paths(&sources);
            let _ = tx.send(record::load_all(&paths, &locator));
        });
        self.loading = Some(rx);
    }

    fn add_files(&mut self, files: Vec<PathBuf>) {
        let mut sources = if self.samples {
            Vec::new()
        } else {
            self.sources.clone()
        };
        for f in files {
            if !sources.contains(&f) {
                sources.push(f);
            }
        }
        self.load(sources);
    }

    fn load_samples(&mut self) {
        let locator = DriverLocator::new(None);
        let mut records: Vec<CrashRecord> = crate::synth::sample_set()
            .into_iter()
            .filter_map(|(name, bytes)| {
                crate::dump::parse(&bytes, std::path::Path::new(&name)).ok()
            })
            .map(|d| CrashRecord::build(d, &locator))
            .collect();
        records.sort_by(|a, b| b.time().cmp(&a.time()));
        self.set_records(LoadResult {
            records,
            errors: Vec::new(),
        });
        self.samples = true;
        self.sources.clear();
    }

    fn set_records(&mut self, r: LoadResult) {
        self.records = r.records;
        self.errors = r.errors;
        self.groups = record::group(&self.records);
        self.selected = if self.records.is_empty() {
            None
        } else {
            Some(0)
        };
        self.group_filter = None;
    }

    fn toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    fn visible(&self) -> Vec<usize> {
        let q = self.search.trim().to_ascii_lowercase();
        let mut v: Vec<usize> = (0..self.records.len())
            .filter(|&i| {
                let r = &self.records[i];
                if let Some(c) = self.category
                    && r.analysis.category != c
                {
                    return false;
                }
                if let Some(g) = &self.group_filter
                    && &r.analysis.group_key != g
                {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                let hay = format!(
                    "{} {} {} {} {} {} {}",
                    r.analysis.bugcheck_name,
                    r.code_hex(),
                    r.analysis.culprit_label,
                    r.dump.file_name,
                    r.analysis.crash_address_text,
                    r.dump.process_name.as_deref().unwrap_or(""),
                    r.dump
                        .drivers
                        .iter()
                        .map(|d| d.name.as_str())
                        .collect::<Vec<_>>()
                        .join(" ")
                )
                .to_ascii_lowercase();
                q.split_whitespace().all(|w| hay.contains(w))
            })
            .collect();
        let recs = &self.records;
        v.sort_by(|&a, &b| {
            let (ra, rb) = (&recs[a], &recs[b]);
            let o = match self.sort {
                SortCol::Time => ra.time().cmp(&rb.time()),
                SortCol::Code => ra.analysis.bugcheck_name.cmp(&rb.analysis.bugcheck_name),
                SortCol::Cause => ra
                    .analysis
                    .culprit_label
                    .to_lowercase()
                    .cmp(&rb.analysis.culprit_label.to_lowercase()),
                SortCol::Confidence => ra.analysis.confidence.cmp(&rb.analysis.confidence),
                SortCol::File => ra.dump.file_name.cmp(&rb.dump.file_name),
            };
            if self.sort_desc { o.reverse() } else { o }
        });
        v
    }

    fn export(&mut self, kind: &str, only_visible: bool) {
        let idx = if only_visible {
            self.visible()
        } else {
            (0..self.records.len()).collect()
        };
        let recs: Vec<&CrashRecord> = idx.iter().map(|&i| &self.records[i]).collect();
        if recs.is_empty() {
            self.toast("Nothing to export yet");
            return;
        }
        let (ext, label) = match kind {
            "html" => ("html", "HTML report"),
            "csv" => ("csv", "CSV spreadsheet"),
            _ => ("json", "JSON"),
        };
        let Some(path) = rfd::FileDialog::new()
            .set_file_name(format!("crashlens-report.{ext}"))
            .add_filter(label, &[ext])
            .save_file()
        else {
            return;
        };
        let res = std::fs::File::create(&path)
            .map_err(anyhow::Error::from)
            .and_then(|f| {
                let w = std::io::BufWriter::new(f);
                match kind {
                    "html" => crate::export::to_html(&recs, w),
                    "csv" => crate::export::to_csv(&recs, w),
                    _ => crate::export::to_json(&recs, w),
                }
            });
        match res {
            Ok(()) => {
                self.toast(format!(
                    "Saved {} crash(es) to {}",
                    recs.len(),
                    path.display()
                ));
                if kind == "html" {
                    let _ = open_path(&path);
                }
            }
            Err(e) => self.toast(format!("Couldn't save: {e}")),
        }
    }
}

fn open_path(p: &std::path::Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        std::process::Command::new("explorer")
            .arg(p)
            .spawn()
            .map(|_| ())
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("xdg-open")
            .arg(p)
            .spawn()
            .map(|_| ())
    }
}

fn show_in_folder(p: &std::path::Path) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer")
            .arg(format!("/select,{}", p.display()))
            .spawn();
    }
    #[cfg(not(windows))]
    {
        if let Some(dir) = p.parent() {
            let _ = open_path(dir);
        }
    }
}

fn relaunch_as_admin() {
    #[cfg(windows)]
    {
        if let Ok(exe) = std::env::current_exe() {
            let exe = exe.display().to_string().replace('\'', "''");
            let _ = std::process::Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    &format!("Start-Process -FilePath '{exe}' -Verb RunAs"),
                ])
                .spawn();
            std::process::exit(0);
        }
    }
}

// ---------------------------------------------------------------------------
// Small widgets
// ---------------------------------------------------------------------------

fn pill(ui: &mut egui::Ui, text: &str, color: Color32) {
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), FontId::proportional(12.0), color);
    let size = galley.size() + Vec2::new(16.0, 6.0);
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(99), color.gamma_multiply(0.16));
    ui.painter()
        .galley(rect.center() - galley.size() / 2.0, galley, color);
}

fn dot(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(10.0, 10.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
}

fn card<R>(ui: &mut egui::Ui, p: &Palette, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.line))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(14))
        .show(ui, add)
        .inner
}

fn section_title(ui: &mut egui::Ui, p: &Palette, text: &str) {
    ui.add_space(4.0);
    ui.label(
        RichText::new(text.to_uppercase())
            .size(11.5)
            .color(p.muted)
            .strong(),
    );
    ui.add_space(2.0);
}

fn kv_grid(ui: &mut egui::Ui, p: &Palette, id: &str, rows: &[(&str, String)]) {
    egui::Grid::new(id)
        .num_columns(2)
        .spacing([16.0, 6.0])
        .show(ui, |ui| {
            for (k, v) in rows {
                ui.label(RichText::new(*k).color(p.muted));
                ui.add(egui::Label::new(RichText::new(v)).wrap());
                ui.end_row();
            }
        });
}

fn fmt_uptime(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, (secs % 86_400) / 3_600, (secs % 3_600) / 60);
    if d > 0 {
        format!("{d} d {h} h {m} min")
    } else if h > 0 {
        format!("{h} h {m} min")
    } else {
        format!("{m} min")
    }
}

// ---------------------------------------------------------------------------
// Drawing
// ---------------------------------------------------------------------------

impl eframe::App for CrashLensApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if let Some(rx) = &self.loading {
            match rx.try_recv() {
                Ok(r) => {
                    self.loading = None;
                    let n = r.records.len();
                    self.set_records(r);
                    if n == 0 && !self.errors.is_empty() {
                        self.toast(format!("{} file(s) couldn't be read", self.errors.len()));
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(50))
                }
                Err(_) => self.loading = None,
            }
        }

        // Drag and drop
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .collect()
        });
        if !dropped.is_empty() {
            self.add_files(dropped);
        }
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());

        let p = self.palette();
        self.header(ui, &p);
        if !self.records.is_empty() {
            self.details_panel(ui, &p);
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(p.bg).inner_margin(Margin { left: 18, right: 12, top: 6, bottom: 12 }))
            .show(ui, |ui| {
                if self.needs_admin {
                    self.admin_banner(ui, &p);
                }
                if self.samples {
                    egui::Frame::new()
                        .fill(p.accent.gamma_multiply(0.12))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("These are made-up sample crashes for trying CrashLens out.").color(p.ink));
                                if ui.link("Show my real crashes").clicked() {
                                    let s = record::default_dump_locations();
                                    self.load(s);
                                }
                            });
                        });
                    ui.add_space(8.0);
                }
                if self.loading.is_some() && self.records.is_empty() {
                    ui.centered_and_justified(|ui| {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label("Reading crash dumps…");
                        });
                    });
                } else if self.records.is_empty() {
                    self.empty_state(ui, &p);
                } else {
                    self.stats(ui, &p);
                    ui.add_space(10.0);
                    self.toolbar(ui, &p);
                    ui.add_space(6.0);
                    match self.view {
                        View::Crashes => self.crash_table(ui, &p),
                        View::Groups => self.group_table(ui, &p),
                    }
                }
            });

        if hovering {
            let rect = ctx.content_rect();
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::unique("drop"),
            ));
            painter.rect_filled(rect, 0.0, Color32::from_black_alpha(140));
            painter.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                "Drop .dmp files or folders to open them",
                FontId::proportional(22.0),
                Color32::WHITE,
            );
        }

        if let Some((msg, at)) = &self.toast {
            if at.elapsed() < Duration::from_secs(4) {
                let msg = msg.clone();
                egui::Area::new(egui::Id::unique("toast"))
                    .anchor(egui::Align2::CENTER_BOTTOM, Vec2::new(0.0, -24.0))
                    .show(&ctx, |ui| {
                        egui::Frame::new()
                            .fill(if self.dark {
                                Color32::from_rgb(0x2B, 0x33, 0x42)
                            } else {
                                Color32::from_rgb(0x1B, 0x1F, 0x2A)
                            })
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::symmetric(14, 9))
                            .show(ui, |ui| ui.label(RichText::new(msg).color(Color32::WHITE)));
                    });
                ctx.request_repaint_after(Duration::from_millis(250));
            } else {
                self.toast = None;
            }
        }

        if ctx
            .data_mut(|d| d.remove_temp::<bool>(egui::Id::unique("goto_fixes")))
            .unwrap_or(false)
        {
            self.tab = Tab::Fixes;
        }
        if let Some(rx) = &self.fix_rx {
            match rx.try_recv() {
                Ok((title, res)) => {
                    self.fix_rx = None;
                    let now = chrono::Local::now().format("%H:%M").to_string();
                    match res {
                        Ok(()) => {
                            self.fix_log.push((now, format!("Started: {title}"), true));
                            self.toast(format!("Started: {title}"));
                        }
                        Err(e) => {
                            self.fix_log.push((now, format!("{title}: {e}"), false));
                            self.toast(format!("Didn't start: {e}"));
                        }
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(100))
                }
                Err(_) => self.fix_rx = None,
            }
        }
        self.fix_dialog(&ctx, &p);

        if self.show_about {
            let mut open = true;
            egui::Window::new("About CrashLens").open(&mut open).collapsible(false).resizable(false).show(&ctx, |ui| {
                ui.label(RichText::new(format!("CrashLens {}", env!("CARGO_PKG_VERSION"))).strong().size(16.0));
                ui.label("Reads the small crash dumps Windows saves after a blue screen and explains them in plain language.");
                ui.add_space(6.0);
                ui.label(RichText::new("The likely cause is an informed guess from the data in the dump. For important cases, confirm with WinDbg.").color(p.muted));
                ui.add_space(6.0);
                ui.label(RichText::new("Shortcuts: Ctrl+O open files · Ctrl+F search · F5 reload · Ctrl+C copy summary").color(p.muted).size(12.0));
            });
            self.show_about = open;
        }

        // Keyboard shortcuts
        let (open, find, reload, copy, up, down) = ctx.input(|i| {
            (
                i.modifiers.command && i.key_pressed(egui::Key::O),
                i.modifiers.command && i.key_pressed(egui::Key::F),
                i.key_pressed(egui::Key::F5),
                i.modifiers.command
                    && i.key_pressed(egui::Key::C)
                    && !ctx.egui_wants_keyboard_input(),
                i.key_pressed(egui::Key::ArrowUp) && !ctx.egui_wants_keyboard_input(),
                i.key_pressed(egui::Key::ArrowDown) && !ctx.egui_wants_keyboard_input(),
            )
        });
        if open {
            self.pick_files();
        }
        if find {
            ctx.memory_mut(|m| m.request_focus(egui::Id::unique("search_box")));
        }
        if reload && !self.samples {
            self.load(self.sources.clone());
        }
        if copy && let Some(i) = self.selected {
            ctx.copy_text(self.records[i].summary_text());
            self.toast("Summary copied");
        }
        if (up || down) && self.view == View::Crashes {
            let vis = self.visible();
            if let Some(pos) = self.selected.and_then(|s| vis.iter().position(|&v| v == s)) {
                let np = if up {
                    pos.saturating_sub(1)
                } else {
                    (pos + 1).min(vis.len().saturating_sub(1))
                };
                self.selected = vis.get(np).copied();
            }
        }
    }
}

impl CrashLensApp {
    fn pick_files(&mut self) {
        if let Some(files) = rfd::FileDialog::new()
            .add_filter("Crash dumps", &["dmp"])
            .add_filter("All files", &["*"])
            .pick_files()
        {
            self.add_files(files);
        }
    }

    fn header(&mut self, ui: &mut egui::Ui, p: &Palette) {
        egui::Panel::top("header")
            .frame(egui::Frame::new().fill(p.bg).inner_margin(Margin {
                left: 18,
                right: 18,
                top: 12,
                bottom: 8,
            }))
            .show_separator_line(false)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    // Logo
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(30.0), egui::Sense::hover());
                    ui.painter()
                        .rect_filled(rect, CornerRadius::same(8), p.accent);
                    ui.painter().circle_stroke(
                        rect.center() - Vec2::new(2.0, 2.0),
                        7.0,
                        Stroke::new(2.4, Color32::WHITE),
                    );
                    ui.painter().line_segment(
                        [
                            rect.center() + Vec2::new(3.0, 3.0),
                            rect.center() + Vec2::new(9.0, 9.0),
                        ],
                        Stroke::new(2.6, Color32::WHITE),
                    );
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(RichText::new("CrashLens").size(18.0).strong().color(p.ink));
                        let src = if self.samples {
                            "Sample data".to_string()
                        } else if self.sources.is_empty() {
                            "No folder open".to_string()
                        } else {
                            self.sources
                                .iter()
                                .take(2)
                                .map(|s| s.display().to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                                + if self.sources.len() > 2 { " …" } else { "" }
                        };
                        ui.label(RichText::new(src).size(12.0).color(p.muted));
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .button(if self.dark { "Light mode" } else { "Dark mode" })
                            .clicked()
                        {
                            self.dark = !self.dark;
                            apply_theme(ui.ctx(), self.dark);
                        }
                        if ui.button("About").clicked() {
                            self.show_about = true;
                        }
                        ui.menu_button("Export", |ui| {
                            ui.set_min_width(220.0);
                            if ui.button("HTML report (all crashes)").clicked() {
                                self.export("html", false);
                                ui.close();
                            }
                            if ui.button("CSV spreadsheet (all crashes)").clicked() {
                                self.export("csv", false);
                                ui.close();
                            }
                            if ui.button("JSON (all crashes)").clicked() {
                                self.export("json", false);
                                ui.close();
                            }
                            ui.separator();
                            if ui.button("HTML report (filtered list)").clicked() {
                                self.export("html", true);
                                ui.close();
                            }
                            if ui.button("CSV (filtered list)").clicked() {
                                self.export("csv", true);
                                ui.close();
                            }
                        });
                        if ui
                            .add_enabled(
                                !self.samples && !self.sources.is_empty(),
                                egui::Button::new("Reload"),
                            )
                            .clicked()
                        {
                            self.load(self.sources.clone());
                        }
                        if ui.button("Open files").clicked() {
                            self.pick_files();
                        }
                        let open_folder =
                            egui::Button::new(RichText::new("Open folder").color(Color32::WHITE))
                                .fill(p.accent);
                        if ui.add(open_folder).clicked()
                            && let Some(dir) = rfd::FileDialog::new().pick_folder()
                        {
                            self.load(vec![dir]);
                        }
                        if self.loading.is_some() {
                            ui.spinner();
                        }
                    });
                });
            });
    }

    fn admin_banner(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let warn = Color32::from_rgb(0xD9, 0x93, 0x2B);
        egui::Frame::new()
            .fill(warn.gamma_multiply(0.14))
            .stroke(Stroke::new(1.0, warn.gamma_multiply(0.5)))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(12, 9))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Windows only lets administrators read the Minidump folder.")
                            .color(p.ink)
                            .strong(),
                    );
                    if cfg!(windows) && ui.button("Restart as administrator").clicked() {
                        relaunch_as_admin();
                    }
                    ui.label(
                        RichText::new(
                            "You can also copy the .dmp files somewhere else and open them.",
                        )
                        .color(p.muted),
                    );
                });
            });
        ui.add_space(8.0);
    }

    fn empty_state(&mut self, ui: &mut egui::Ui, p: &Palette) {
        ui.add_space(ui.available_height() * 0.18);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new("No crash dumps to show").size(24.0).strong().color(p.ink));
            ui.add_space(6.0);
            let msg = if cfg!(windows) {
                if self.needs_admin {
                    "Windows keeps crash dumps in C:\\Windows\\Minidump, which needs administrator rights to read."
                } else {
                    "Windows saves a small dump in C:\\Windows\\Minidump after each blue screen. None were found, which is good news."
                }
            } else {
                "Open .dmp files copied from a Windows PC, or drop them on this window."
            };
            ui.label(RichText::new(msg).color(p.muted));
            ui.add_space(16.0);
            ui.horizontal(|ui| {
                let w = 380.0;
                ui.add_space((ui.available_width() - w).max(0.0) / 2.0);
                if ui.add(egui::Button::new(RichText::new("Open folder").color(Color32::WHITE)).fill(p.accent)).clicked()
                    && let Some(dir) = rfd::FileDialog::new().pick_folder() {
                        self.load(vec![dir]);
                    }
                if ui.button("Open files").clicked() {
                    self.pick_files();
                }
                if ui.button("Try sample crashes").clicked() {
                    self.load_samples();
                }
            });
            if !self.errors.is_empty() {
                ui.add_space(18.0);
                ui.label(RichText::new("Some files couldn't be read:").color(p.muted));
                for (path, e) in self.errors.iter().take(8) {
                    ui.label(RichText::new(format!("{}: {e}", path.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default())).size(12.0).color(p.muted));
                }
            }
        });
    }

    fn stats(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let total = self.records.len();
        let latest = self.records.iter().filter_map(|r| r.time()).max();
        let now = chrono::Utc::now();
        let recent = self
            .records
            .iter()
            .filter(|r| r.time().is_some_and(|t| (now - t).num_days() <= 30))
            .count();
        let top = self.groups.first().cloned();
        let hw = self
            .records
            .iter()
            .filter(|r| matches!(r.analysis.culprit, Culprit::Hardware))
            .count();

        // 12-week histogram (relative to the latest crash, so old dumps still show a shape)
        let anchor = latest.unwrap_or(now);
        let mut weeks = [0usize; 12];
        for r in &self.records {
            if let Some(t) = r.time() {
                let w = (anchor - t).num_days() / 7;
                if (0..12).contains(&w) {
                    weeks[11 - w as usize] += 1;
                }
            }
        }

        let gap = 10.0;
        let n = 4.0;
        let w = ((ui.available_width() - gap * (n - 1.0)) / n).max(150.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            let stat = |ui: &mut egui::Ui,
                        title: &str,
                        value: String,
                        sub: String,
                        extra: Option<&[usize; 12]>| {
                ui.allocate_ui_with_layout(
                    Vec2::new(w, 92.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        egui::Frame::new()
                            .fill(p.card)
                            .stroke(Stroke::new(1.0, p.line))
                            .corner_radius(CornerRadius::same(12))
                            .inner_margin(Margin::symmetric(14, 12))
                            .show(ui, |ui| {
                                ui.set_min_size(Vec2::new(w - 28.0, 66.0));
                                ui.set_max_width(w - 28.0);
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 2.0;
                                        ui.label(RichText::new(title).size(12.0).color(p.muted));
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(value)
                                                    .size(20.0)
                                                    .strong()
                                                    .color(p.ink),
                                            )
                                            .truncate(),
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(sub).size(12.0).color(p.muted),
                                            )
                                            .truncate(),
                                        );
                                    });
                                    if let Some(bars) = extra {
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Max),
                                            |ui| {
                                                let (rect, _) = ui.allocate_exact_size(
                                                    Vec2::new(96.0, 44.0),
                                                    egui::Sense::hover(),
                                                );
                                                let max = (*bars.iter().max().unwrap_or(&1)).max(1)
                                                    as f32;
                                                let bw = rect.width() / 12.0;
                                                for (k, &c) in bars.iter().enumerate() {
                                                    let h = if c == 0 {
                                                        2.0
                                                    } else {
                                                        6.0 + (rect.height() - 6.0) * c as f32 / max
                                                    };
                                                    let x = rect.left() + k as f32 * bw;
                                                    let r = egui::Rect::from_min_max(
                                                        egui::pos2(x + 1.5, rect.bottom() - h),
                                                        egui::pos2(x + bw - 1.5, rect.bottom()),
                                                    );
                                                    let col =
                                                        if c == 0 { p.line } else { p.accent };
                                                    ui.painter().rect_filled(
                                                        r,
                                                        CornerRadius::same(2),
                                                        col,
                                                    );
                                                }
                                            },
                                        );
                                    }
                                });
                            });
                    },
                );
            };
            let latest_s = latest
                .map(|t| {
                    t.with_timezone(&chrono::Local)
                        .format("%b %d, %H:%M")
                        .to_string()
                })
                .unwrap_or_else(|| "unknown".into());
            let ago = latest
                .map(|t| {
                    let d = (now - t).num_days();
                    if d <= 0 {
                        "today".to_string()
                    } else if d == 1 {
                        "yesterday".into()
                    } else {
                        format!("{d} days ago")
                    }
                })
                .unwrap_or_default();
            stat(
                ui,
                "Crashes",
                total.to_string(),
                format!("{recent} in the last 30 days"),
                Some(&weeks),
            );
            stat(ui, "Latest crash", latest_s, ago, None);
            match &top {
                Some(g) => stat(
                    ui,
                    "Most frequent cause",
                    g.culprit.clone(),
                    format!("{} time(s) · {}", g.count, g.bugcheck),
                    None,
                ),
                None => stat(ui, "Most frequent cause", "–".into(), String::new(), None),
            }
            stat(
                ui,
                "Distinct causes",
                self.groups.len().to_string(),
                if hw > 0 {
                    format!("{hw} look like hardware problems")
                } else {
                    "grouped by stop code and driver".into()
                },
                None,
            );
        });
    }

    fn toolbar(&mut self, ui: &mut egui::Ui, p: &Palette) {
        ui.horizontal(|ui| {
            ui.selectable_value(
                &mut self.view,
                View::Crashes,
                format!("All crashes ({})", self.records.len()),
            );
            ui.selectable_value(
                &mut self.view,
                View::Groups,
                format!("Repeat crashes ({})", self.groups.len()),
            );
            ui.add_space(12.0);
            let search = egui::TextEdit::singleline(&mut self.search)
                .id(egui::Id::unique("search_box"))
                .hint_text("Search stop code, driver, file…")
                .desired_width(260.0);
            ui.add(search);
            let cats: Vec<Category> = {
                let mut c: Vec<Category> =
                    self.records.iter().map(|r| r.analysis.category).collect();
                c.sort();
                c.dedup();
                c
            };
            egui::ComboBox::from_id_salt("cat")
                .selected_text(self.category.map(|c| c.label()).unwrap_or("All kinds"))
                .width(140.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.category, None, "All kinds");
                    for c in cats {
                        ui.selectable_value(&mut self.category, Some(c), c.label());
                    }
                });
            if let Some(g) = self.group_filter.clone() {
                let label = g.replace('|', " · ");
                egui::Frame::new()
                    .fill(p.accent.gamma_multiply(0.15))
                    .corner_radius(CornerRadius::same(99))
                    .inner_margin(Margin::symmetric(10, 3))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(label).color(p.accent).size(12.5));
                            if ui
                                .small_button("✕")
                                .on_hover_text("Clear this filter")
                                .clicked()
                            {
                                self.group_filter = None;
                            }
                        });
                    });
            }
            if !self.errors.is_empty() {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let r = ui.label(
                        RichText::new(format!("{} file(s) skipped", self.errors.len()))
                            .color(confidence_color(Confidence::Medium)),
                    );
                    let tip = self
                        .errors
                        .iter()
                        .map(|(f, e)| format!("{}: {e}", f.display()))
                        .collect::<Vec<_>>()
                        .join("\n");
                    r.on_hover_text(tip);
                });
            }
        });
    }

    fn crash_table(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let vis = self.visible();
        if vis.is_empty() {
            ui.add_space(30.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("No crashes match these filters.").color(p.muted))
            });
            return;
        }
        let mut clicked: Option<usize> = None;
        let mut sort_click: Option<SortCol> = None;
        card(ui, p, |ui| {
            let row_h = 38.0;
            TableBuilder::new(ui)
                .id_salt("crashes")
                .striped(false)
                .sense(egui::Sense::click())
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::initial(142.0).at_least(110.0).clip(true))
                .column(Column::initial(250.0).at_least(150.0).clip(true))
                .column(Column::initial(150.0).at_least(100.0).clip(true))
                .column(Column::initial(86.0).at_least(80.0))
                .column(Column::remainder().at_least(60.0).clip(true))
                .header(26.0, |mut h| {
                    for (label, col) in [
                        ("Time", SortCol::Time),
                        ("Stop code", SortCol::Code),
                        ("Likely cause", SortCol::Cause),
                        ("Confidence", SortCol::Confidence),
                        ("File", SortCol::File),
                    ] {
                        h.col(|ui| {
                            let arrow = if self.sort == col {
                                if self.sort_desc { " ↓" } else { " ↑" }
                            } else {
                                ""
                            };
                            let r = ui.add(
                                egui::Label::new(
                                    RichText::new(format!("{label}{arrow}"))
                                        .size(12.0)
                                        .color(p.muted)
                                        .strong(),
                                )
                                .sense(egui::Sense::click()),
                            );
                            if r.clicked() {
                                sort_click = Some(col);
                            }
                        });
                    }
                })
                .body(|body| {
                    body.rows(row_h, vis.len(), |mut row| {
                        let i = vis[row.index()];
                        let r = &self.records[i];
                        row.set_selected(self.selected == Some(i));
                        row.col(|ui| {
                            ui.label(RichText::new(r.time_local()).color(p.ink));
                        });
                        row.col(|ui| {
                            dot(ui, category_color(r.analysis.category));
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&r.analysis.bugcheck_name)
                                            .color(p.ink)
                                            .strong(),
                                    )
                                    .truncate(),
                                );
                                ui.label(
                                    RichText::new(r.code_hex())
                                        .monospace()
                                        .size(11.5)
                                        .color(p.muted),
                                );
                            });
                        });
                        row.col(|ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&r.analysis.culprit_label).color(p.ink),
                                )
                                .truncate(),
                            );
                        });
                        row.col(|ui| {
                            pill(
                                ui,
                                r.analysis.confidence.label(),
                                confidence_color(r.analysis.confidence),
                            )
                        });
                        row.col(|ui| {
                            ui.add(
                                egui::Label::new(RichText::new(&r.dump.file_name).color(p.muted))
                                    .truncate(),
                            );
                        });
                        if row.response().clicked() {
                            clicked = Some(i);
                        }
                    });
                });
        });
        if let Some(i) = clicked {
            self.selected = Some(i);
        }
        if let Some(c) = sort_click {
            if self.sort == c {
                self.sort_desc = !self.sort_desc;
            } else {
                self.sort = c;
                self.sort_desc = matches!(c, SortCol::Time | SortCol::Confidence);
            }
        }
    }

    fn group_table(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let mut pick: Option<String> = None;
        card(ui, p, |ui| {
            ui.label(RichText::new("Crashes with the same stop code and likely cause are grouped together. Click a group to see its crashes.").color(p.muted));
            ui.add_space(6.0);
            let groups = self.groups.clone();
            TableBuilder::new(ui)
                .id_salt("groups")
                .sense(egui::Sense::click())
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::initial(190.0).at_least(130.0).clip(true))
                .column(Column::initial(270.0).at_least(150.0).clip(true))
                .column(Column::initial(70.0))
                .column(Column::initial(100.0))
                .column(Column::remainder().at_least(80.0))
                .header(26.0, |mut h| {
                    for l in ["Likely cause", "Stop code", "Crashes", "First", "Last"] {
                        h.col(|ui| {
                            ui.label(RichText::new(l).size(12.0).color(p.muted).strong());
                        });
                    }
                })
                .body(|body| {
                    body.rows(36.0, groups.len(), |mut row| {
                        let g = &groups[row.index()];
                        let cat = self.records[g.members[0]].analysis.category;
                        row.col(|ui| {
                            ui.add(
                                egui::Label::new(RichText::new(&g.culprit).strong().color(p.ink))
                                    .truncate(),
                            );
                        });
                        row.col(|ui| {
                            dot(ui, category_color(cat));
                            ui.add(
                                egui::Label::new(RichText::new(&g.bugcheck).color(p.ink))
                                    .truncate(),
                            );
                        });
                        row.col(|ui| {
                            let col = if g.count > 1 {
                                confidence_color(Confidence::Low)
                            } else {
                                p.muted
                            };
                            pill(ui, &format!("×{}", g.count), col);
                        });
                        let f = |t: Option<chrono::DateTime<chrono::Utc>>| {
                            t.map(|t| {
                                t.with_timezone(&chrono::Local)
                                    .format("%Y-%m-%d")
                                    .to_string()
                            })
                            .unwrap_or_default()
                        };
                        row.col(|ui| {
                            ui.label(RichText::new(f(g.first)).color(p.muted));
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(f(g.last)).color(p.muted));
                        });
                        if row.response().clicked() {
                            pick = Some(g.key.clone());
                        }
                    });
                });
        });
        if let Some(k) = pick {
            self.group_filter = Some(k.clone());
            self.view = View::Crashes;
            self.selected = self.records.iter().position(|r| r.analysis.group_key == k);
        }
    }

    // -----------------------------------------------------------------------
    // Details panel
    // -----------------------------------------------------------------------

    fn details_panel(&mut self, ui: &mut egui::Ui, p: &Palette) {
        egui::Panel::right("details")
            .resizable(true)
            .default_size(560.0)
            .size_range(400.0..=900.0)
            .frame(egui::Frame::new().fill(p.bg).inner_margin(Margin {
                left: 8,
                right: 18,
                top: 6,
                bottom: 12,
            }))
            .show_separator_line(false)
            .show(ui, |ui| {
                let Some(i) = self.selected.filter(|&i| i < self.records.len()) else {
                    ui.label(RichText::new("Select a crash to see details.").color(p.muted));
                    return;
                };
                card(ui, p, |ui| {
                    ui.set_min_height(ui.available_height());
                    self.detail_header(ui, p, i);
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        for (t, l) in [
                            (Tab::Overview, "Overview"),
                            (Tab::Fixes, "Try fixes"),
                            (Tab::Drivers, "Drivers"),
                            (Tab::Stack, "Stack"),
                            (Tab::Details, "Raw"),
                        ] {
                            let label = match t {
                                Tab::Drivers => {
                                    format!("{l} ({})", self.records[i].dump.drivers.len())
                                }
                                Tab::Stack => {
                                    format!("{l} ({})", self.records[i].analysis.stack_hits.len())
                                }
                                _ => l.to_string(),
                            };
                            ui.selectable_value(&mut self.tab, t, label);
                        }
                    });
                    ui.separator();
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| match self.tab {
                            Tab::Overview => self.tab_overview(ui, p, i),
                            Tab::Drivers => self.tab_drivers(ui, p, i),
                            Tab::Stack => self.tab_stack(ui, p, i),
                            Tab::Fixes => self.tab_fixes(ui, p, i),
                            Tab::Details => self.tab_raw(ui, p, i),
                        });
                });
            });
    }

    fn detail_header(&mut self, ui: &mut egui::Ui, p: &Palette, i: usize) {
        let r = &self.records[i];
        let mut copy = false;
        ui.horizontal(|ui| {
            dot(ui, category_color(r.analysis.category));
            ui.label(
                RichText::new(r.analysis.category.label())
                    .size(12.0)
                    .color(category_color(r.analysis.category))
                    .strong(),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .small_button("Copy summary")
                    .on_hover_text("Plain-text summary for a forum post or support ticket")
                    .clicked()
                {
                    copy = true;
                }
                if !self.samples && ui.small_button("Show file").clicked() {
                    show_in_folder(&r.dump.path);
                }
                if r.analysis.info.code != 0 && ui.small_button("Microsoft docs").clicked() {
                    let url = format!(
                        "https://learn.microsoft.com/en-us/search/?terms={}",
                        r.analysis.bugcheck_name
                    );
                    ui.ctx().open_url(egui::OpenUrl::new_tab(url));
                }
            });
        });
        ui.add(
            egui::Label::new(
                RichText::new(&r.analysis.bugcheck_name)
                    .size(20.0)
                    .strong()
                    .color(p.ink),
            )
            .wrap(),
        );
        ui.label(
            RichText::new(format!(
                "{}  ·  {}  ·  {}",
                r.code_hex(),
                r.time_local(),
                r.dump.file_name
            ))
            .color(p.muted)
            .size(12.5),
        );
        if copy {
            ui.ctx().copy_text(r.summary_text());
            self.toast("Summary copied");
        }
    }

    fn tab_overview(&mut self, ui: &mut egui::Ui, p: &Palette, i: usize) {
        let r = &self.records[i];
        let a = &r.analysis;
        ui.add_space(4.0);

        // Verdict
        let tint = match a.culprit {
            Culprit::Hardware => category_color(Category::Hardware),
            _ => p.accent,
        };
        egui::Frame::new()
            .fill(tint.gamma_multiply(0.10))
            .stroke(Stroke::new(1.0, tint.gamma_multiply(0.35)))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("LIKELY CAUSE").size(11.0).color(p.muted).strong());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&a.culprit_label).size(18.0).strong().color(p.ink));
                    pill(ui, &format!("{} confidence", a.confidence.label()), confidence_color(a.confidence));
                });
                if let Some(f) = r.culprit_file() {
                    let mut bits = Vec::new();
                    if let Some(d) = &f.description {
                        bits.push(d.clone());
                    }
                    if let Some(c) = &f.company {
                        bits.push(c.clone());
                    }
                    if let Some(v) = &f.file_version {
                        bits.push(format!("version {v}"));
                    }
                    if !bits.is_empty() {
                        ui.label(RichText::new(bits.join(" · ")).color(p.muted));
                    }
                }
                if r.culprit_updated_since() == Some(true) {
                    ui.label(RichText::new("This driver has been updated or replaced since the crash. If crashes stopped after that, the update probably fixed it.").color(confidence_color(Confidence::High)));
                }
                ui.add_space(4.0);
                ui.add(egui::Label::new(RichText::new(&a.explanation).color(p.ink)).wrap());
                if !a.crash_address_text.is_empty() {
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Crash address").color(p.muted));
                        ui.label(RichText::new(r.crash_symbol.clone().unwrap_or_else(|| a.crash_address_text.clone())).monospace().color(p.ink));
                    });
                }
            });

        ui.add_space(8.0);
        section_title(ui, p, "What this stop code means");
        ui.add(egui::Label::new(RichText::new(a.info.summary).color(p.ink)).wrap());
        ui.add_space(6.0);
        section_title(ui, p, "What to try");
        for (k, tip) in a.info.advice.iter().enumerate() {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("{}.", k + 1))
                        .color(p.accent)
                        .strong(),
                );
                ui.add(egui::Label::new(RichText::new(*tip).color(p.ink)).wrap());
            });
        }
        if a.category != Category::Manual {
            ui.add_space(4.0);
            let b =
                egui::Button::new(RichText::new("Try fixes for this crash").color(Color32::WHITE))
                    .fill(p.accent);
            if ui.add(b).clicked() {
                ui.ctx()
                    .data_mut(|d| d.insert_temp(egui::Id::unique("goto_fixes"), true));
            }
        }

        ui.add_space(8.0);
        section_title(ui, p, "Bug check parameters");
        egui::Grid::new("params")
            .num_columns(3)
            .spacing([14.0, 6.0])
            .striped(true)
            .show(ui, |ui| {
                for pn in &a.params {
                    ui.label(RichText::new(format!("{}", pn.index + 1)).color(p.muted));
                    ui.label(RichText::new(r.dump.hex(pn.value)).monospace().color(p.ink));
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&pn.label).color(p.muted).size(12.5));
                        if let Some(m) = &pn.meaning {
                            ui.label(RichText::new(m).monospace().size(12.5).color(p.ink));
                        }
                    });
                    ui.end_row();
                }
            });

        if a.suspects.len() > 1 || a.suspects.first().is_some_and(|s| !s.reasons.is_empty()) {
            ui.add_space(8.0);
            section_title(ui, p, "Why CrashLens thinks so");
            let max = a.suspects.first().map(|s| s.score).unwrap_or(1.0).max(0.01);
            for s in a.suspects.iter().take(5) {
                ui.horizontal(|ui| {
                    let (rect, _) =
                        ui.allocate_exact_size(Vec2::new(64.0, 8.0), egui::Sense::hover());
                    ui.painter()
                        .rect_filled(rect, CornerRadius::same(4), p.line);
                    let mut fill = rect;
                    fill.set_width(rect.width() * (s.score / max).clamp(0.04, 1.0));
                    let col = if s.tier == Tier::ThirdParty {
                        p.accent
                    } else {
                        p.muted
                    };
                    ui.painter().rect_filled(fill, CornerRadius::same(4), col);
                    ui.label(RichText::new(&s.name).monospace().color(p.ink));
                    ui.label(RichText::new(s.tier.label()).size(12.0).color(p.muted));
                })
                .response
                .on_hover_text(s.reasons.join("\n"));
                if let Some(first) = s.reasons.first() {
                    ui.horizontal(|ui| {
                        ui.add_space(72.0);
                        ui.add(
                            egui::Label::new(RichText::new(first).size(12.5).color(p.muted)).wrap(),
                        );
                    });
                }
            }
        }

        ui.add_space(8.0);
        section_title(ui, p, "System");
        let d = &r.dump;
        let mut rows = vec![
            ("Windows", r.os_label()),
            (
                "Processor",
                format!("{}, {} logical CPU(s)", d.arch.label(), d.processors),
            ),
            ("Dump type", d.kind.label()),
            (
                "File size",
                format!("{:.1} KB", d.file_size as f64 / 1024.0),
            ),
        ];
        if let Some(u) = d.uptime_secs {
            rows.push(("Up time before crash", fmt_uptime(u)));
        }
        if let Some(pn) = &d.process_name {
            rows.push(("Process", pn.clone()));
        }
        kv_grid(ui, p, "sys", &rows);

        if !d.warnings.is_empty() {
            ui.add_space(8.0);
            section_title(ui, p, "Notes about this file");
            for w in &d.warnings {
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("• {w}"))
                            .size(12.5)
                            .color(confidence_color(Confidence::Medium)),
                    )
                    .wrap(),
                );
            }
        }
    }

    fn tab_drivers(&mut self, ui: &mut egui::Ui, p: &Palette, i: usize) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.driver_search)
                    .hint_text("Filter drivers…")
                    .desired_width(180.0),
            );
            ui.checkbox(&mut self.drivers_on_stack_only, "Only on the stack");
            ui.checkbox(&mut self.hide_microsoft, "Hide Windows drivers");
        });
        let r = &self.records[i];
        if !self.locator.available() {
            ui.label(
                RichText::new("Version and company details appear when CrashLens runs on Windows.")
                    .size(12.0)
                    .color(p.muted),
            );
        }
        let mut hits: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
        for h in &r.analysis.stack_hits {
            if let Some(di) = h.driver_index {
                *hits.entry(di).or_default() += 1;
            }
        }
        let culprit = r.culprit_driver_index();
        let q = self.driver_search.to_ascii_lowercase();
        let rows: Vec<usize> = (0..r.dump.drivers.len())
            .filter(|&k| {
                let d = &r.dump.drivers[k];
                let f = r.driver_files[k].as_ref();
                (q.is_empty()
                    || d.name.to_ascii_lowercase().contains(&q)
                    || f.and_then(|f| f.company.as_ref())
                        .is_some_and(|c| c.to_ascii_lowercase().contains(&q))
                    || f.and_then(|f| f.description.as_ref())
                        .is_some_and(|c| c.to_ascii_lowercase().contains(&q)))
                    && (!self.drivers_on_stack_only || hits.contains_key(&k))
                    && (!self.hide_microsoft
                        || crate::analysis::tier_of(&d.name, f.map(|f| f.is_microsoft()))
                            == Tier::ThirdParty)
            })
            .collect();
        ui.add_space(4.0);
        TableBuilder::new(ui)
            .id_salt("drivers")
            .striped(true)
            .vscroll(false)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(140.0).at_least(100.0).clip(true))
            .column(Column::initial(140.0).clip(true))
            .column(Column::initial(80.0).clip(true))
            .column(Column::initial(44.0))
            .column(Column::remainder().at_least(60.0).clip(true))
            .header(24.0, |mut h| {
                for l in ["Driver", "Address", "Built", "Stack", "Details"] {
                    h.col(|ui| {
                        ui.label(RichText::new(l).size(12.0).color(p.muted).strong());
                    });
                }
            })
            .body(|body| {
                body.rows(24.0, rows.len(), |mut row| {
                    let k = rows[row.index()];
                    let d = &r.dump.drivers[k];
                    let f = r.driver_files[k].as_ref();
                    let is_culprit = culprit == Some(k);
                    row.col(|ui| {
                        let t = RichText::new(&d.name).monospace().size(12.5);
                        ui.add(egui::Label::new(if is_culprit { t.color(p.accent).strong() } else { t.color(p.ink) }).truncate());
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(r.dump.hex(d.base)).monospace().size(12.0).color(p.muted))
                            .on_hover_text(format!("{} – {}\nSize 0x{:X}", r.dump.hex(d.base), r.dump.hex(d.end()), d.size));
                    });
                    row.col(|ui| {
                        let s = crate::dump::unix_to_utc(d.timestamp).map(|t| t.format("%Y-%m-%d").to_string()).unwrap_or_else(|| format!("{:08X}", d.timestamp));
                        ui.label(RichText::new(s).size(12.0).color(p.muted)).on_hover_text("Build date stamped in the driver file. Very old or odd dates can be hashes on newer Windows.");
                    });
                    row.col(|ui| {
                        if let Some(n) = hits.get(&k) {
                            ui.label(RichText::new(n.to_string()).color(p.ink).strong());
                        }
                    });
                    row.col(|ui| {
                        let text = match f {
                            Some(f) => {
                                let mut t = vec![];
                                if let Some(c) = &f.company {
                                    t.push(c.clone());
                                }
                                if let Some(v) = &f.file_version {
                                    t.push(v.clone());
                                }
                                if !f.matches(d.timestamp, d.size) {
                                    t.push("(file changed since crash)".into());
                                }
                                t.join(" · ")
                            }
                            None => String::new(),
                        };
                        let resp = ui.add(egui::Label::new(RichText::new(text).size(12.0).color(p.muted)).truncate());
                        if let Some(f) = f {
                            resp.on_hover_text(format!(
                                "{}\n{}\n{}",
                                f.description.clone().unwrap_or_default(),
                                f.product.clone().unwrap_or_default(),
                                f.path.display()
                            ));
                        }
                    });
                });
            });
        if !r.dump.unloaded.is_empty() {
            ui.add_space(10.0);
            section_title(ui, p, "Recently unloaded drivers");
            for u in &r.dump.unloaded {
                ui.label(
                    RichText::new(format!(
                        "{}{}   {} – {}",
                        u.name,
                        if u.name_truncated { "…" } else { "" },
                        r.dump.hex(u.start),
                        r.dump.hex(u.end)
                    ))
                    .monospace()
                    .size(12.0)
                    .color(p.ink),
                );
            }
            ui.label(
                RichText::new("Windows keeps only the first 12 characters of these names.")
                    .size(12.0)
                    .color(p.muted),
            );
        }
    }

    fn tab_stack(&mut self, ui: &mut egui::Ui, p: &Palette, i: usize) {
        let r = &self.records[i];
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                RichText::new("Addresses on the crashing thread's stack that point into a driver, nearest to the crash first. Not every entry is a real call; they're clues.")
                    .size(12.5)
                    .color(p.muted),
            )
            .wrap(),
        );
        ui.add_space(4.0);
        if r.analysis.stack_hits.is_empty() {
            ui.label(
                RichText::new(if r.dump.stack_len == 0 {
                    "This dump has no saved stack."
                } else {
                    "No driver addresses were found on the stack."
                })
                .color(p.muted),
            );
        } else {
            egui::Grid::new("stack")
                .num_columns(3)
                .striped(true)
                .spacing([14.0, 4.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("#").size(12.0).color(p.muted));
                    ui.label(RichText::new("Stack slot").size(12.0).color(p.muted));
                    ui.label(RichText::new("Points to").size(12.0).color(p.muted));
                    ui.end_row();
                    for (k, h) in r.analysis.stack_hits.iter().enumerate() {
                        ui.label(RichText::new(format!("{k}")).color(p.muted));
                        ui.label(
                            RichText::new(r.dump.hex(h.stack_addr))
                                .monospace()
                                .size(12.0)
                                .color(p.muted),
                        );
                        let tier = if h.unloaded {
                            Tier::ThirdParty
                        } else {
                            crate::analysis::tier_of(
                                &h.module,
                                h.driver_index
                                    .and_then(|di| r.driver_files[di].as_ref())
                                    .map(|f| f.is_microsoft()),
                            )
                        };
                        let sym = h.driver_index.and_then(|di| {
                            let d = &r.dump.drivers[di];
                            r.driver_files[di]
                                .as_ref()
                                .filter(|f| f.matches(d.timestamp, d.size))
                                .and_then(|f| f.symbol_for(h.offset as u32))
                        });
                        let text = match sym {
                            Some(s) => format!("{}!{s}", h.module),
                            None => format!(
                                "{}{}+0x{:X}",
                                h.module,
                                if h.unloaded { " (unloaded)" } else { "" },
                                h.offset
                            ),
                        };
                        let col = if tier == Tier::ThirdParty {
                            p.accent
                        } else {
                            p.ink
                        };
                        ui.label(RichText::new(text).monospace().size(12.5).color(col));
                        ui.end_row();
                    }
                });
        }
        if let Some(c) = &r.dump.context {
            ui.add_space(10.0);
            section_title(ui, p, "Processor registers at the crash");
            egui::Grid::new("regs")
                .num_columns(4)
                .spacing([12.0, 3.0])
                .show(ui, |ui| {
                    for (k, (n, v)) in c.registers.iter().enumerate() {
                        ui.label(RichText::new(n).monospace().size(12.0).color(p.muted));
                        ui.label(
                            RichText::new(r.dump.hex(*v))
                                .monospace()
                                .size(12.0)
                                .color(p.ink),
                        );
                        if k % 2 == 1 {
                            ui.end_row();
                        }
                    }
                });
        }
    }

    fn tab_raw(&mut self, ui: &mut egui::Ui, p: &Palette, i: usize) {
        let r = &self.records[i];
        let d = &r.dump;
        ui.add_space(4.0);
        let mut rows = vec![
            ("File", d.path.display().to_string()),
            (
                "Format",
                format!(
                    "{} kernel dump ({})",
                    if d.is_64bit { "64-bit" } else { "32-bit" },
                    d.kind.label()
                ),
            ),
            ("Bug check code", r.code_hex()),
            (
                "Major / build",
                format!("0x{:X} / {}", d.major_version, d.build),
            ),
            ("Product type", format!("{}", d.product_type)),
            (
                "Crash time (UTC)",
                d.crash_time
                    .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
                    .unwrap_or_else(|| "missing".into()),
            ),
            (
                "File modified",
                d.file_modified
                    .map(|t| {
                        t.with_timezone(&chrono::Local)
                            .format("%Y-%m-%d %H:%M:%S")
                            .to_string()
                    })
                    .unwrap_or_default(),
            ),
            ("Dump attributes", format!("0x{:X}", d.attributes)),
            (
                "Saved stack",
                format!(
                    "{} bytes from {}",
                    d.stack_len,
                    d.stack_base.map(|b| d.hex(b)).unwrap_or_else(|| "–".into())
                ),
            ),
            ("Memory regions kept", d.regions.len().to_string()),
        ];
        if let Some(sp) = d.service_pack_build {
            rows.push(("Service pack build", sp.to_string()));
        }
        if !d.comment.is_empty() {
            rows.push(("Comment", d.comment.clone()));
        }
        kv_grid(ui, p, "raw", &rows);
        if let Some(e) = &d.exception {
            ui.add_space(8.0);
            section_title(ui, p, "Exception record");
            let mut rows = vec![
                (
                    "Code",
                    format!(
                        "0x{:08X}{}",
                        e.code,
                        crate::bugcheck::exception_name(e.code)
                            .map(|n| format!(" ({n})"))
                            .unwrap_or_default()
                    ),
                ),
                ("Address", d.format_address(e.address)),
                ("Flags", format!("0x{:X}", e.flags)),
            ];
            for (k, v) in e.parameters.iter().enumerate().take(4) {
                rows.push((
                    ["Parameter 1", "Parameter 2", "Parameter 3", "Parameter 4"][k],
                    d.hex(*v),
                ));
            }
            kv_grid(ui, p, "exc", &rows);
        }
        ui.add_space(8.0);
        if ui.button("Copy as JSON").clicked()
            && let Ok(s) = serde_json::to_string_pretty(r)
        {
            ui.ctx().copy_text(s);
            self.toast("Crash details copied as JSON");
        }
    }
}

impl CrashLensApp {
    fn tab_fixes(&mut self, ui: &mut egui::Ui, p: &Palette, i: usize) {
        let fixes = crate::fixes::suggest(&self.records[i]);
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Repair tools that fit this crash, most useful first. Nothing runs until you confirm, and tools that change Windows ask for administrator permission.",
                )
                .size(12.5)
                .color(p.muted),
            )
            .wrap(),
        );
        let warn = confidence_color(Confidence::Medium);
        if !cfg!(windows) {
            ui.label(
                RichText::new("These tools only run on Windows.")
                    .size(12.5)
                    .color(warn),
            );
        }
        if self.samples {
            ui.label(
                RichText::new("This is a made-up sample crash, so the buttons are turned off.")
                    .size(12.5)
                    .color(warn),
            );
        }
        if fixes.is_empty() {
            ui.add_space(8.0);
            ui.label(
                RichText::new("This crash was triggered on purpose, so there's nothing to fix.")
                    .color(p.muted),
            );
            return;
        }
        ui.add_space(6.0);
        let busy = self.fix_rx.is_some();
        for fix in fixes {
            egui::Frame::new()
                .fill(p.bg)
                .stroke(Stroke::new(1.0, p.line))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(12, 10))
                .outer_margin(Margin {
                    left: 0,
                    right: 0,
                    top: 0,
                    bottom: 8,
                })
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&fix.title).strong().color(p.ink).size(15.0));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let demo = cfg!(not(windows))
                                && std::env::var_os("CRASHLENS_DEMO_FIXES").is_some();
                            let can_run = (demo || (cfg!(windows) && !self.samples)) && !busy;
                            let btn =
                                egui::Button::new(RichText::new("Run…").color(Color32::WHITE))
                                    .fill(p.accent);
                            if ui.add_enabled(can_run, btn).clicked() {
                                self.pending_fix = Some((i, fix.clone()));
                            }
                        });
                    });
                    ui.horizontal_wrapped(|ui| {
                        if fix.needs_admin {
                            pill(ui, "Needs administrator", warn);
                        }
                        if fix.changes_system {
                            pill(ui, "Changes Windows", category_color(Category::Corruption));
                        }
                        if fix.needs_restart {
                            pill(ui, "Restart needed", category_color(Category::Storage));
                        }
                        if !fix.needs_admin && !fix.changes_system {
                            pill(ui, "Only opens a tool", confidence_color(Confidence::High));
                        }
                    });
                    ui.add(egui::Label::new(RichText::new(&fix.why).color(p.ink)).wrap());
                    ui.add(
                        egui::Label::new(RichText::new(&fix.what).size(12.5).color(p.muted)).wrap(),
                    );
                });
        }
        if !self.fix_log.is_empty() {
            ui.add_space(6.0);
            section_title(ui, p, "Started this session");
            for (t, msg, ok) in self.fix_log.iter().rev() {
                let col = if *ok {
                    p.ink
                } else {
                    confidence_color(Confidence::Low)
                };
                ui.label(RichText::new(format!("{t}  {msg}")).size(12.5).color(col));
            }
        }
    }

    fn fix_dialog(&mut self, ctx: &egui::Context, p: &Palette) {
        let Some((ri, fix)) = self.pending_fix.clone() else {
            return;
        };
        if ri >= self.records.len() {
            self.pending_fix = None;
            return;
        }
        let mut close = false;
        let mut run = false;
        egui::Window::new(format!("Run \"{}\"?", fix.title))
            .collapsible(false)
            .resizable(false)
            .default_width(480.0)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.add(egui::Label::new(RichText::new(&fix.what).color(p.ink)).wrap());
                ui.add_space(6.0);
                if fix.changes_system && fix.id != crate::fixes::FixId::RestorePoint {
                    ui.checkbox(&mut self.restore_first, "Create a restore point first (recommended)");
                }
                let launch = fix.launch(&self.records[ri], self.restore_first);
                let shown = match &launch {
                    Some(crate::fixes::Launch::AdminConsole(c)) => c.clone(),
                    Some(crate::fixes::Launch::Open(a)) => a.join(" "),
                    Some(crate::fixes::Launch::Url(u)) => u.clone(),
                    None => "Not available for this crash".into(),
                };
                ui.label(RichText::new("WHAT WILL RUN").size(11.0).color(p.muted).strong());
                egui::Frame::new()
                    .fill(ui.visuals().extreme_bg_color)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(egui::Label::new(RichText::new(&shown).monospace().size(12.0).color(p.ink)).wrap());
                    });
                if fix.needs_admin {
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Windows will ask for administrator permission, then a console window shows the progress. Close it when it says Finished.",
                            )
                            .size(12.5)
                            .color(p.muted),
                        )
                        .wrap(),
                    );
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let label = if fix.needs_admin { "Run as administrator" } else { "Open" };
                    let go = egui::Button::new(RichText::new(label).color(Color32::WHITE)).fill(p.accent);
                    if ui.add_enabled(launch.is_some(), go).clicked() {
                        run = true;
                    }
                    if ui.button("Copy command").clicked() {
                        ui.ctx().copy_text(shown.clone());
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
        if run {
            if let Some(launch) = fix.launch(&self.records[ri], self.restore_first) {
                match launch {
                    crate::fixes::Launch::Url(u) => {
                        ctx.open_url(egui::OpenUrl::new_tab(u));
                        let now = chrono::Local::now().format("%H:%M").to_string();
                        self.fix_log
                            .push((now, format!("Opened: {}", fix.title), true));
                    }
                    other => {
                        let (tx, rx) = channel();
                        let title = fix.title.clone();
                        std::thread::spawn(move || {
                            let _ = tx.send((title, crate::fixes::run(&other)));
                        });
                        self.fix_rx = Some(rx);
                    }
                }
            }
            close = true;
        }
        if close {
            self.pending_fix = None;
        }
    }
}
