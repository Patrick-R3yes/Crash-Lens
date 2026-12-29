#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! CrashLens window. Pass dump files or folders on the command line to open them.

use std::path::PathBuf;

fn main() -> eframe::Result {
    let files: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("CrashLens")
            .with_inner_size([1400.0, 860.0])
            .with_min_inner_size([980.0, 600.0])
            .with_drag_and_drop(true)
            .with_icon(crashlens::app::app_icon()),
        ..Default::default()
    };
    eframe::run_native(
        "CrashLens",
        options,
        Box::new(move |cc| Ok(Box::new(crashlens::app::CrashLensApp::new(cc, files)))),
    )
}
