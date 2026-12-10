#![windows_subsystem = "windows"]

mod config;
mod connection;
mod local;
mod lock;
mod passbolt;
mod rdp;
mod ui;
mod vault;
mod worker;

use std::path::PathBuf;

pub type R<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// `%APPDATA%\rdp-launcher`, created if missing.
pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let dir = base.join("rdp-launcher");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn main() -> eframe::Result {
    rdp::cleanup_stale_files();
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default().with_title("rdp-launcher").with_inner_size([960.0, 600.0]).with_min_inner_size([720.0, 420.0]),
        ..Default::default()
    };
    eframe::run_native(
        "rdp-launcher",
        options,
        Box::new(|cc| {
            ui::theme::install(&cc.egui_ctx);
            Ok(Box::new(ui::App::new()))
        }),
    )
}
