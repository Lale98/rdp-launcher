#![windows_subsystem = "windows"]

mod config;
mod connection;
mod local;
mod lock;
mod passbolt;
mod rdp;
mod ssh;
mod ui;
mod update;
mod vault;
mod web;
mod worker;

use std::path::PathBuf;

pub type R<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// `%APPDATA%\rdp-launcher` (macOS: `~/Library/Application Support/rdp-launcher`), created if missing.
pub fn data_dir() -> PathBuf {
    #[cfg(windows)]
    let base = std::env::var_os("APPDATA").map(PathBuf::from);
    #[cfg(target_os = "macos")]
    let base = std::env::home_dir().map(|home| home.join("Library/Application Support"));
    let dir = base.unwrap_or_else(std::env::temp_dir).join("rdp-launcher");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn main() -> eframe::Result {
    if let Some(code) = ssh::askpass_main() {
        std::process::exit(code);
    }
    rdp::cleanup_stale_files();
    // A config read error is reported by the worker; here it only means the default theme.
    let config = config::Config::load(&worker::config_path()).ok().flatten();
    let theme = config.as_ref().map(|c| c.theme).unwrap_or_default();
    let panels = config.as_ref().map_or((true, true), |c| c.panels);
    let visible_kinds = config.map(|c| c.visible_kinds).unwrap_or_default();
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default().with_title("rdp-launcher").with_inner_size([1120.0, 600.0]).with_min_inner_size([960.0, 420.0])
            .with_icon(eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")).expect("assets/icon.png is a valid PNG")),
        ..Default::default()
    };
    eframe::run_native(
        "rdp-launcher",
        options,
        Box::new(|cc| {
            ui::theme::install(&cc.egui_ctx, theme);
            Ok(Box::new(ui::App::new(theme, visible_kinds, panels)))
        }),
    )
}
