mod app;
mod style;
mod views;

use std::sync::Arc;

use eframe::{egui, NativeOptions, Renderer};

use crate::core::AppPaths;
use crate::icon_art;
use crate::single_instance::{self, SingleInstance};

pub use app::App;

pub fn launch(single_instance: SingleInstance) {
    let paths = AppPaths::resolve();

    let icon = egui::IconData {
        rgba: icon_art::render_rgba(64),
        width: 64,
        height: 64,
    };

    let options = NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(single_instance::WINDOW_TITLE)
            .with_inner_size([980.0, 620.0])
            .with_min_inner_size([980.0, 620.0])
            .with_max_inner_size([980.0, 620.0])
            .with_resizable(false)
            .with_maximize_button(false)
            .with_decorations(true)
            .with_transparent(false)
            .with_icon(Arc::new(icon))
            .with_app_id("zapret2-gui"),
        renderer: Renderer::Glow,
        centered: true,
        ..Default::default()
    };

    let result = eframe::run_native(
        single_instance::WINDOW_TITLE,
        options,
        Box::new(move |cc| Ok(Box::new(App::new(cc, paths, single_instance)))),
    );

    if let Err(err) = result {
        eprintln!("zapret2-gui: не удалось запустить окно: {err}");
        std::process::exit(1);
    }
}
