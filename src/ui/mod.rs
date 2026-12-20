mod app;
mod style;
mod tray;
mod views;

use dioxus::desktop::tao::event::{Event, WindowEvent};
use dioxus::desktop::tao::window::{Icon, Theme};
use dioxus::desktop::{Config, LogicalSize, WindowBuilder, WindowCloseBehaviour};
use dioxus::LaunchBuilder;

use crate::core::{settings::Settings, AppPaths};
use crate::icon_art;
use crate::single_instance::{self, SingleInstance};

pub use app::App;

pub fn launch(single_instance: SingleInstance) {
    let paths = AppPaths::resolve();

    // Privileged operations (nftables, systemd, temporary nfqws2 launches)
    // are performed on demand through pkexec; the GUI itself runs as the
    // desktop user.
    let _single_instance = single_instance;

    let settings = Settings::load(&paths);
    app::set_close_preference(settings.close_to_tray);
    let window_icon = Icon::from_rgba(icon_art::render_rgba(64), 64, 64).ok();

    // A normal start creates the window visible. A tray-only start
    // (`--minimized` / `--hidden`) keeps the window hidden until the user opens
    // it from the tray icon.
    let start_hidden = app::starts_hidden();

    let window = WindowBuilder::new()
        .with_title(single_instance::WINDOW_TITLE)
        .with_inner_size(LogicalSize::new(860.0, 600.0))
        .with_min_inner_size(LogicalSize::new(780.0, 540.0))
        .with_theme(Some(Theme::Dark))
        .with_transparent(false)
        .with_decorations(false)
        .with_visible(!start_hidden)
        .with_focused(!start_hidden)
        .with_window_icon(window_icon);

    let cfg = Config::new()
        .with_window(window)
        .with_background_color((10, 11, 16, 255))
        .with_disable_context_menu(true)
        // Closing the window keeps the app alive in the system tray.
        .with_close_behaviour(WindowCloseBehaviour::WindowHides)
        // Runs before Dioxus hides the window, so the UI can decide between the
        // tray prompt, a silent hide and an immediate quit.
        .with_custom_event_handler(|event, _| {
            if let Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } = event
            {
                app::request_close();
            }
        })
        // The default Dioxus menu bar (Window/Edit) has no use in this app.
        .with_menu(None);

    LaunchBuilder::desktop().with_cfg(cfg).launch(App);
}
