//! Linux system-tray integration (StatusNotifierItem via `ksni`).
//!
//! KDE Plasma 6 / Wayland ships a native StatusNotifierWatcher, so the tray is
//! implemented directly over D-Bus with `ksni` instead of the XEmbed/GTK
//! fallback used by `tray-icon`. The icon is always available while the
//! application runs: a left click toggles the main window (show/focus when
//! hidden, hide to tray when visible), and the context menu opens the window,
//! starts/stops the service or exits.
//!
//! `ksni`'s blocking API is driven from a dedicated thread. That keeps the D-Bus
//! service and its runtime away from the tao/WebKitGTK UI thread and avoids
//! nesting tokio runtimes inside Dioxus' own runtime. Callbacks only send small
//! actions over an `mpsc` channel; the UI thread still owns all Dioxus state.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use ksni::blocking::TrayMethods;

use crate::core::service;
use crate::icon_art;

const OPEN_TEXT: &str = "Открыть окно";
const START_TEXT: &str = "Запустить службу";
const STOP_TEXT: &str = "Остановить службу";
const QUIT_TEXT: &str = "Выход";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Open,
    ToggleWindow,
    ToggleService,
    Quit,
}

/// Converts one of our RGBA8 icons into the ARGB32 network-byte-order format
/// required by the StatusNotifierItem `IconPixmap` property.
fn argb_icon(size: u32) -> ksni::Icon {
    let rgba = icon_art::render_rgba(size);
    let mut data = Vec::with_capacity(rgba.len());
    for pixel in rgba.chunks_exact(4) {
        // Network byte order ARGB32: 0xAARRGGBB -> [A, R, G, B].
        data.extend_from_slice(&[pixel[3], pixel[0], pixel[1], pixel[2]]);
    }
    ksni::Icon {
        width: size as i32,
        height: size as i32,
        data,
    }
}

static ICON_PIXMAPS: LazyLock<[ksni::Icon; 2]> =
    LazyLock::new(|| [argb_icon(64), argb_icon(32)]);

/// Owns the active tray session. The D-Bus thread is stopped when the window
/// quits; the icon remains while the main window is visible so that clicking
/// it can minimize the window back to the tray.
pub struct TrayController {
    session: RefCell<Option<TraySession>>,
    running: Cell<bool>,
    events: Sender<TrayAction>,
}

struct TraySession {
    commands: Sender<TrayCommand>,
    alive: Arc<AtomicBool>,
}

enum TrayCommand {
    SetRunning(bool),
    Shutdown,
}

struct ZapretTray {
    running: bool,
    events: Sender<TrayAction>,
}

impl ksni::Tray for ZapretTray {
    fn id(&self) -> String {
        "zapret2-gui".to_string()
    }

    fn title(&self) -> String {
        "Zapret 2 GUI".to_string()
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::ApplicationStatus
    }

    fn status(&self) -> ksni::Status {
        ksni::Status::Active
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        ICON_PIXMAPS.to_vec()
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: "Zapret 2 GUI".to_string(),
            description: if self.running {
                "Обход DPI включён".to_string()
            } else {
                "Обход DPI выключен".to_string()
            },
            icon_pixmap: ICON_PIXMAPS.to_vec(),
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.events.send(TrayAction::ToggleWindow);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::{MenuItem, StandardItem};

        vec![
            StandardItem {
                label: OPEN_TEXT.to_string(),
                activate: Box::new(|tray: &mut ZapretTray| {
                    let _ = tray.events.send(TrayAction::Open);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: if self.running { STOP_TEXT } else { START_TEXT }.to_string(),
                activate: Box::new(|tray: &mut ZapretTray| {
                    let _ = tray.events.send(TrayAction::ToggleService);
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: QUIT_TEXT.to_string(),
                activate: Box::new(|tray: &mut ZapretTray| {
                    let _ = tray.events.send(TrayAction::Quit);
                    // Let the UI thread run the graceful quit path (drop the
                    // icon and stop the engine) and only fall back to a forced
                    // exit when that path cannot run.
                    std::thread::spawn(|| {
                        std::thread::sleep(Duration::from_millis(400));
                        forced_quit();
                    });
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

impl TrayController {
    /// Creates the controller without starting the D-Bus tray service yet.
    pub fn new(events: Sender<TrayAction>) -> Rc<Self> {
        Rc::new(Self {
            session: RefCell::new(None),
            running: Cell::new(false),
            events,
        })
    }

    pub fn is_visible(&self) -> bool {
        self.session
            .borrow()
            .as_ref()
            .is_some_and(|session| session.alive.load(Ordering::Acquire))
    }

    /// Starts the StatusNotifierItem service. Returns `true` when the item was
    /// registered with a running `org.kde.StatusNotifierWatcher`; `false` means
    /// there is no usable tray (for example a session without a panel).
    pub fn show(&self) -> bool {
        if self.is_visible() {
            return true;
        }

        // Clean up a session whose worker died between checks.
        if let Some(stale) = self.session.borrow_mut().take() {
            stale.alive.store(false, Ordering::Release);
            let _ = stale.commands.send(TrayCommand::Shutdown);
        }

        let (command_tx, command_rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let alive = Arc::new(AtomicBool::new(false));
        let worker_alive = alive.clone();
        let events = self.events.clone();
        let running = self.running.get();

        let spawned = std::thread::Builder::new()
            .name("zapret2-tray".to_string())
            .spawn(move || {
                tray_thread(events, running, worker_alive, ready_tx, command_rx);
            });
        if spawned.is_err() {
            return false;
        }

        match ready_rx.recv_timeout(Duration::from_secs(3)) {
            Ok(Ok(())) => {
                *self.session.borrow_mut() = Some(TraySession {
                    commands: command_tx,
                    alive,
                });
                true
            }
            Ok(Err(_)) => false,
            Err(_) => {
                // Registration hung; ask the worker to shut down as soon as it
                // returns from `spawn`.
                let _ = command_tx.send(TrayCommand::Shutdown);
                false
            }
        }
    }

    /// Updates the start/stop entry and tooltip to match the engine state.
    pub fn set_running(&self, running: bool) {
        if self.running.get() == running {
            return;
        }
        self.running.set(running);
        if let Some(session) = self.session.borrow().as_ref() {
            let _ = session.commands.send(TrayCommand::SetRunning(running));
        }
    }

    /// Stops the D-Bus tray service and removes the icon.
    pub fn remove(&self) {
        if let Some(session) = self.session.borrow_mut().take() {
            session.alive.store(false, Ordering::Release);
            let _ = session.commands.send(TrayCommand::Shutdown);
        }
    }
}

fn tray_thread(
    events: Sender<TrayAction>,
    running: bool,
    alive: Arc<AtomicBool>,
    ready: Sender<Result<(), String>>,
    commands: Receiver<TrayCommand>,
) {
    let handle = match (ZapretTray { running, events }).spawn() {
        Ok(handle) => handle,
        Err(err) => {
            let _ = ready.send(Err(err.to_string()));
            return;
        }
    };

    alive.store(true, Ordering::Release);
    let _ = ready.send(Ok(()));

    loop {
        match commands.recv() {
            Ok(TrayCommand::SetRunning(running)) => {
                let _ = handle.update(|tray: &mut ZapretTray| {
                    tray.running = running;
                });
            }
            Ok(TrayCommand::Shutdown) | Err(_) => break,
        }
    }

    alive.store(false, Ordering::Release);
    handle.shutdown().wait();
}

/// Guaranteed exit path used when the UI thread cannot process the quit
/// request. It only cleans up a temporary direct `nfqws2`; a service-owned
/// process is left running and bypass-disabled exits ask for no password.
fn forced_quit() -> ! {
    if service::direct_cleanup_needed(false) {
        if let Ok(true) = service::stop_direct() {
            let _ = service::wait_for_process_exit(Duration::from_secs(2));
        }
    }
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_pixmap_is_argb32_network_byte_order() {
        let icons = ICON_PIXMAPS.to_vec();
        assert_eq!(icons.len(), 2);
        for icon in &icons {
            assert!(icon.width > 0);
            assert_eq!(icon.width, icon.height);
            let expected = (icon.width as usize) * (icon.height as usize) * 4;
            assert_eq!(icon.data.len(), expected);
        }

        let size = 32u32;
        let rgba = icon_art::render_rgba(size);
        let centre = ((size / 2 * size + size / 2) * 4) as usize;
        let icon = &icons[1];
        assert_eq!(icon.width, size as i32);
        // Centre pixel must be opaque ARGB: alpha == 255.
        assert_eq!(icon.data[centre], 255);
        // RGB channels follow the alpha byte in R, G, B order.
        assert_eq!(&icon.data[centre..centre + 4], &[
            255,
            rgba[centre],
            rgba[centre + 1],
            rgba[centre + 2]
        ]);
    }
}
