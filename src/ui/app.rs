use std::rc::Rc;
use std::sync::atomic::{AtomicI8, AtomicU64, AtomicU8, Ordering};
use std::time::{Duration, Instant};

use dioxus::prelude::*;

use crate::core::{
    self, assets, diagnostics, dpi, service,
    settings::Settings,
    strategies::Strategy,
    targets,
    tester::{self, StrategyReport},
    AppPaths,
};

use super::style::CSS;
use super::tray::{TrayAction, TrayController};
use super::views::{DashboardView, SettingsView, Sidebar, TestsView, TitleBar, ToastView};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Dashboard,
    Settings,
    Tests,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseRequest {
    /// Show the in-app "close or minimize to tray?" dialog.
    Prompt,
    /// Hide the window to the tray without asking (the user remembered it).
    Tray,
    /// Exit without asking (the user asked to remember "close program").
    Quit,
}

const CLOSE_REQUEST_NONE: u8 = 0;
const CLOSE_REQUEST_PROMPT: u8 = 1;
const CLOSE_REQUEST_TRAY: u8 = 2;
const CLOSE_REQUEST_QUIT: u8 = 3;

/// Set by the tao close handler, consumed by the UI loop on the next tick.
static CLOSE_REQUEST: AtomicU8 = AtomicU8::new(CLOSE_REQUEST_NONE);
/// Cached `settings.close_to_tray`; -1 = ask, 0 = quit, 1 = hide to tray.
static CLOSE_PREFERENCE: AtomicI8 = AtomicI8::new(-1);

/// Keeps the close handler in sync with the saved setting.
pub fn set_close_preference(value: Option<bool>) {
    let encoded = match value {
        None => -1,
        Some(false) => 0,
        Some(true) => 1,
    };
    CLOSE_PREFERENCE.store(encoded, Ordering::Relaxed);
}

pub fn close_preference() -> Option<bool> {
    match CLOSE_PREFERENCE.load(Ordering::Relaxed) {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// Called from the window event handler before Dioxus hides the window.
pub fn request_close_prompt() {
    CLOSE_REQUEST.store(CLOSE_REQUEST_PROMPT, Ordering::SeqCst);
}

pub fn request_close_tray() {
    CLOSE_REQUEST.store(CLOSE_REQUEST_TRAY, Ordering::SeqCst);
}

pub fn request_close_quit() {
    CLOSE_REQUEST.store(CLOSE_REQUEST_QUIT, Ordering::SeqCst);
}

/// Records the user's close intent based on the saved preference. Shared by
/// the native `CloseRequested` window event and the custom titlebar close
/// button so both follow the same hide/quit/prompt flow.
pub fn request_close() {
    match close_preference() {
        Some(true) => request_close_tray(),
        Some(false) => request_close_quit(),
        None => request_close_prompt(),
    }
}

/// Consumes a pending close action. The UI loop turns it into the modal dialog
/// (the window is already hidden at that point, so it restores it first).
pub fn take_close_request() -> Option<CloseRequest> {
    match CLOSE_REQUEST.swap(CLOSE_REQUEST_NONE, Ordering::SeqCst) {
        CLOSE_REQUEST_PROMPT => Some(CloseRequest::Prompt),
        CLOSE_REQUEST_TRAY => Some(CloseRequest::Tray),
        CLOSE_REQUEST_QUIT => Some(CloseRequest::Quit),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastKind {
    Ok,
    Error,
    Info,
}

/// How long a toast stays on screen before it is dismissed automatically.
pub const TOAST_LIFETIME: Duration = Duration::from_millis(3500);

/// Monotonic id source so every toast can be identified and dismissed
/// independently of any other toast (or of the component that showed it).
static TOAST_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toast {
    pub id: u64,
    pub kind: ToastKind,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TestKind {
    /// HTTP/ping checks from `utils/targets.txt`.
    #[default]
    Standard,
    /// DPI-checkers TCP 16-20 freeze suite.
    Dpi,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TestState {
    pub running: bool,
    pub cancel_requested: bool,
    pub current: usize,
    pub total: usize,
    /// Fine-grained progress used by the progress bar. For the standard test
    /// this counts individual target checks (24 strategies × 16 targets = 384).
    pub progress_current: usize,
    pub progress_total: usize,
    pub current_name: String,
    pub reports: Vec<StrategyReport>,
    /// Results of the last DPI-checker run (kind == `TestKind::Dpi`).
    pub dpi_reports: Vec<dpi::DpiReport>,
    /// Which kind of test produced `reports`/`dpi_reports`.
    pub kind: TestKind,
    /// Local start time of the last run, restored from `last_test_results.json`.
    pub started_at: String,
}

impl TestState {
    /// Restores the results of the previous test run so the "Тесты и
    /// диагностика" tab shows them immediately after launch.
    pub fn from_last_run(paths: &AppPaths) -> Self {
        let Some(run) = tester::TestRun::load(paths) else {
            return Self::default();
        };
        let total = run.results.len();
        Self {
            running: false,
            cancel_requested: false,
            current: total,
            total,
            progress_current: total,
            progress_total: total,
            current_name: "Последний запуск".to_string(),
            reports: run.results,
            dpi_reports: Vec::new(),
            kind: TestKind::Standard,
            started_at: run.started_at,
        }
    }
}

/// Copyable bundle of signals shared by all views.
#[derive(Clone, Copy, PartialEq)]
pub struct Ui {
    pub paths: Signal<AppPaths>,
    pub tab: Signal<Tab>,
    pub settings: Signal<Settings>,
    pub strategies: Signal<Vec<Strategy>>,
    pub status: Signal<service::StatusSnapshot>,
    pub ipset: Signal<core::settings::IpsetMode>,
    pub fakes: Signal<Vec<String>>,
    pub discord_fake: Signal<Option<String>>,
    pub game_fake: Signal<Option<String>>,
    pub toast: Signal<Option<Toast>>,
    pub logs: Signal<Vec<String>>,
    /// True after a setting that changes the service command line was edited.
    pub settings_dirty: Signal<bool>,
    pub diag: Signal<Vec<diagnostics::DiagItem>>,
    pub diag_busy: Signal<bool>,
    pub update_busy: Signal<bool>,
    pub hosts_busy: Signal<bool>,
    pub service_busy: Signal<bool>,
    pub tester: Signal<TestState>,
    /// Set by the Tests tab to ask `App` to start the auto-tester. The run
    /// itself is driven by the root component so it is not cancelled when the
    /// Tests tab is unmounted.
    pub tester_start_trigger: Signal<Option<TestRequest>>,
}

/// A request from the Tests tab to start the strategy auto-tester.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestRequest {
    pub only_selected: bool,
    pub kind: TestKind,
}

pub fn show_toast(mut toast: Signal<Option<Toast>>, kind: ToastKind, text: impl Into<String>) {
    // Only publish the toast here. Hiding is driven by a root-level timer in
    // `App`, so a toast always disappears even if the component that showed it
    // unmounts (Dioxus cancels tasks spawned by unmounted components, which
    // used to leave toasts stuck on screen forever).
    toast.set(Some(Toast {
        id: next_toast_id(),
        kind,
        text: text.into(),
    }));
}

/// A unique id for a toast. The counter is process-wide, so toasts shown from
/// different components can never collide.
fn next_toast_id() -> u64 {
    TOAST_SEQ.fetch_add(1, Ordering::Relaxed)
}

pub fn add_log(mut logs: Signal<Vec<String>>, text: impl Into<String>) {
    let text = text.into();
    logs.with_mut(|items| {
        items.push(text);
        if items.len() > 180 {
            let drop = items.len() - 180;
            items.drain(0..drop);
        }
    });
}

pub fn persist_settings(ui: Ui) {
    let settings = ui.settings.read().clone();
    let paths = ui.paths.read().clone();
    if let Err(err) = settings.save(&paths) {
        show_toast(
            ui.toast,
            ToastKind::Error,
            format!("Не удалось сохранить настройки: {err}"),
        );
        return;
    }
    if let Err(err) = assets::sync_game_filter_flag(&paths, &settings) {
        show_toast(
            ui.toast,
            ToastKind::Error,
            format!("Не удалось обновить game_filter.enabled: {err}"),
        );
    }
    if let Err(err) = assets::sync_youtube_ws_flag(&paths, &settings) {
        show_toast(
            ui.toast,
            ToastKind::Error,
            format!("Не удалось обновить youtube_ws.enabled: {err}"),
        );
    }
}

pub fn selected_strategy(settings: &Settings, strategies: &[Strategy]) -> Option<Strategy> {
    settings
        .strategy
        .as_deref()
        .and_then(|id| strategies.iter().find(|strategy| strategy.id == id))
        .cloned()
        .or_else(|| strategies.first().cloned())
}

/// Marks the current settings as requiring a service reinstall. The Settings
/// tab shows a banner with a one-click reinstall action while this is set.
pub fn mark_settings_changed(ui: Ui) {
    let mut dirty = ui.settings_dirty;
    dirty.set(true);
}

/// Installs or reinstalls the systemd unit with the current settings.
/// Shared by the dashboard button and the "settings changed" banner so both
/// entry points apply IPSet/fakes/flags and the selected strategy identically.
pub fn install_service(ui: Ui) {
    if *ui.service_busy.read() {
        return;
    }

    let paths = ui.paths.read().clone();
    let settings = ui.settings.read().clone();
    let strategies = ui.strategies.read().clone();
    let Some(strategy) = selected_strategy(&settings, &strategies) else {
        show_toast(ui.toast, ToastKind::Error, "Сначала выберите стратегию");
        return;
    };

    let mut busy_signal = ui.service_busy;
    busy_signal.set(true);
    let mut ui_task = ui;

    spawn(async move {
        let result = tokio::task::spawn_blocking(move || -> anyhow::Result<String> {
            assets::apply_ipset(&paths, settings.ipset_mode)?;
            assets::sync_game_filter_flag(&paths, &settings)?;
            assets::sync_youtube_ws_flag(&paths, &settings)?;
            service::install(&paths, &strategy, &settings)
        })
        .await;

        match result {
            Ok(Ok(message)) => {
                add_log(ui_task.logs, message.clone());
                show_toast(ui_task.toast, ToastKind::Ok, message);
                let mut dirty = ui_task.settings_dirty;
                dirty.set(false);
            }
            Ok(Err(err)) => {
                let message = format!("Не удалось установить или обновить службу: {err}");
                add_log(ui_task.logs, message.clone());
                show_toast(ui_task.toast, ToastKind::Error, message);
            }
            Err(err) => {
                let message = format!("Задача установки службы завершилась с ошибкой: {err}");
                add_log(ui_task.logs, message.clone());
                show_toast(ui_task.toast, ToastKind::Error, message);
            }
        }
        ui_task.status.set(service::snapshot());
        busy_signal.set(false);
    });
}

/// Runs the strategy auto-tester. This future is awaited by an `App`-level
/// task (see the `tester_start_trigger` loop in `App`) instead of a task owned
/// by the Tests tab, because Dioxus cancels a component's spawned tasks when
/// that component unmounts. Keeping it on the root component lets the test run
/// continuously while the user switches between "Главная", "Настройки" and
/// "Тесты и диагностика". Cancellation still goes through the shared
/// `TestState::cancel_requested` flag toggled by the "Отмена" button.
pub async fn run_strategy_test(mut ui: Ui, request: TestRequest) {
    let only_selected = request.only_selected;
    let kind = request.kind;
    if ui.tester.read().running {
        return;
    }
    if !ui.paths.read().is_installed() {
        show_toast(
            ui.toast,
            ToastKind::Error,
            "Файл bin/nfqws2 не найден. Ресурсы zapret 2 будут загружены автоматически при запуске.",
        );
        return;
    }
    let status_now = ui.status.read().clone();
    if status_now.service_running {
        show_toast(
            ui.toast,
            ToastKind::Error,
            "Остановите службу zapret2 перед запуском автотеста.",
        );
        return;
    }
    if status_now.process_running {
        // A leftover quick-launch would make every strategy fail.
        let _ = service::stop_direct();
        let _ = service::wait_for_process_exit(Duration::from_secs(3));
    }

    let paths = ui.paths.read().clone();
    let settings = ui.settings.read().clone();
    let all_strategies = ui.strategies.read().clone();
    let selected = selected_strategy(&settings, &all_strategies);
    let run_list = if only_selected {
        selected.into_iter().collect::<Vec<_>>()
    } else {
        all_strategies
    };
    if run_list.is_empty() {
        show_toast(
            ui.toast,
            ToastKind::Error,
            "Стратегии не найдены. Проверьте каталог strategies/ или .bat-файлы Flowseal.",
        );
        return;
    }

    let target_list = if kind == TestKind::Standard {
        let targets = targets::load(&paths.utils.join("targets.txt"));
        if targets.is_empty() {
            show_toast(
                ui.toast,
                ToastKind::Error,
                "Файл utils/targets.txt не найден или не содержит целей",
            );
            return;
        }
        targets
    } else {
        Vec::new()
    };

    let progress_total = if kind == TestKind::Standard {
        run_list.len() * target_list.len()
    } else {
        run_list.len()
    };

    let (started_at_unix, started_at) = tester::now_local();
    // Kept for the "cancel" and "no working strategy" outcomes: the dashboard
    // must fall back to the strategy the user had selected before the run
    // instead of the last tested one.
    let previous_strategy = ui.settings.read().strategy.clone();

    let mut tester_signal = ui.tester;
    tester_signal.with_mut(|state| {
        *state = TestState {
            running: true,
            cancel_requested: false,
            current: 0,
            total: run_list.len(),
            progress_current: 0,
            progress_total,
            current_name: "Подготовка…".to_string(),
            reports: Vec::new(),
            dpi_reports: Vec::new(),
            kind,
            started_at: started_at.clone(),
        };
    });

    let prepare = tokio::task::spawn_blocking({
        let paths = paths.clone();
        let settings = settings.clone();
        move || -> anyhow::Result<()> {
            assets::apply_ipset(&paths, settings.ipset_mode)?;
            assets::sync_game_filter_flag(&paths, &settings)?;
            assets::sync_youtube_ws_flag(&paths, &settings)?;
            Ok(())
        }
    })
    .await;
    match prepare {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            tester_signal.with_mut(|state| {
                state.running = false;
                state.current_name = "Ошибка".to_string();
            });
            show_toast(
                ui.toast,
                ToastKind::Error,
                format!("Не удалось подготовить тест: {err}"),
            );
            return;
        }
        Err(err) => {
            tester_signal.with_mut(|state| {
                state.running = false;
                state.current_name = "Ошибка".to_string();
            });
            show_toast(
                ui.toast,
                ToastKind::Error,
                format!("Задача подготовки теста: {err}"),
            );
            return;
        }
    }

    // One privileged worker session for the whole run: pkexec asks for the
    // password once instead of once per strategy/step.
    tester_signal.with_mut(|state| {
        state.current_name = "Запуск служебного процесса…".to_string();
    });
    let session = match tokio::task::spawn_blocking(tester::TesterSession::spawn).await {
        Ok(Ok(session)) => session,
        Ok(Err(err)) => {
            abort_test_with_error(
                ui,
                tester_signal,
                format!("Не удалось запустить служебный процесс автотеста: {err}"),
            );
            return;
        }
        Err(err) => {
            abort_test_with_error(
                ui,
                tester_signal,
                format!("Задача запуска служебного процесса завершилась с ошибкой: {err}"),
            );
            return;
        }
    };

    // DPI-checker mode: fetch the public suite once and temporarily switch the
    // IPSet filter to "any" for the whole run, exactly like `test zapret.ps1`.
    let mut suite: Vec<dpi::SuiteEntry> = Vec::new();
    let mut ipset_guard: Option<dpi::IpsetTestGuard> = None;
    if kind == TestKind::Dpi {
        tester_signal.with_mut(|state| {
            state.current_name = "Загрузка suite DPI-checkers…".to_string();
        });
        let client = match reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .user_agent("zapret2-gui/0.1")
            .build()
        {
            Ok(client) => client,
            Err(err) => {
                abort_test_with_error(
                    ui,
                    tester_signal,
                    format!("Не удалось создать HTTP-клиент: {err}"),
                );
                return;
            }
        };
        match dpi::fetch_suite(&client).await {
            Ok(entries) if !entries.is_empty() => suite = entries,
            Ok(_) => {
                abort_test_with_error(
                    ui,
                    tester_signal,
                    "Suite DPI-checkers пуст или недоступен".to_string(),
                );
                return;
            }
            Err(err) => {
                abort_test_with_error(
                    ui,
                    tester_signal,
                    format!("Не удалось загрузить suite DPI-checkers: {err}"),
                );
                return;
            }
        }
        match dpi::IpsetTestGuard::begin(&paths) {
            Ok(guard) => {
                add_log(
                    ui.logs,
                    format!(
                        "DPI: IPSet временно переключён в режим «Все адреса» (было: {})",
                        guard.original().label()
                    ),
                );
                ipset_guard = Some(guard);
            }
            Err(err) => {
                abort_test_with_error(ui, tester_signal, err.to_string());
                return;
            }
        }
    }

    for (index, strategy) in run_list.iter().enumerate() {
        if tester_signal.read().cancel_requested {
            break;
        }
        tester_signal.with_mut(|state| {
            state.current = index;
            state.current_name = strategy.name.clone();
        });

        if kind == TestKind::Dpi {
            let report = session
                .test_dpi_strategy(
                    &paths,
                    strategy,
                    &settings,
                    &suite,
                    dpi::DEFAULT_TIMEOUT,
                )
                .await;
            tester_signal.with_mut(|state| {
                state.current = index + 1;
                state.progress_current = index + 1;
                state.dpi_reports.push(report);
            });
            continue;
        }

        let targets_per_strategy = target_list.len();
        let base = index * targets_per_strategy;
        let mut progress_signal = tester_signal;
        let report = session
            .test_strategy(
                &paths,
                strategy,
                &settings,
                &target_list,
                Duration::from_secs(2),
                |completed| {
                    progress_signal.with_mut(|state| {
                        state.progress_current =
                            (base + completed).min(state.progress_total);
                    });
                },
            )
            .await;

        tester_signal.with_mut(|state| {
            state.current = index + 1;
            state.progress_current =
                ((index + 1) * targets_per_strategy).min(state.progress_total);
            state.reports.push(report);
        });
    }

    // Close the privileged worker and guarantee nfqws2/nftables cleanup
    // before restoring the IPSet mode and updating the UI.
    drop(session);

    let cancelled = tester_signal.read().cancel_requested;
    tester_signal.with_mut(|state| {
        state.running = false;
        state.cancel_requested = false;
        state.current = if cancelled {
            state.current
        } else {
            state.total
        };
        state.progress_current = if cancelled {
            state.progress_current
        } else {
            state.progress_total
        };
        state.current_name = if cancelled {
            "Отменено".to_string()
        } else {
            "Завершено".to_string()
        };
    });

    // DPI mode: restore the user's IPSet mode before anything else so a
    // cancelled or failed run never leaves the filter switched to "any".
    if let Some(mut guard) = ipset_guard.take() {
        match guard.restore_now() {
            Ok(()) => {
                ui.ipset.set(assets::ipset_mode(&paths));
                add_log(ui.logs, "DPI: режим IPSet восстановлен".to_string());
            }
            Err(err) => add_log(ui.logs, format!("DPI: {err}")),
        }
    }
    ui.status.set(service::snapshot());

    if kind == TestKind::Dpi {
        let message = if cancelled {
            "DPI-проверка отменена".to_string()
        } else if only_selected {
            tester_signal
                .read()
                .dpi_reports
                .last()
                .map(|report| report.summary())
                .unwrap_or_else(|| "DPI-проверка завершена без результатов".to_string())
        } else if let Some(best) = dpi::best_report(&tester_signal.read().dpi_reports) {
            format!(
                "DPI: лучшая стратегия {} · {} целей с зависанием из {}",
                best.strategy_name,
                best.blocked_targets(),
                best.targets.len()
            )
        } else {
            "DPI-проверка завершена · результаты отсутствуют".to_string()
        };
        let clean = {
            let state = tester_signal.read();
            !state.dpi_reports.is_empty()
                && state.dpi_reports.iter().all(|report| report.is_clean())
        };
        add_log(ui.logs, message.clone());
        show_toast(
            ui.toast,
            if !cancelled && clean {
                ToastKind::Ok
            } else {
                ToastKind::Info
            },
            message,
        );
        return;
    }

    let run = {
        let state = tester_signal.read();
        tester::TestRun::new(started_at_unix, started_at.clone(), state.reports.clone())
    };
    if !run.results.is_empty() {
        if let Err(err) = run.save(&paths) {
            add_log(
                ui.logs,
                format!("Не удалось сохранить результаты теста: {err}"),
            );
        }
    }

    // The live service→UI synchronization is paused during the test, so apply
    // the outcome explicitly here: the best strategy when one was found,
    // otherwise the strategy that was selected before the run (also on cancel).
    let best_id = {
        let state = tester_signal.read();
        tester::best_report(&state.reports).map(|report| report.strategy_id.clone())
    };
    let target_strategy = if cancelled {
        previous_strategy.clone()
    } else {
        best_id.or_else(|| previous_strategy.clone())
    };
    if let Some(target) = target_strategy {
        let changed = ui.settings.read().strategy.as_deref() != Some(target.as_str());
        if changed {
            let name = ui
                .strategies
                .read()
                .iter()
                .find(|strategy| strategy.id == target)
                .map(|strategy| strategy.name.clone())
                .unwrap_or_else(|| target.clone());
            ui.settings
                .with_mut(|settings| settings.strategy = Some(target));
            persist_settings(ui);
            add_log(ui.logs, format!("Выбрана стратегия: {name}"));
        }
    }

    let best = {
        let state = tester_signal.read();
        tester::best_report(&state.reports).map(|report| {
            format!(
                "{} ({}/{})",
                report.strategy_name, report.passed, report.total
            )
        })
    };
    let message = if cancelled {
        "Тест стратегий отменён".to_string()
    } else if let Some(best) = best {
        format!("Лучшая стратегия: {best}")
    } else {
        "Тест стратегий завершён · рабочая стратегия не найдена".to_string()
    };
    add_log(ui.logs, message.clone());
    show_toast(ui.toast, ToastKind::Info, message);
}

/// Resets the auto-tester after a preparation error (suite download, IPSet
/// switch, ...) and reports it in the log and as a toast.
fn abort_test_with_error(ui: Ui, mut tester: Signal<TestState>, message: String) {
    tester.with_mut(|state| {
        state.running = false;
        state.cancel_requested = false;
        state.current_name = "Ошибка".to_string();
    });
    add_log(ui.logs, message.clone());
    show_toast(ui.toast, ToastKind::Error, message);
}

/// Brings the main window back from the tray and raises it to the foreground.
/// The tray icon stays registered so a left click can minimize the window again.
pub fn show_main_window(_tray: Option<&TrayController>) {
    let window = dioxus::desktop::window();
    window.set_minimized(false);
    window.set_visible(true);
    window.set_focus();
}

/// Startup arguments that keep the window hidden in the tray.
const HIDDEN_START_ARGS: [&str; 2] = ["--minimized", "--hidden"];

/// True when the process was started in tray-only mode (`--minimized`). The
/// window then stays hidden until the user opens it from the tray icon, so the
/// startup reveal must not show it.
pub fn starts_hidden() -> bool {
    std::env::args_os().skip(1).any(|arg| {
        arg.to_str()
            .is_some_and(|value| HIDDEN_START_ARGS.contains(&value))
    })
}

/// Hides the main window to the tray. Returns `false` when the tray icon is not
/// available, so the caller can keep the window visible instead.
pub fn hide_to_tray(tray: &TrayController) -> bool {
    if !tray.show() {
        return false;
    }
    dioxus::desktop::window().set_visible(false);
    true
}

/// Handles a left click on the tray icon: restore/focus a hidden or minimized
/// window, or hide a currently visible window back into the tray.
pub fn toggle_window(tray: &TrayController) {
    let window = dioxus::desktop::window();
    if window.is_visible() && !window.is_minimized() {
        if !hide_to_tray(tray) {
            show_main_window(Some(tray));
        }
    } else {
        show_main_window(Some(tray));
    }
}

/// Starts or stops the systemd service. Shared by the dashboard button and the
/// tray menu so both entry points behave identically. Direct `nfqws2`
/// launches are intentionally limited to the strategy auto-tester.
pub fn toggle_service(ui: Ui) {
    if *ui.service_busy.read() {
        return;
    }

    // Read the live snapshot instead of a render-time copy: the user may have
    // stopped the service from a terminal between renders.
    let live = ui.status.read().clone();
    let was_running = live.service_running;
    let service_installed = live.service_installed;
    let service_name = live.service_name.clone();

    let mut busy_signal = ui.service_busy;
    busy_signal.set(true);
    let mut ui_task = ui;

    spawn(async move {
        let result = tokio::task::spawn_blocking(move || -> anyhow::Result<String> {
            if was_running {
                service::stop_active_service()?;
                Ok(if service_name.is_empty() {
                    "Служба остановлена".to_string()
                } else {
                    format!("Служба {service_name} остановлена")
                })
            } else if service_installed {
                service::start_active_service()?;
                Ok("Служба запущена".to_string())
            } else {
                anyhow::bail!(
                    "Служба zapret2 не установлена. Установите её на вкладке «Главная»."
                );
            }
        })
        .await;

        match result {
            Ok(Ok(message)) => {
                add_log(ui_task.logs, message.clone());
                show_toast(ui_task.toast, ToastKind::Ok, message);
            }
            Ok(Err(err)) => {
                let message = format!("Не удалось запустить или остановить службу: {err}");
                add_log(ui_task.logs, message.clone());
                show_toast(ui_task.toast, ToastKind::Error, message);
            }
            Err(err) => {
                let message = format!("Фоновая задача завершилась с ошибкой: {err}");
                add_log(ui_task.logs, message.clone());
                show_toast(ui_task.toast, ToastKind::Error, message);
            }
        }
        ui_task.status.set(service::snapshot());
        busy_signal.set(false);
    });
}

/// Stops a temporary `nfqws2` (an unfinished auto-test or leftover direct
/// process), removes the tray icon and exits the process.
///
/// A running `zapret2.service` must survive the GUI exit, and with bypass
/// disabled there is nothing to clean up. In both cases no privileged helper
/// is launched, so quitting does not request a password.
pub fn quit_application(ui: Ui, tray: Option<&TrayController>) {
    let tester_running = ui.tester.read().running;
    if service::direct_cleanup_needed(tester_running) {
        if let Ok(true) = service::stop_direct() {
            let _ = service::wait_for_process_exit(Duration::from_secs(2));
        }
    }
    if let Some(tray) = tray {
        tray.remove();
    }
    std::process::exit(0);
}

#[component]
pub fn App() -> Element {
    let paths = use_signal(AppPaths::resolve);
    let initial_paths = paths.read().clone();

    let mut initial_settings = Settings::load(&initial_paths);
    initial_settings.ipset_mode = assets::ipset_mode(&initial_paths);
    initial_settings.sanitize();
    set_close_preference(initial_settings.close_to_tray);

    let settings = use_signal(move || initial_settings);
    let strategies = use_signal(move || crate::core::strategies::discover(&initial_paths));
    let status = use_signal(service::snapshot);
    let ipset = use_signal({
        let paths = paths.read().clone();
        move || assets::ipset_mode(&paths)
    });
    let fakes = use_signal({
        let paths = paths.read().clone();
        move || assets::list_fakes(&paths)
    });
    let discord_fake = use_signal({
        let paths = paths.read().clone();
        move || assets::current_fake(&paths, assets::FakeKind::Discord)
    });
    let game_fake = use_signal({
        let paths = paths.read().clone();
        move || assets::current_fake(&paths, assets::FakeKind::Game)
    });
    let toast = use_signal(|| None::<Toast>);
    let logs = use_signal(|| {
        vec![format!(
            "Zapret 2 GUI запущен · {}",
            paths.read().root.display()
        )]
    });
    let settings_dirty = use_signal(|| false);
    let diag = use_signal(Vec::new);
    let diag_busy = use_signal(|| false);
    let update_busy = use_signal(|| false);
    let hosts_busy = use_signal(|| false);
    let service_busy = use_signal(|| false);
    let tester = use_signal({
        let paths = paths.read().clone();
        move || TestState::from_last_run(&paths)
    });
    let tester_start_trigger = use_signal(|| None::<TestRequest>);
    let tab = use_signal(|| Tab::Dashboard);
    let sync_marker = use_signal(String::new);
    let mut close_prompt = use_signal(|| false);
    let mut close_remember = use_signal(|| false);

    // The tray uses the native StatusNotifierItem protocol via D-Bus (ksni),
    // which KDE Plasma 6 on Wayland supports directly. It stays registered
    // while the app runs so left-click can toggle the window between visible
    // and hidden-to-tray.
    let (tray_tx, tray_rx) = use_hook(|| {
        let (sender, receiver) = std::sync::mpsc::channel::<TrayAction>();
        (sender, Rc::new(receiver))
    });
    let tray = use_hook({
        let tray_tx = tray_tx.clone();
        move || {
            let tray = TrayController::new(tray_tx);
            tray.show();
            tray
        }
    });

    let mut ui = Ui {
        paths,
        tab,
        settings,
        strategies,
        status,
        ipset,
        fakes,
        discord_fake,
        game_fake,
        toast,
        logs,
        settings_dirty,
        diag,
        diag_busy,
        update_busy,
        hosts_busy,
        service_busy,
        tester,
        tester_start_trigger,
    };

    // First-launch bootstrap: download nfqws2 and Flowseal resources into the
    // cache root when they are missing, then reload the strategy list.
    let mut bootstrap_strategies = ui.strategies;
    let mut bootstrap_settings = ui.settings;
    let mut bootstrap_ipset = ui.ipset;
    let had_strategies = !ui.strategies.read().is_empty();
    use_future(move || async move {
        let paths = ui.paths.read().clone();
        add_log(ui.logs, "Проверка ресурсов zapret 2 / Flowseal…");
        let client = match reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .user_agent("zapret2-gui/0.1")
            .build()
        {
            Ok(client) => client,
            Err(err) => {
                add_log(ui.logs, format!("Не удалось создать HTTP-клиент: {err}"));
                return;
            }
        };
        match crate::core::assets::bootstrap(&client, &paths).await {
            Ok(messages) => {
                let changed = !messages.is_empty();
                for message in messages {
                    add_log(ui.logs, message);
                }
                if changed || !had_strategies {
                    let discovered = crate::core::strategies::discover(&paths);
                    bootstrap_strategies.set(discovered);
                    if !ui.settings_dirty.read().to_owned() {
                        let mut loaded = Settings::load(&paths);
                        loaded.ipset_mode = crate::core::assets::ipset_mode(&paths);
                        loaded.sanitize();
                        bootstrap_settings.set(loaded);
                    }
                    bootstrap_ipset.set(crate::core::assets::ipset_mode(&paths));
                }
            }
            Err(err) => {
                add_log(
                    ui.logs,
                    format!("Не удалось автоматически загрузить ресурсы: {err}"),
                );
            }
        }
    });

    // Status polling. Every probe (systemctl, /proc scan, installed unit and
    // command-line parsing) runs on a blocking worker so the tao/WebKitGTK
    // event loop keeps processing window events while the window is dragged.
    let tray_for_status = tray.clone();
    use_future(move || {
        let tray = tray_for_status.clone();
        async move {
            let mut status = ui.status;
            let mut ipset = ui.ipset;
            let mut sync_marker = sync_marker;
            loop {
                let paths = ui.paths.read().clone();
                let strategies = ui.strategies.read().clone();
                // The auto-tester launches a temporary `nfqws2` for every
                // strategy in turn. While it runs (and for a probe that started
                // before it finished) the detected command line describes the
                // test process, not the user's service, so it must not be
                // written into `settings` or logged.
                let test_running = ui.tester.read().running;
                let probe = tokio::task::spawn_blocking(move || {
                    let snapshot = service::snapshot();
                    let detected =
                        service::detect_active(&paths, &strategies, snapshot.process_running);
                    // The GUI's own IPSet fallback is a disk read as well; keep
                    // it off the UI thread too.
                    let fallback_ipset = assets::ipset_mode(&paths);
                    (snapshot, detected, fallback_ipset)
                })
                .await;

                if let Ok((snapshot, detected, fallback_ipset)) = probe {
                    let process_running = snapshot.process_running;
                    tray.set_running(snapshot.any_running());
                    status.set(snapshot);

                    // Pause the service → UI synchronization for the whole test
                    // run instead of following the temporary process. The final
                    // strategy is applied by the tester itself.
                    if !test_running && !ui.tester.read().running {
                        match detected {
                            Some(detected) => {
                                let signature = detected.signature();
                                if sync_marker.read().as_str() != signature.as_str() {
                                    let detected_ipset = detected.ipset_mode;
                                    let label = detected.label();
                                    ui.settings.with_mut(|settings| {
                                        detected.apply_to(settings);
                                        settings.sanitize();
                                    });
                                    if let Some(mode) = detected_ipset {
                                        ipset.set(mode);
                                    }
                                    persist_settings(ui);
                                    sync_marker.set(signature);
                                    add_log(
                                        ui.logs,
                                        format!("Состояние синхронизировано со службой: {label}"),
                                    );
                                }
                            }
                            None => {
                                sync_marker.set(String::new());
                                if !process_running {
                                    ipset.set(fallback_ipset);
                                }
                            }
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    });

    // The auto-tester runs here, on the root component task, and not inside
    // `TestsView`: Dioxus cancels tasks spawned by a component when it
    // unmounts, so a run started in the Tests tab froze after switching to
    // another tab. The Tests tab only sets `tester_start_trigger`; this loop
    // consumes it and keeps the test alive across tab switches. "Отмена" still
    // works through `TestState::cancel_requested`.
    use_future(move || async move {
        let mut trigger = ui.tester_start_trigger;
        loop {
            let request = *trigger.read();
            if let Some(request) = request {
                trigger.set(None);
                run_strategy_test(ui, request).await;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    });

    // Toast auto-dismiss. This runs on the root component, which is never
    // unmounted, so every toast is guaranteed to disappear after
    // `TOAST_LIFETIME` even when the tab that showed it is closed. Tracking the
    // id restarts the deadline whenever a newer toast replaces the current one.
    use_future(move || {
        let mut toast = ui.toast;
        async move {
            let mut active: Option<(u64, Instant)> = None;
            loop {
                let current_id = toast.read().as_ref().map(|item| item.id);
                match current_id {
                    Some(id) if active.is_some_and(|(shown_id, _)| shown_id == id) => {
                        let (_, shown_at) = active.expect("checked above");
                        if shown_at.elapsed() >= TOAST_LIFETIME {
                            toast.set(None);
                            active = None;
                        }
                    }
                    Some(id) => active = Some((id, Instant::now())),
                    None => active = None,
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    });

    // Deliver tray menu clicks and icon clicks to the UI thread.
    let tray_for_actions = tray.clone();
    let tray_for_close = tray.clone();
    let tray_for_hide = tray.clone();
    let tray_for_quit = tray.clone();
    use_future(move || {
        let receiver = tray_rx.clone();
        let tray = tray_for_actions.clone();
        async move {
            loop {
                if crate::single_instance::take_activation() {
                    show_main_window(Some(&tray));
                }
                while let Ok(action) = receiver.try_recv() {
                    match action {
                        TrayAction::Open => show_main_window(Some(&tray)),
                        TrayAction::ToggleWindow => toggle_window(&tray),
                        TrayAction::ToggleService => toggle_service(ui),
                        TrayAction::Quit => quit_application(ui, Some(&tray)),
                    }
                }
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
        }
    });

    // The tao close handler only records the intent: Dioxus hides the window on
    // `CloseRequested` before any component can react. This loop restores it and
    // shows the in-app dialog, or quits directly when the user asked to remember
    // "close program".
    use_future(move || {
        let tray = tray_for_close.clone();
        async move {
            loop {
                match take_close_request() {
                    Some(CloseRequest::Prompt) => {
                        close_remember.set(false);
                        close_prompt.set(true);
                        show_main_window(Some(&tray));
                    }
                    Some(CloseRequest::Tray) => {
                        if !hide_to_tray(&tray) {
                            show_main_window(Some(&tray));
                            show_toast(
                                ui.toast,
                                ToastKind::Error,
                                "Не удалось создать значок в системном трее",
                            );
                        }
                    }
                    Some(CloseRequest::Quit) => quit_application(ui, Some(&tray)),
                    None => {}
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    });

    let active_tab = *ui.tab.read();
    let toast_value = ui.toast.read().clone();
    let mut toast_for_dismiss = ui.toast;
    let mut settings_for_close = ui.settings;
    let ui_for_close = ui;
    let close_prompt_now = *close_prompt.read();
    let close_remember_now = *close_remember.read();

    rsx! {
        style { dangerous_inner_html: CSS }
        div { class: "app-shell",
            TitleBar {}
            div { class: "app",
                Sidebar { ui, active: active_tab }
                main { class: "main",
                    if active_tab == Tab::Dashboard {
                        DashboardView { ui }
                    } else if active_tab == Tab::Settings {
                        SettingsView { ui }
                    } else {
                        TestsView { ui }
                    }
                }
            }
        }
        if let Some(current_toast) = toast_value {
            ToastView {
                toast: current_toast,
                on_dismiss: move |_| toast_for_dismiss.set(None),
            }
        }
        if close_prompt_now {
            div { class: "modal-overlay",
                div { class: "modal",
                    div { class: "modal-head",
                        h3 { "Закрыть Zapret 2 GUI?" }
                        p { class: "modal-text", "Свернуть окно в системный трей или завершить программу?" }
                    }
                    label { class: "check modal-check",
                        input {
                            r#type: "checkbox",
                            checked: close_remember_now,
                            onchange: move |evt| close_remember.set(evt.checked()),
                        }
                        span { "Запомнить выбор" }
                    }
                    div { class: "modal-actions",
                        button {
                            class: "btn ghost",
                            onclick: move |_| close_prompt.set(false),
                            "Отмена"
                        }
                        button {
                            class: "btn",
                            onclick: move |_| {
                                let remember = *close_remember.read();
                                settings_for_close.with_mut(|settings| {
                                    settings.close_to_tray = if remember { Some(true) } else { None };
                                });
                                set_close_preference(if remember { Some(true) } else { None });
                                persist_settings(ui_for_close);
                                close_prompt.set(false);
                                if !hide_to_tray(&tray_for_hide) {
                                    show_toast(
                                        ui_for_close.toast,
                                        ToastKind::Error,
                                        "Не удалось создать значок в системном трее",
                                    );
                                }
                            },
                            "Свернуть в трей"
                        }
                        button {
                            class: "btn danger",
                            onclick: move |_| {
                                let remember = *close_remember.read();
                                settings_for_close.with_mut(|settings| {
                                    settings.close_to_tray = if remember { Some(false) } else { None };
                                });
                                set_close_preference(if remember { Some(false) } else { None });
                                persist_settings(ui_for_close);
                                close_prompt.set(false);
                                quit_application(ui_for_close, Some(&tray_for_quit));
                            },
                            "Закрыть программу"
                        }
                    }
                }
            }
        }
    }
}
