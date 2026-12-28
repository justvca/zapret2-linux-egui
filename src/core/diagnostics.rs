use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use super::privileged::{self, PrivilegedOp};
use super::service::{self, run_hidden};
use super::settings;
use super::AppPaths;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Ok,
    Warn,
    Error,
    Info,
}

impl CheckStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ok => "ОК",
            Self::Warn => "ВНИМАНИЕ",
            Self::Error => "ОШИБКА",
            Self::Info => "ИНФО",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagItem {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

impl DiagItem {
    fn new(name: impl Into<String>, status: CheckStatus, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status,
            detail: detail.into(),
        }
    }
}

fn output_text(output: &std::process::Output) -> String {
    let mut text = String::from_utf8_lossy(&output.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    text
}

pub fn run(paths: &AppPaths) -> Vec<DiagItem> {
    let mut items = Vec::new();

    // nftables availability
    match run_hidden("nft", &["--version"]) {
        Ok(output) if output.status.success() => items.push(DiagItem::new(
            "nftables",
            CheckStatus::Ok,
            output_text(&output).trim().to_string(),
        )),
        Ok(output) => items.push(DiagItem::new(
            "nftables",
            CheckStatus::Error,
            format!("nft завершился с ошибкой: {}", output_text(&output).trim()),
        )),
        Err(err) => items.push(DiagItem::new(
            "nftables",
            CheckStatus::Error,
            format!("nft не найден: {err}"),
        )),
    }

    // TCP timestamps
    let timestamps = tcp_timestamps();
    items.push(DiagItem::new(
        "Метки времени TCP",
        if timestamps {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        if timestamps {
            "Метки времени TCP включены"
        } else {
            "Метки времени TCP отключены. Нажмите «Исправить», чтобы включить их."
        },
    ));

    // System proxy
    match system_proxy() {
        Some(server) => items.push(DiagItem::new(
            "Системный прокси",
            CheckStatus::Warn,
            format!(
                "Системный прокси включён: {server}. Отключите его, если не используете прокси."
            ),
        )),
        None => items.push(DiagItem::new(
            "Системный прокси",
            CheckStatus::Ok,
            "Системный прокси не включён",
        )),
    }

    // Conflicting bypass units/processes
    let conflicts = installed_conflicts();
    if conflicts.is_empty() {
        items.push(DiagItem::new(
            "Конфликтующие службы",
            CheckStatus::Ok,
            "Конфликтующие службы и процессы не найдены",
        ));
    } else {
        items.push(DiagItem::new(
            "Конфликтующие службы",
            CheckStatus::Error,
            format!("Найдены: {}", conflicts.join(", ")),
        ));
    }

    // Adguard
    if process_running(&["AdguardSvc.exe", "AdGuardHome", "AdguardHome"]) {
        items.push(DiagItem::new(
            "Adguard",
            CheckStatus::Error,
            "AdGuard запущен и может нарушать работу голосового чата Discord.",
        ));
    } else {
        items.push(DiagItem::new(
            "Adguard",
            CheckStatus::Ok,
            "Процесс AdGuard не найден",
        ));
    }

    // Service / process snapshot.
    let status = service::snapshot();

    // Standalone nfqws2 processes outside the systemd unit.
    let stray: Vec<&str> = ["nfqws", "nfqws2"]
        .into_iter()
        .filter(|name| process_running(&[name]))
        .collect();
    let engine_item = if stray.is_empty() {
        DiagItem::new("Движок DPI", CheckStatus::Ok, "Процесс nfqws2 не запущен")
    } else if status.service_running {
        DiagItem::new(
            "Движок DPI",
            CheckStatus::Ok,
            format!(
                "Процесс {} запущен службой {}",
                stray.join(", "),
                if status.service_name.is_empty() {
                    service::SERVICE_NAME
                } else {
                    status.service_name.as_str()
                }
            ),
        )
    } else {
        DiagItem::new(
            "Движок DPI",
            CheckStatus::Warn,
            format!("Найден процесс {} вне службы zapret2", stray.join(", ")),
        )
    };
    items.push(engine_item);

    // IPSet state
    let mode = settings::read_ipset_mode(paths);
    items.push(DiagItem::new(
        "Фильтр IPSet",
        CheckStatus::Info,
        format!("Текущий режим: {}", mode.label()),
    ));

    let service_label = if status.service_name.is_empty() {
        "Служба zapret2".to_string()
    } else {
        format!("Служба {}", status.service_name)
    };
    items.push(DiagItem::new(
        service_label,
        if status.service_running {
            CheckStatus::Ok
        } else if status.service_installed {
            CheckStatus::Warn
        } else {
            CheckStatus::Info
        },
        if status.service_running {
            "Установлена и работает"
        } else if status.service_installed {
            "Установлена, но остановлена"
        } else {
            "Не установлена"
        },
    ));

    items
}

pub fn tcp_timestamps() -> bool {
    let Ok(output) = run_hidden("sysctl", &["-n", "net.ipv4.tcp_timestamps"]) else {
        return false;
    };
    output.status.success() && output_text(&output).trim() == "1"
}

pub fn enable_tcp_timestamps() -> Result<String, String> {
    privileged::invoke(PrivilegedOp::EnableTcpTimestamps)
        .map(|output| {
            output
                .message
                .unwrap_or_else(|| "Метки времени TCP включены".to_string())
        })
        .map_err(|err| format!("{err:#}"))
}

fn system_proxy() -> Option<String> {
    let mut found = None;
    for key in [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
    ] {
        if let Ok(value) = std::env::var(key) {
            if !value.trim().is_empty() {
                found = Some(format!("{key}={value}"));
                break;
            }
        }
    }
    if found.is_some() {
        return found;
    }
    // GNOME/KDE gsettings fallback (read-only probe; missing tool is normal).
    if let Ok(output) = run_hidden("gsettings", &["get", "org.gnome.system.proxy", "mode"]) {
        if output.status.success() {
            let mode = output_text(&output).trim().trim_matches('\'').to_string();
            if !mode.is_empty() && mode != "none" {
                return Some(format!("gsettings mode={mode}"));
            }
        }
    }
    None
}

pub const KNOWN_CONFLICTS: [&str; 4] =
    ["goodbyedpi", "discordfix_zapret", "zapret1", "zapret-rust"];

fn unit_installed(name: &str) -> bool {
    [
        format!("/etc/systemd/system/{name}.service"),
        format!("/usr/lib/systemd/system/{name}.service"),
    ]
    .iter()
    .any(|path| std::path::Path::new(path).is_file())
}

pub fn installed_conflicts() -> Vec<String> {
    let mut found = Vec::new();
    for name in KNOWN_CONFLICTS {
        if unit_installed(name) || process_running(&[name]) {
            found.push(name.to_string());
        }
    }
    // A `zapret` unit is a conflict only when it is not our legacy alias.
    if unit_installed("zapret") && service::snapshot().service_name != "zapret" {
        found.push("zapret".to_string());
    }
    found
}

pub fn running_conflicts() -> Vec<String> {
    let mut found = Vec::new();
    for name in KNOWN_CONFLICTS {
        let active = run_hidden("systemctl", &["is-active", "--quiet", name])
            .map(|output| output.status.success())
            .unwrap_or(false);
        if active || process_running(&[name]) {
            found.push(name.to_string());
        }
    }
    found
}

pub fn stop_conflicting_services() -> Vec<String> {
    let names = running_conflicts();
    if names.is_empty() {
        return vec!["Запущенных конфликтующих служб не найдено".to_string()];
    }
    match privileged::invoke(PrivilegedOp::StopConflicts { names }) {
        Ok(output) => {
            if output.lines.is_empty() {
                vec!["Запущенных конфликтующих служб не найдено".to_string()]
            } else {
                output.lines
            }
        }
        Err(err) => vec![format!("не удалось остановить конфликты: {err:#}")],
    }
}

/// Root-side implementation of [`stop_conflicting_services`] used inside the
/// single `--service-op` helper process.
pub(crate) fn stop_conflict_names(names: &[String]) -> Vec<String> {
    let mut log = Vec::new();
    for name in names {
        let mut stopped = false;
        if unit_installed(name) {
            match run_hidden("systemctl", &["stop", name]) {
                Ok(output) if output.status.success() => {
                    log.push(format!("служба {name} остановлена"));
                    stopped = true;
                }
                Ok(output) => log.push(format!(
                    "не удалось остановить службу {name}: {}",
                    output_text(&output).trim()
                )),
                Err(err) => log.push(format!("не удалось остановить службу {name}: {err}")),
            }
        }
        if !stopped && process_running(&[name.as_str()]) {
            match kill_process_root(name) {
                Ok(()) => log.push(format!("процесс {name} остановлен")),
                Err(err) => log.push(format!("не удалось остановить процесс {name}: {err}")),
            }
        }
    }
    log
}

fn proc_names() -> Vec<String> {
    let mut names = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return names;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !pid.chars().all(|ch| ch.is_ascii_digit()) {
            continue;
        }
        if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
            let comm = comm.trim();
            if !comm.is_empty() {
                names.push(comm.to_string());
            }
        }
        if let Ok(raw) = std::fs::read(entry.path().join("cmdline")) {
            if let Some(argv0) = raw.split(|byte| *byte == 0).next() {
                let argv0 = String::from_utf8_lossy(argv0);
                if let Some(base) = std::path::Path::new(argv0.as_ref())
                    .file_name()
                    .and_then(|name| name.to_str())
                {
                    if !base.is_empty() {
                        names.push(base.to_string());
                    }
                }
            }
        }
    }
    names
}

fn process_running(names: &[&str]) -> bool {
    let running = proc_names();
    running.iter().any(|actual| {
        names.iter().any(|name| {
            if actual.eq_ignore_ascii_case(name) {
                return true;
            }
            // `/proc/<pid>/comm` is truncated to 15 bytes on Linux, so a long
            // executable name only matches through its truncated thread name.
            let comm_truncated = actual.len() == 15
                && name.len() > 15
                && name
                    .as_bytes()
                    .get(..15)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(actual.as_bytes()));
            comm_truncated
        })
    })
}

fn kill_process_root(name: &str) -> Result<(), String> {
    let output = run_hidden("pkill", &["-x", name]).map_err(|err| err.to_string())?;
    if output.status.success() || !process_running(&[name]) {
        Ok(())
    } else {
        Err(output_text(&output).trim().to_string())
    }
}

fn config_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return Some(PathBuf::from(xdg));
        }
    }
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config"))
}

/// Clears the Chromium caches used by all Discord branches, closing Discord
/// first (mirrors the official service.bat diagnostics).
pub fn clear_discord_cache() -> Vec<String> {
    let mut log = Vec::new();
    let Some(config) = config_dir() else {
        return vec!["Не удалось определить каталог конфигурации пользователя".to_string()];
    };

    let branches = [
        ("discord", "Discord", "Discord"),
        ("discordptb", "DiscordPTB", "Discord PTB"),
        ("discordcanary", "DiscordCanary", "Discord Canary"),
        (
            "discorddevelopment",
            "DiscordDevelopment",
            "Discord Development",
        ),
    ];

    let mut found = false;
    for (folder, process, label) in branches {
        let dir = config.join(folder);
        if !dir.is_dir() {
            continue;
        }
        found = true;
        if process_running(&[process]) {
            let _ = Command::new("pkill")
                .args(["-x", process])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            std::thread::sleep(Duration::from_millis(300));
            log.push(format!("{label}: процесс закрыт"));
        }

        for cache in ["Cache", "Code Cache", "GPUCache"] {
            let cache_dir = dir.join(cache);
            if cache_dir.is_dir() {
                match std::fs::remove_dir_all(&cache_dir) {
                    Ok(()) => log.push(format!("{label}: удалена папка {}", cache_dir.display())),
                    Err(err) => log.push(format!(
                        "{label}: не удалось удалить {} ({err})",
                        cache_dir.display()
                    )),
                }
            }
        }
    }

    if !found {
        log.push("Установки Discord не найдены".to_string());
    }
    log
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_status_labels() {
        assert_eq!(CheckStatus::Ok.label(), "ОК");
        assert_eq!(CheckStatus::Error.label(), "ОШИБКА");
    }

    #[test]
    fn detects_current_process_by_comm() {
        let own = std::fs::read_to_string("/proc/self/comm").unwrap();
        let own = own.trim();
        assert!(process_running(&[own]));
    }
}
