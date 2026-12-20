//! System integration for Linux: systemd unit, nftables setup, process
//! discovery and privileged execution through `pkexec`.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use super::assets;
use super::elevate;
use super::iptables;
use super::nftables;
use super::privileged::{self, PrivilegedOp, ServiceUnitSpec};
use super::settings::{self, FirewallBackend, GameFilterMode, IpsetMode, Settings, YoutubeWsMode};
use super::strategies::Strategy;
use super::AppPaths;

/// Name of the systemd unit created by this GUI.
pub const SERVICE_NAME: &str = "zapret2";
/// Unit name used by the Flowseal Linux wrapper / older builds. Only kept for
/// detection and cleanup during migration.
pub const LEGACY_SERVICE_NAME: &str = "zapret";
pub const UNIT_DIR: &str = "/etc/systemd/system";
/// Directory with Polkit rules installed system-wide.
pub const POLKIT_RULES_DIR: &str = "/etc/polkit-1/rules.d";
/// Polkit rule that allows passwordless pkexec for this GUI executable.
pub const POLKIT_RULE_PATH: &str = "/etc/polkit-1/rules.d/50-zapret2-gui.rules";

/// How long a freshly started `nfqws2` must survive before it is treated as
/// healthy.
const STARTUP_GRACE: Duration = Duration::from_millis(1200);
/// Maximum time to wait for `pkexec` authentication and the nfqws2 process
/// to appear in `/proc`.
const AUTH_TIMEOUT: Duration = Duration::from_secs(90);

/// State of the systemd service and the nfqws2 process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatusSnapshot {
    pub elevated: bool,
    pub service_installed: bool,
    pub service_running: bool,
    pub process_running: bool,
    pub service_detail: String,
    /// Name of the service the snapshot refers to (`zapret2`, `zapret` or empty).
    pub service_name: String,
}

impl StatusSnapshot {
    pub fn any_running(&self) -> bool {
        self.service_running || self.process_running
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceState {
    pub installed: bool,
    pub running: bool,
    pub detail: String,
}

/// True when the current process already runs as root. Ordinary users perform
/// privileged operations through `pkexec` instead of relaunching the GUI.
pub fn is_elevated() -> bool {
    elevate::is_root()
}

pub fn run_hidden(program: &str, args: &[&str]) -> Result<Output> {
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| format!("не удалось запустить {program}"))
}

fn output_text(output: &Output) -> String {
    let mut text = String::from_utf8_lossy(&output.stdout).to_string();
    let err = String::from_utf8_lossy(&output.stderr);
    if !err.trim().is_empty() {
        if !text.trim().is_empty() {
            text.push('\n');
        }
        text.push_str(&err);
    }
    text
}

fn unit_path(name: &str) -> PathBuf {
    Path::new(UNIT_DIR).join(format!("{name}.service"))
}

fn systemctl_quiet(args: &[&str]) -> bool {
    run_hidden("systemctl", args)
        .map(|output| output.status.success())
        .unwrap_or(false)
}

pub fn service_state() -> ServiceState {
    service_state_named(SERVICE_NAME)
}

fn service_state_named(name: &str) -> ServiceState {
    let path = unit_path(name);
    let installed = path.is_file();
    if !installed {
        return ServiceState {
            installed: false,
            running: false,
            detail: format!("Служба {name} не установлена"),
        };
    }

    let running = systemctl_quiet(&["is-active", "--quiet", name]);
    let active = run_hidden("systemctl", &["is-active", name])
        .map(|output| output_text(&output).trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    ServiceState {
        installed: true,
        running,
        detail: format!("Служба {name}: {active}"),
    }
}

/// Returns true when either the GUI unit or the legacy unit is running.
pub fn any_service_running() -> bool {
    service_state_named(SERVICE_NAME).running || service_state_named(LEGACY_SERVICE_NAME).running
}

/// Name of the service the GUI should start/stop, preferring the GUI unit.
pub fn active_service_name() -> Option<&'static str> {
    let own = service_state_named(SERVICE_NAME);
    let legacy = service_state_named(LEGACY_SERVICE_NAME);
    if own.running {
        Some(SERVICE_NAME)
    } else if legacy.running {
        Some(LEGACY_SERVICE_NAME)
    } else if own.installed {
        Some(SERVICE_NAME)
    } else if legacy.installed {
        Some(LEGACY_SERVICE_NAME)
    } else {
        None
    }
}

pub fn stop_active_service() -> Result<()> {
    match active_service_name() {
        Some(LEGACY_SERVICE_NAME) => stop_service_named(LEGACY_SERVICE_NAME),
        _ => stop_service(),
    }
}

pub fn start_active_service() -> Result<()> {
    match active_service_name() {
        Some(LEGACY_SERVICE_NAME) => start_service_named(LEGACY_SERVICE_NAME),
        _ => start_service(),
    }
}

/// Finds the first process whose comm or argv[0] basename equals one of the
/// given names by scanning `/proc`.
fn find_process_pid(names: &[&str]) -> Option<u32> {
    let entries = std::fs::read_dir("/proc").ok()?;
    let own_pid = std::process::id();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(text) = file_name.to_str() else {
            continue;
        };
        let Ok(pid) = text.parse::<u32>() else {
            continue;
        };
        if pid == own_pid {
            continue;
        }

        let mut matched = false;
        if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
            let comm = comm.trim();
            matched = names.iter().any(|name| comm == *name);
        }
        if !matched {
            if let Ok(raw) = std::fs::read(entry.path().join("cmdline")) {
                if let Some(argv0) = raw.split(|byte| *byte == 0).next() {
                    let argv0 = String::from_utf8_lossy(argv0);
                    let base = Path::new(argv0.as_ref())
                        .file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or(argv0.as_ref());
                    matched = names.iter().any(|name| base == *name);
                }
            }
        }
        if matched {
            return Some(pid);
        }
    }
    None
}

pub fn nfqws_pid() -> Option<u32> {
    find_process_pid(&["nfqws2"])
}

fn any_nfqws_process_running() -> bool {
    find_process_pid(&["nfqws", "nfqws2"]).is_some()
}

pub fn nfqws_running() -> bool {
    nfqws_pid().is_some()
}

/// Best-effort cleanup of both firewall backends. Every helper is idempotent,
/// so clearing a backend that was not active is harmless.
fn clear_firewalls() {
    let _ = nftables::clear_firewall();
    let _ = iptables::clear_firewall();
}

/// True when quitting the GUI has to stop a temporary `nfqws2`/firewall.
///
/// A service-owned process is left running, and when bypass is disabled there
/// is nothing to clean up at all: in both cases quitting must not spawn
/// `pkexec` or ask for a password.
pub fn direct_cleanup_needed(tester_running: bool) -> bool {
    cleanup_needed(tester_running, nfqws_running(), any_service_running())
}

fn cleanup_needed(tester_running: bool, nfqws_running: bool, service_running: bool) -> bool {
    tester_running || (nfqws_running && !service_running)
}

fn process_args(pid: u32) -> Option<Vec<String>> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let args: Vec<String> = raw
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).to_string())
        .collect();
    if args.is_empty() {
        None
    } else {
        Some(args)
    }
}

/// Configuration discovered in an already installed unit or a running
/// `nfqws2` process. Every field is optional so a failed probe never
/// overwrites a value the user set manually in the GUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedService {
    pub service_name: String,
    pub service_installed: bool,
    pub service_running: bool,
    pub strategy_id: Option<String>,
    pub youtube_ws: Option<YoutubeWsMode>,
    pub game_filter: Option<GameFilterMode>,
    pub game_filter_tcp: Option<String>,
    pub game_filter_udp: Option<String>,
    pub ipset_mode: Option<IpsetMode>,
}

impl DetectedService {
    pub fn signature(&self) -> String {
        format!(
            "{}|{}|{:?}|{:?}|{}|{}|{:?}",
            self.service_name,
            self.strategy_id.as_deref().unwrap_or(""),
            self.youtube_ws,
            self.game_filter,
            self.game_filter_tcp.as_deref().unwrap_or(""),
            self.game_filter_udp.as_deref().unwrap_or(""),
            self.ipset_mode,
        )
    }

    pub fn apply_to(&self, settings: &mut Settings) {
        if let Some(id) = &self.strategy_id {
            settings.strategy = Some(id.clone());
        }
        if let Some(mode) = self.youtube_ws {
            settings.youtube_ws = mode;
        }
        if let Some(mode) = self.game_filter {
            settings.game_filter = mode;
        }
        if let Some(ports) = &self.game_filter_tcp {
            if settings::is_valid_ports(ports) {
                settings.game_filter_tcp = ports.clone();
            }
        }
        if let Some(ports) = &self.game_filter_udp {
            if settings::is_valid_ports(ports) {
                settings.game_filter_udp = ports.clone();
            }
        }
        if let Some(mode) = self.ipset_mode {
            settings.ipset_mode = mode;
        }
    }

    pub fn label(&self) -> String {
        let strategy = self
            .strategy_id
            .as_deref()
            .unwrap_or("стратегия не определена");
        if self.service_installed {
            format!("{} · {strategy}", self.service_name)
        } else if self.service_running {
            format!("процесс nfqws2 · {strategy}")
        } else {
            format!("nfqws2 · {strategy}")
        }
    }
}

/// Parsed `ExecStart=` line of a unit file.
#[derive(Clone)]
struct UnitService {
    name: &'static str,
    exe: Option<PathBuf>,
    args: Vec<String>,
    installed: bool,
    running: bool,
}

fn read_exec_start(unit: &Path) -> Option<String> {
    let text = std::fs::read_to_string(unit).ok()?;
    let mut lines = text.lines().peekable();
    let mut exec_start = None;
    while let Some(line) = lines.next() {
        if let Some(value) = line.strip_prefix("ExecStart=") {
            let mut joined = value.to_string();
            // systemd allows backslash line continuations.
            while joined.ends_with('\\') {
                joined.pop();
                if let Some(next) = lines.next() {
                    joined.push_str(next.trim_start());
                } else {
                    break;
                }
            }
            exec_start = Some(joined.trim().to_string());
            break;
        }
    }
    exec_start
}

fn unit_service(name: &'static str) -> Option<UnitService> {
    let path = unit_path(name);
    if !path.is_file() {
        return None;
    }
    let (exe, args) = match read_exec_start(&path) {
        Some(line) if !line.is_empty() => {
            let tokens = split_systemd_args(&line);
            let exe = tokens.first().map(PathBuf::from);
            (exe, tokens.into_iter().skip(1).collect())
        }
        _ => (None, Vec::new()),
    };
    let running = systemctl_quiet(&["is-active", "--quiet", name]);
    Some(UnitService {
        name,
        exe,
        args,
        installed: true,
        running,
    })
}

pub fn detect_active(
    paths: &AppPaths,
    strategies_list: &[Strategy],
    process_running: bool,
) -> Option<DetectedService> {
    let own = unit_service(SERVICE_NAME).filter(|service| {
        service
            .exe
            .as_deref()
            .and_then(|exe| root_from_exe(Some(exe)))
            .is_some_and(|root| same_installation_root(&root, &paths.root))
    });
    let legacy = unit_service(LEGACY_SERVICE_NAME).filter(|service| {
        service
            .exe
            .as_deref()
            .and_then(|exe| root_from_exe(Some(exe)))
            .is_some_and(|root| same_installation_root(&root, &paths.root))
    });

    let running = if own.as_ref().is_some_and(|service| service.running) {
        own.clone()
    } else if legacy.as_ref().is_some_and(|service| service.running) {
        legacy.clone()
    } else {
        None
    };

    if let Some(service) = running {
        return Some(detect_from_unit(service, strategies_list, paths));
    }

    if process_running {
        if let Some(pid) = nfqws_pid() {
            if let Some(args) = process_args(pid) {
                let exe = args.first().map(PathBuf::from);
                let args = args.into_iter().skip(1).collect::<Vec<_>>();
                let root = root_from_exe(exe.as_deref()).unwrap_or_else(|| paths.root.clone());
                if same_installation_root(&root, &paths.root) {
                    return Some(detect_from_args(
                        "nfqws2",
                        false,
                        true,
                        None,
                        &args,
                        Some(&root),
                        strategies_list,
                        paths,
                    ));
                }
            }
        }
    }

    let installed = own.or(legacy);
    installed.map(|service| detect_from_unit(service, strategies_list, paths))
}

fn detect_from_unit(
    service: UnitService,
    strategies_list: &[Strategy],
    paths: &AppPaths,
) -> DetectedService {
    let root = service
        .exe
        .as_deref()
        .and_then(|exe| root_from_exe(Some(exe)))
        .unwrap_or_else(|| paths.root.clone());
    let strategy_value = read_installed_strategy(&root);
    detect_from_args(
        service.name,
        service.installed,
        service.running,
        strategy_value,
        &service.args,
        Some(&root),
        strategies_list,
        paths,
    )
}

#[allow(clippy::too_many_arguments)]
fn detect_from_args(
    service_name: &str,
    installed: bool,
    running: bool,
    strategy_value: Option<String>,
    args: &[String],
    root: Option<&Path>,
    strategies_list: &[Strategy],
    paths: &AppPaths,
) -> DetectedService {
    let (youtube_ws, game_filter, game_filter_tcp, game_filter_udp) = parse_runtime_args(args);
    let ipset_mode = root.and_then(ipset_mode_for_root);

    let strategy_id = strategy_value
        .as_deref()
        .and_then(|value| resolve_strategy_id(value, strategies_list))
        .or_else(|| {
            match_strategy(
                args,
                root.unwrap_or(&paths.root),
                strategies_list,
                youtube_ws,
                game_filter,
                game_filter_tcp.as_deref(),
                game_filter_udp.as_deref(),
            )
        });

    DetectedService {
        service_name: service_name.to_string(),
        service_installed: installed,
        service_running: running,
        strategy_id,
        youtube_ws,
        game_filter,
        game_filter_tcp,
        game_filter_udp,
        ipset_mode,
    }
}

fn resolve_strategy_id(value: &str, strategies_list: &[Strategy]) -> Option<String> {
    let value = value.trim();
    let value = value
        .strip_suffix(".bat")
        .or_else(|| value.strip_suffix(".BAT"))
        .unwrap_or(value);
    strategies_list
        .iter()
        .find(|strategy| {
            strategy.id.eq_ignore_ascii_case(value) || strategy.name.eq_ignore_ascii_case(value)
        })
        .map(|strategy| strategy.id.clone())
}

fn root_from_exe(exe: Option<&Path>) -> Option<PathBuf> {
    let bin = exe?.parent()?;
    bin.parent().map(Path::to_path_buf)
}

fn same_installation_root(left: &Path, right: &Path) -> bool {
    fn normalize(path: &Path) -> String {
        let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let mut text = resolved.display().to_string();
        while text.len() > 1 && text.ends_with('/') {
            text.pop();
        }
        text
    }

    normalize(left) == normalize(right)
}

fn ipset_mode_for_root(root: &Path) -> Option<IpsetMode> {
    let text = std::fs::read_to_string(root.join("lists").join("ipset-all.txt")).ok()?;
    Some(settings::parse_ipset_mode(&text))
}

fn parse_runtime_args(
    args: &[String],
) -> (
    Option<YoutubeWsMode>,
    Option<GameFilterMode>,
    Option<String>,
    Option<String>,
) {
    if args.is_empty() {
        return (None, None, None, None);
    }

    let youtube_ws = parse_youtube_ws_mode(args);

    let (tcp_filter, udp_filter) = game_filter_filters(args);

    let tcp_enabled = tcp_filter
        .as_deref()
        .is_some_and(|value| value.trim() != "12");
    let udp_enabled = udp_filter
        .as_deref()
        .is_some_and(|value| value.trim() != "12");
    let game_filter = match (tcp_enabled, udp_enabled) {
        (false, false) => Some(GameFilterMode::Disabled),
        (true, true) => Some(GameFilterMode::TcpUdp),
        (true, false) => Some(GameFilterMode::Tcp),
        (false, true) => Some(GameFilterMode::Udp),
    };

    let tcp_range = tcp_filter.filter(|value| value.trim() != "12");
    let udp_range = udp_filter.filter(|value| value.trim() != "12");

    (youtube_ws, game_filter, tcp_range, udp_range)
}

fn parse_youtube_ws_mode(args: &[String]) -> Option<YoutubeWsMode> {
    let Some(profile) = youtube_ws_profile(args) else {
        return Some(YoutubeWsMode::Disabled);
    };

    let joined = profile.join(" ").to_ascii_lowercase();
    if joined.contains("fake:blob=gz") {
        Some(YoutubeWsMode::WsFake)
    } else if joined.contains("multidisorder:pos=1,sld+2,midsld+2,endhost-3") {
        Some(YoutubeWsMode::WsDisorder2)
    } else if joined.contains("multidisorder:pos=1,midsld-1") {
        Some(YoutubeWsMode::WsDisorder)
    } else {
        None
    }
}

fn youtube_ws_profile(args: &[String]) -> Option<&[String]> {
    let start = args
        .iter()
        .position(|arg| arg.eq_ignore_ascii_case("--name=GooglevideoWS"))?;
    let profile = &args[start..];
    let end = profile
        .iter()
        .position(|arg| arg.eq_ignore_ascii_case("--new"))
        .unwrap_or(profile.len());
    Some(&profile[..end])
}

fn game_filter_filters(args: &[String]) -> (Option<String>, Option<String>) {
    let mut tcp = None;
    let mut udp = None;
    let mut segment = Vec::new();

    for arg in args {
        if arg == "--new" {
            inspect_game_filter_segment(&segment, &mut tcp, &mut udp);
            segment.clear();
        } else {
            segment.push(arg.clone());
        }
    }
    inspect_game_filter_segment(&segment, &mut tcp, &mut udp);

    (tcp, udp)
}

fn inspect_game_filter_segment(
    segment: &[String],
    tcp: &mut Option<String>,
    udp: &mut Option<String>,
) {
    let name = segment
        .iter()
        .find_map(|arg| arg.strip_prefix("--name="))
        .map(str::trim);
    match name {
        Some(name) if name.eq_ignore_ascii_case("GameFilter TCP") => {
            if let Some(value) = segment
                .iter()
                .find_map(|arg| arg.strip_prefix("--filter-tcp="))
            {
                *tcp = Some(value.to_string());
            }
        }
        Some(name) if name.eq_ignore_ascii_case("GameFilter UDP") => {
            if let Some(value) = segment
                .iter()
                .find_map(|arg| arg.strip_prefix("--filter-udp="))
            {
                *udp = Some(value.to_string());
            }
        }
        _ => {}
    }
}

fn match_strategy(
    args: &[String],
    root: &Path,
    strategies_list: &[Strategy],
    youtube_ws: Option<YoutubeWsMode>,
    game_filter: Option<GameFilterMode>,
    game_filter_tcp: Option<&str>,
    game_filter_udp: Option<&str>,
) -> Option<String> {
    if args.is_empty() {
        return None;
    }

    let runtime_settings = Settings {
        game_filter: game_filter.unwrap_or_default(),
        game_filter_tcp: game_filter_tcp.unwrap_or("1024-65535").to_string(),
        game_filter_udp: game_filter_udp.unwrap_or("1024-65535").to_string(),
        youtube_ws: youtube_ws.unwrap_or_default(),
        ..Settings::default()
    };
    let expected_paths = AppPaths::from_root(root.to_path_buf());
    let target = normalized_args(args);

    for strategy in strategies_list {
        let expected = normalized_args(&strategy.args(&expected_paths, &runtime_settings));
        if expected == target {
            return Some(strategy.id.clone());
        }
    }
    None
}

fn normalized_args(args: &[String]) -> Vec<String> {
    args.iter()
        .filter(|arg| arg.as_str() != "--chdir" && !arg.starts_with("--chdir="))
        .map(|arg| normalize_arg(arg))
        .collect()
}

fn normalize_arg(arg: &str) -> String {
    const PATH_OPTIONS: [&str; 5] = [
        "--lua-init=@",
        "--hostlist=",
        "--hostlist-exclude=",
        "--ipset=",
        "--ipset-exclude=",
    ];
    for prefix in PATH_OPTIONS {
        if let Some(path) = arg.strip_prefix(prefix) {
            let name = path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(path)
                .to_ascii_lowercase();
            return format!("{prefix}{name}");
        }
    }
    arg.to_ascii_lowercase()
}

pub fn snapshot() -> StatusSnapshot {
    let own = service_state_named(SERVICE_NAME);
    let legacy = service_state_named(LEGACY_SERVICE_NAME);
    let (service, service_name) = if own.running {
        (own, SERVICE_NAME)
    } else if legacy.running {
        (legacy, LEGACY_SERVICE_NAME)
    } else if own.installed {
        (own, SERVICE_NAME)
    } else if legacy.installed {
        (legacy, LEGACY_SERVICE_NAME)
    } else {
        (own, "")
    };
    let process_running = nfqws_running();
    StatusSnapshot {
        elevated: is_elevated(),
        service_installed: service.installed,
        service_running: service.running,
        process_running,
        service_detail: service.detail,
        service_name: service_name.to_string(),
    }
}

/// Handle to a directly started `nfqws2`.
pub struct DirectProcess {
    child: Child,
    firewall_active: bool,
    backend: FirewallBackend,
}

impl DirectProcess {
    pub fn stop_and_wait(&mut self) -> Result<bool> {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let result = stop_direct();
            if result.is_err() {
                let _ = self.child.kill();
            }
            let _ = self.child.wait();
            // `stop_direct` removes the active firewall rules on success; on
            // failure (for example the process was taken over by systemd) the
            // rules are not ours to delete anymore.
            self.firewall_active = false;
            return result;
        }
        let _ = self.child.wait();
        if self.firewall_active {
            match self.backend {
                FirewallBackend::Nftables => {
                    let _ = nftables::clear_firewall();
                }
                FirewallBackend::Iptables => {
                    let _ = iptables::clear_firewall();
                }
            }
            self.firewall_active = false;
        }
        Ok(false)
    }
}

/// Applies firewall rules for the selected backend and starts `nfqws2` with
/// already expanded arguments. Used by the `--tester-worker` root session so
/// the whole test run shares one privileged process.
fn start_direct_with_args(
    paths: &AppPaths,
    args: &[String],
    tcp_ports: &str,
    udp_ports: &str,
    interface: &str,
    backend: FirewallBackend,
) -> Result<DirectProcess> {
    if !paths.is_installed() {
        bail!("{} не найден", paths.nfqws2().display());
    }
    if any_service_running() {
        bail!("служба zapret2 запущена; остановите её перед быстрым запуском");
    }
    if nfqws_running() {
        bail!("nfqws2 уже запущен");
    }
    if args.is_empty() {
        bail!("в стратегии нет аргументов nfqws2");
    }

    elevate::ensure_writable_root(&paths.root)?;
    assets::ensure_user_lists(paths)?;

    clear_firewalls();
    match backend {
        FirewallBackend::Nftables => {
            let ruleset_path = paths.root.join("zapret.nft");
            nftables::install_firewall(&ruleset_path, tcp_ports, udp_ports, interface)
                .context("не удалось настроить правила nftables для временного запуска")?;
        }
        FirewallBackend::Iptables => {
            iptables::install_firewall(tcp_ports, udp_ports, interface)
                .context("не удалось настроить правила iptables для временного запуска")?;
        }
    }
    let _ = elevate::make_world_readable(&paths.root);

    let result = start_direct_process(paths, args, backend);
    if result.is_err() {
        clear_firewalls();
    }
    result
}

fn start_direct_process(
    paths: &AppPaths,
    args: &[String],
    backend: FirewallBackend,
) -> Result<DirectProcess> {
    let program = paths.nfqws2().to_string_lossy().to_string();
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut command = elevate::privileged_command(&program, &arg_refs);
    command
        .current_dir(&paths.bin)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = command
        .spawn()
        .with_context(|| format!("не удалось запустить {program}"))?;

    let stdout_reader = child.stdout.take().map(spawn_output_reader);
    let stderr_reader = child.stderr.take().map(spawn_output_reader);

    let spawn_started = Instant::now();
    let mut process_started: Option<Instant> = None;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let output =
                    format_process_output(&join_output(stdout_reader), &join_output(stderr_reader));
                let details = if output.is_empty() {
                    "Вывод пуст — проверьте права pkexec и доступность ресурсов в каталоге установки."
                        .to_string()
                } else {
                    format!("\nВывод nfqws2:\n{output}")
                };
                let _ = child.wait();
                bail!(
                    "nfqws2 сразу завершился ({status}).{details}\nАргументы: {}",
                    summarize_args(args)
                );
            }
            Ok(None) => {}
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                bail!("не удалось дождаться запуска nfqws2: {err}");
            }
        }

        // With pkexec the child we spawned is the authorisation helper; the
        // nfqws2 process only appears after the password has been accepted.
        if nfqws_running() {
            let started = *process_started.get_or_insert_with(Instant::now);
            if started.elapsed() >= STARTUP_GRACE {
                break;
            }
        } else if spawn_started.elapsed() >= AUTH_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "не удалось запустить nfqws2 через pkexec: истекло время ожидания авторизации"
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    Ok(DirectProcess {
        child,
        firewall_active: true,
        backend,
    })
}

/// Largest tail of a child's combined output kept in memory for error reports.
const MAX_OUTPUT_BYTES: usize = 16 * 1024;

fn spawn_output_reader<R>(mut reader: R) -> std::thread::JoinHandle<Vec<u8>>
where
    R: std::io::Read + Send + 'static,
{
    std::thread::spawn(move || {
        let mut tail = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => {
                    tail.extend_from_slice(&chunk[..read]);
                    if tail.len() > MAX_OUTPUT_BYTES {
                        let excess = tail.len() - MAX_OUTPUT_BYTES;
                        tail.drain(..excess);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        tail
    })
}

fn join_output(handle: Option<std::thread::JoinHandle<Vec<u8>>>) -> Vec<u8> {
    handle
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default()
}

fn format_process_output(stdout: &[u8], stderr: &[u8]) -> String {
    let mut text = String::from_utf8_lossy(stdout).to_string();
    let errors = String::from_utf8_lossy(stderr);
    if !errors.trim().is_empty() {
        if !text.trim().is_empty() {
            text.push('\n');
        }
        text.push_str(&errors);
    }

    let text = text.trim();
    const MAX_CHARS: usize = 1600;
    let count = text.chars().count();
    if count <= MAX_CHARS {
        text.to_string()
    } else {
        let tail: String = text.chars().skip(count - MAX_CHARS).collect();
        format!("…{tail}")
    }
}

fn summarize_args(args: &[String]) -> String {
    let text = args.join(" ");
    const MAX_CHARS: usize = 700;
    if text.chars().count() <= MAX_CHARS {
        text
    } else {
        let head: String = text.chars().take(MAX_CHARS).collect();
        format!("{head}…")
    }
}

fn signal_nfqws(signal: &str, pid: u32) -> Result<()> {
    if elevate::is_root() {
        // SAFETY: kill has no memory-safety preconditions; failure is reported
        // through the return value.
        let result = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        if result != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::NotFound {
                bail!("не удалось остановить nfqws2 (pid {pid}): {err}");
            }
        }
        return Ok(());
    }

    let pid_text = pid.to_string();
    let script = if signal == "KILL" {
        "kill -KILL \"$1\" 2>/dev/null || true"
    } else {
        "kill -TERM \"$1\" 2>/dev/null || true"
    };
    elevate::run_privileged_checked("/bin/sh", &["-c", script, "zapret2", &pid_text])?;
    Ok(())
}

/// Hidden `--tester-worker` mode argument handled before GUI startup.
pub const TESTER_WORKER_ARG: &str = "--tester-worker";

const WORKER_STOP_TIMEOUT: Duration = Duration::from_secs(20);
const WORKER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "lowercase")]
enum WorkerRequest {
    Start {
        root: String,
        args: Vec<String>,
        tcp_ports: String,
        udp_ports: String,
        #[serde(default)]
        interface: String,
        #[serde(default)]
        backend: FirewallBackend,
    },
    Stop,
    Exit,
}

#[derive(Debug, Serialize, Deserialize)]
struct WorkerResponse {
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl WorkerResponse {
    fn ok() -> Self {
        Self {
            ok: true,
            error: None,
        }
    }

    fn error(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(message.into()),
        }
    }
}

fn write_worker_response(output: &mut impl Write, response: &WorkerResponse) -> std::io::Result<()> {
    let line = serde_json::to_string(response)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    writeln!(output, "{line}")?;
    output.flush()
}

/// Keeps the active test process and removes its firewall table on every exit
/// path, including stdin EOF, `EXIT`, protocol errors and unwinding.
struct TesterWorkerState {
    active: Option<DirectProcess>,
    finalized: bool,
}

impl TesterWorkerState {
    fn new() -> Self {
        Self {
            active: None,
            finalized: false,
        }
    }

    fn stop_active(&mut self) -> Result<()> {
        let result = match self.active.take() {
            Some(mut process) => process.stop_and_wait().map(|_| ()),
            None => Ok(()),
        };
        clear_firewalls();
        result
    }

    fn finalize(&mut self) {
        if self.finalized {
            return;
        }
        let _ = self.stop_active();
        self.finalized = true;
    }
}

impl Drop for TesterWorkerState {
    fn drop(&mut self) {
        self.finalize();
    }
}

/// Runs the privileged helper session used by the strategy auto-tester. It
/// reads JSON-line commands from stdin and keeps a single nfqws2/nftables
/// lifecycle inside this root process.
pub fn run_tester_worker() -> Result<()> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    let mut state = TesterWorkerState::new();
    let mut line = String::new();

    loop {
        line.clear();
        match input.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let request = match serde_json::from_str::<WorkerRequest>(trimmed) {
            Ok(request) => request,
            Err(err) => {
                let response = WorkerResponse::error(format!("некорректная команда: {err}"));
                if write_worker_response(&mut output, &response).is_err() {
                    break;
                }
                continue;
            }
        };

        let response = match request {
            WorkerRequest::Start {
                root,
                args,
                tcp_ports,
                udp_ports,
                interface,
                backend,
            } => {
                if state.active.is_some() {
                    WorkerResponse::error("nfqws2 уже запущен в служебном процессе")
                } else {
                    let paths = AppPaths::from_root(root);
                    match start_direct_with_args(
                        &paths,
                        &args,
                        &tcp_ports,
                        &udp_ports,
                        &interface,
                        backend,
                    ) {
                        Ok(process) => {
                            state.active = Some(process);
                            WorkerResponse::ok()
                        }
                        Err(err) => {
                            clear_firewalls();
                            WorkerResponse::error(err.to_string())
                        }
                    }
                }
            }
            WorkerRequest::Stop => match state.stop_active() {
                Ok(()) => WorkerResponse::ok(),
                Err(err) => WorkerResponse::error(err.to_string()),
            },
            WorkerRequest::Exit => {
                state.finalize();
                let response = WorkerResponse::ok();
                if write_worker_response(&mut output, &response).is_err() {
                    break;
                }
                break;
            }
        };

        if write_worker_response(&mut output, &response).is_err() {
            break;
        }
    }

    state.finalize();
    Ok(())
}

#[derive(Debug)]
enum WorkerRead {
    Line(String),
    Eof,
}

struct WorkerConnection {
    child: Child,
    stdin: Option<ChildStdin>,
    responses: mpsc::Receiver<WorkerRead>,
    stderr_tail: Arc<Mutex<Vec<u8>>>,
    closed: bool,
}

impl WorkerConnection {
    fn stderr_detail(&self) -> String {
        let text = self
            .stderr_tail
            .lock()
            .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string())
            .unwrap_or_default();
        if text.is_empty() {
            String::new()
        } else {
            format!("\n{text}")
        }
    }

    fn request(&mut self, request: &WorkerRequest, timeout: Duration) -> Result<()> {
        if self.closed {
            bail!("служебный процесс уже завершён");
        }
        let payload = serde_json::to_string(request).context("не удалось сериализовать команду")?;
        let Some(stdin) = self.stdin.as_mut() else {
            self.closed = true;
            bail!("канал stdin служебного процесса закрыт");
        };
        if let Err(err) = writeln!(stdin, "{payload}").and_then(|_| stdin.flush()) {
            self.closed = true;
            let detail = self.stderr_detail();
            bail!("не удалось отправить команду служебному процессу: {err}{detail}");
        }

        match self.responses.recv_timeout(timeout) {
            Ok(WorkerRead::Line(line)) => {
                let response: WorkerResponse = serde_json::from_str(&line)
                    .with_context(|| format!("некорректный ответ служебного процесса: {line}"))?;
                if response.ok {
                    Ok(())
                } else {
                    bail!(
                        "{}",
                        response
                            .error
                            .unwrap_or_else(|| "служебный процесс вернул ошибку".to_string())
                    )
                }
            }
            Ok(WorkerRead::Eof) => {
                self.closed = true;
                let detail = self.stderr_detail();
                match self.child.try_wait() {
                    Ok(Some(status)) => {
                        bail!("служебный процесс завершился ({status}){detail}")
                    }
                    _ => bail!("служебный процесс завершился неожиданно{detail}"),
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.closed = true;
                let _ = self.child.kill();
                let _ = self.child.wait();
                bail!(
                    "служебный процесс не ответил за {} с",
                    timeout.as_secs()
                )
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.closed = true;
                let detail = self.stderr_detail();
                bail!("канал служебного процесса закрыт{detail}")
            }
        }
    }

    fn finish_child(&mut self) {
        match self.child.try_wait() {
            Ok(Some(_)) => {}
            _ => {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
        self.closed = true;
    }

    fn shutdown(&mut self) {
        if self.closed {
            self.finish_child();
            return;
        }
        let exit = serde_json::to_string(&WorkerRequest::Exit)
            .unwrap_or_else(|_| "{\"cmd\":\"exit\"}".to_string());
        if let Some(mut stdin) = self.stdin.take() {
            let _ = writeln!(stdin, "{exit}");
            let _ = stdin.flush();
        }

        let started = Instant::now();
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => {
                    self.closed = true;
                    return;
                }
                Ok(None) => {}
                Err(_) => break,
            }
            if started.elapsed() >= WORKER_SHUTDOWN_TIMEOUT {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.closed = true;
    }
}

struct TesterWorkerInner {
    connection: Mutex<WorkerConnection>,
}

/// Single privileged helper process launched once per auto-test run.
pub struct TesterWorker {
    inner: Arc<TesterWorkerInner>,
}

/// Cloneable client used to issue commands from blocking tasks and RAII guards
/// without taking ownership of the worker process lifetime.
#[derive(Clone)]
pub struct TesterWorkerHandle {
    inner: Arc<TesterWorkerInner>,
}

impl TesterWorker {
    pub fn spawn() -> Result<Self> {
        let exe = std::env::current_exe()
            .context("не удалось определить путь к исполняемому файлу zapret2-gui")?;
        let exe_text = exe.to_string_lossy().to_string();
        let mut command = elevate::privileged_command(&exe_text, &[TESTER_WORKER_ARG]);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = command.spawn().with_context(|| {
            format!(
                "не удалось запустить служебный процесс {} {TESTER_WORKER_ARG}",
                exe.display()
            )
        })?;
        let stdin = child
            .stdin
            .take()
            .context("не удалось открыть stdin служебного процесса")?;
        let stdout = child
            .stdout
            .take()
            .context("не удалось открыть stdout служебного процесса")?;
        let stderr = child
            .stderr
            .take()
            .context("не удалось открыть stderr служебного процесса")?;

        let (sender, responses) = mpsc::channel();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                match line {
                    Ok(line) => {
                        if sender.send(WorkerRead::Line(line)).is_err() {
                            return;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = sender.send(WorkerRead::Eof);
        });

        let stderr_tail = Arc::new(Mutex::new(Vec::new()));
        let stderr_tail_reader = Arc::clone(&stderr_tail);
        std::thread::spawn(move || {
            let mut reader = stderr;
            let mut chunk = [0u8; 4096];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(read) => {
                        if let Ok(mut tail) = stderr_tail_reader.lock() {
                            tail.extend_from_slice(&chunk[..read]);
                            if tail.len() > MAX_OUTPUT_BYTES {
                                let excess = tail.len() - MAX_OUTPUT_BYTES;
                                tail.drain(..excess);
                            }
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            inner: Arc::new(TesterWorkerInner {
                connection: Mutex::new(WorkerConnection {
                    child,
                    stdin: Some(stdin),
                    responses,
                    stderr_tail,
                    closed: false,
                }),
            }),
        })
    }

    pub fn handle(&self) -> TesterWorkerHandle {
        TesterWorkerHandle {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Drop for TesterWorker {
    fn drop(&mut self) {
        let mut connection = self
            .inner
            .connection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        connection.shutdown();
    }
}

impl TesterWorkerHandle {
    pub fn start(
        &self,
        paths: &AppPaths,
        strategy: &Strategy,
        settings: &Settings,
    ) -> Result<()> {
        let args = strategy.args(paths, settings);
        if args.is_empty() {
            bail!("в стратегии нет аргументов nfqws2");
        }
        let (tcp_ports, udp_ports) = strategy.firewall_ports(paths, settings);
        let request = WorkerRequest::Start {
            root: paths.root.to_string_lossy().to_string(),
            args,
            tcp_ports,
            udp_ports,
            interface: settings.effective_interface().to_string(),
            backend: settings.firewall_backend,
        };
        let mut connection = self
            .inner
            .connection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        connection.request(&request, AUTH_TIMEOUT + Duration::from_secs(15))
    }

    pub fn stop(&self) -> Result<()> {
        let mut connection = self
            .inner
            .connection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        connection.request(&WorkerRequest::Stop, WORKER_STOP_TIMEOUT)
    }
}

/// Stops a directly launched nfqws2 process and removes its nftables table.
/// Refuses to touch a process owned by systemd.
pub fn stop_direct() -> Result<bool> {
    if elevate::is_root() {
        return stop_direct_root();
    }
    let output = privileged::invoke(PrivilegedOp::StopDirect)?;
    Ok(output.flag)
}

/// Root-side implementation of [`stop_direct`], called from the hidden
/// `--service-op` helper or directly when the GUI already runs as root.
pub(crate) fn stop_direct_root() -> Result<bool> {
    if any_service_running() {
        bail!("служба zapret2 запущена; используйте остановку службы");
    }
    let Some(pid) = nfqws_pid() else {
        clear_firewalls();
        return Ok(false);
    };
    signal_nfqws("TERM", pid)?;
    if wait_for_process_exit(Duration::from_secs(2)) {
        clear_firewalls();
        return Ok(true);
    }
    if let Some(pid) = nfqws_pid() {
        let _ = signal_nfqws("KILL", pid);
        let _ = wait_for_process_exit(Duration::from_secs(1));
    }
    clear_firewalls();
    Ok(!nfqws_running())
}

pub fn wait_for_process_exit(timeout: Duration) -> bool {
    let started = Instant::now();
    while started.elapsed() < timeout {
        if !nfqws_running() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    !nfqws_running()
}

fn state_dir(paths: &AppPaths) -> PathBuf {
    paths.root.join("gui_data")
}

fn save_installed_strategy(paths: &AppPaths, strategy: &str) -> Result<()> {
    let dir = state_dir(paths);
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("не удалось создать {}", dir.display()))?;
    let path = dir.join("service.strategy");
    std::fs::write(&path, format!("{strategy}\n"))
        .with_context(|| format!("не удалось записать {}", path.display()))
}

fn read_installed_strategy(root: &Path) -> Option<String> {
    let path = root.join("gui_data").join("service.strategy");
    let text = std::fs::read_to_string(path).ok()?;
    let value = text.trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// Quotes one argument for a systemd `ExecStart=` line.
pub fn quote_systemd_arg(arg: &str) -> String {
    let needs_quotes = arg.is_empty()
        || arg.chars().any(|ch| {
            ch.is_whitespace() || matches!(ch, '"' | '\'' | '\\' | ';' | '$' | '%')
        });
    let escaped: String = arg
        .chars()
        .flat_map(|ch| match ch {
            '%' => vec!['%', '%'],
            '$' => vec!['$', '$'],
            _ => vec![ch],
        })
        .collect();
    if !needs_quotes {
        return escaped;
    }

    let mut out = String::with_capacity(escaped.len() + 2);
    out.push('"');
    for ch in escaped.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn split_systemd_args(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;
    let mut has_token = false;

    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            '\\' if in_quotes => {
                if let Some(next) = chars.next() {
                    current.push(next);
                    has_token = true;
                }
            }
            '\\' => {
                if let Some(next) = chars.next() {
                    current.push(next);
                    has_token = true;
                }
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    args.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            c => {
                if c == '%' && chars.peek() == Some(&'%') {
                    chars.next();
                    current.push('%');
                } else if c == '$' && chars.peek() == Some(&'$') {
                    chars.next();
                    current.push('$');
                } else {
                    current.push(c);
                }
                has_token = true;
            }
        }
    }
    if has_token {
        args.push(current);
    }
    args
}

fn render_unit(
    paths: &AppPaths,
    args: &[String],
    backend: FirewallBackend,
    ruleset_path: &Path,
) -> String {
    let nfqws = paths.nfqws2();
    let mut exec_start = quote_systemd_arg(&nfqws.to_string_lossy());
    for arg in args {
        exec_start.push(' ');
        exec_start.push_str(&quote_systemd_arg(arg));
    }
    let working_dir = quote_systemd_arg(&paths.bin.to_string_lossy());
    let (firewall_pre, firewall_post) = match backend {
        FirewallBackend::Nftables => {
            let nft = quote_systemd_arg(&elevate::resolve_program("nft"));
            let ruleset = quote_systemd_arg(&ruleset_path.to_string_lossy());
            (
                format!(
                    "ExecStartPre=-{nft} delete table {family} {table}\n\
ExecStartPre={nft} -f {ruleset}",
                    family = nftables::TABLE_FAMILY,
                    table = nftables::TABLE_NAME,
                ),
                format!(
                    "ExecStopPost=-{nft} delete table {family} {table}",
                    family = nftables::TABLE_FAMILY,
                    table = nftables::TABLE_NAME,
                ),
            )
        }
        FirewallBackend::Iptables => {
            let sh = quote_systemd_arg(&elevate::resolve_program("sh"));
            let script_path = paths.root.join("zapret.iptables.sh");
            let script = quote_systemd_arg(&script_path.to_string_lossy());
            (
                format!("ExecStartPre={sh} {script} up"),
                format!("ExecStopPost=-{sh} {script} down"),
            )
        }
    };

    format!(
        "[Unit]\n\
Description=Zapret 2 DPI bypass (zapret2-gui)\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
WorkingDirectory={working_dir}\n\
{firewall_pre}\n\
ExecStart={exec_start}\n\
{firewall_post}\n\
Restart=always\n\
RestartSec=5\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
    )
}

fn run_systemctl_privileged(args: &[&str]) -> Result<()> {
    let output = elevate::run_privileged("systemctl", args)?;
    if output.status.success() {
        return Ok(());
    }
    let text = output_text(&output).trim().to_string();
    bail!(
        "systemctl {} завершился с ошибкой: {}",
        args.join(" "),
        if text.is_empty() {
            format!("код выхода {:?}", output.status.code())
        } else {
            text
        }
    )
}

fn escape_js_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            ch if ch.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", ch as u32);
            }
            ch => out.push(ch),
        }
    }
    out
}

/// Builds the Polkit rule granting passwordless pkexec for the given program.
pub fn polkit_rule_content(program: &str) -> String {
    let escaped = escape_js_string(program);
    format!(
        "polkit.addRule(function(action, subject) {{\n\
         \x20   if (action.id == \"org.freedesktop.policykit.exec\" &&\n\
         \x20       action.lookup(\"program\") == \"{escaped}\" &&\n\
         \x20       (subject.isInGroup(\"wheel\") || subject.isInGroup(\"sudo\"))) {{\n\
         \x20       return polkit.Result.YES;\n\
         \x20   }}\n\
         }});\n"
    )
}

/// Installs the Polkit rule for the currently running executable when the
/// system has a Polkit rules directory.
fn install_polkit_rule() -> Result<()> {
    if !Path::new(POLKIT_RULES_DIR).is_dir() {
        return Ok(());
    }
    let exe = std::env::current_exe()
        .context("не удалось определить путь к исполняемому файлу zapret2-gui")?;
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    let content = polkit_rule_content(&exe.to_string_lossy());
    elevate::write_system_file(Path::new(POLKIT_RULE_PATH), content.as_bytes(), "0644")
        .context("не удалось установить правило Polkit")?;
    Ok(())
}

/// Root-side install/reinstall chain executed inside one privileged helper.
pub(crate) fn install_service_direct(
    unit_name: &str,
    unit_path: &str,
    unit_content: &str,
    legacy_name: &str,
    legacy_path: &str,
) -> Result<()> {
    let destination = PathBuf::from(unit_path);
    let legacy_unit = PathBuf::from(legacy_path);

    // Stop the old instance before replacing its unit so `enable --now`
    // starts the freshly written configuration instead of keeping the old one.
    if destination.is_file() {
        let _ = run_systemctl_privileged(&["stop", unit_name]);
    }

    // A legacy unit would hold NFQUEUE/iptables state of its own and could
    // start alongside the new one after a reboot, so disable and remove it.
    if legacy_unit.is_file() {
        let _ = run_systemctl_privileged(&["stop", legacy_name]);
        let _ = run_systemctl_privileged(&["disable", "--now", legacy_name]);
        let _ = elevate::remove_system_file(&legacy_unit);
    }

    // Do not leave an old standalone process around to fight the unit.
    if nfqws_running() && !any_service_running() {
        let _ = stop_direct_root();
    }
    // Switching between nftables and iptables must not leave stale rules of
    // the previous backend behind.
    clear_firewalls();

    elevate::write_system_file(&destination, unit_content.as_bytes(), "0644")?;
    install_polkit_rule()?;
    run_systemctl_privileged(&["daemon-reload"])?;
    run_systemctl_privileged(&["enable", "--now", unit_name])?;
    Ok(())
}

/// Root-side delete chain: stop/disable both units, remove their files, reload
/// systemd and clear the nftables table when no nfqws2 process is left.
pub(crate) fn delete_services_direct(units: &[ServiceUnitSpec]) -> Result<()> {
    let mut errors = Vec::new();
    let mut removed_any = false;

    for unit in units {
        let path = PathBuf::from(&unit.path);
        if !path.is_file() {
            continue;
        }
        removed_any = true;
        if let Err(err) = run_systemctl_privileged(&["stop", &unit.name]) {
            errors.push(format!("{}: {err}", unit.name));
        }
        if let Err(err) = run_systemctl_privileged(&["disable", "--now", &unit.name]) {
            errors.push(format!("{}: {err}", unit.name));
        }
        if let Err(err) = elevate::remove_system_file(&path) {
            errors.push(format!("{}: {err}", unit.name));
        }
    }

    let _ = elevate::remove_system_file(Path::new(POLKIT_RULE_PATH));

    if let Err(err) = run_systemctl_privileged(&["daemon-reload"]) {
        errors.push(format!("daemon-reload: {err}"));
    }

    if removed_any && !any_nfqws_process_running() {
        clear_firewalls();
    }

    if errors.is_empty() {
        Ok(())
    } else {
        bail!("{}", errors.join("; "))
    }
}

pub(crate) fn start_service_direct(name: &str) -> Result<()> {
    if !unit_path(name).is_file() {
        bail!("служба {name} не установлена");
    }
    run_systemctl_privileged(&["start", name])
}

pub(crate) fn stop_service_direct(name: &str) -> Result<()> {
    if !unit_path(name).is_file() {
        return Ok(());
    }
    run_systemctl_privileged(&["stop", name])
}

pub fn install(paths: &AppPaths, strategy: &Strategy, settings: &Settings) -> Result<String> {
    if !paths.is_installed() {
        bail!("{} не найден", paths.nfqws2().display());
    }

    let args = strategy.args(paths, settings);
    if args.is_empty() {
        bail!("у выбранной стратегии нет аргументов nfqws2");
    }

    elevate::ensure_writable_root(&paths.root)?;
    assets::ensure_user_lists(paths)?;

    let (tcp_ports, udp_ports) = strategy.firewall_ports(paths, settings);
    let interface = settings.effective_interface();
    let backend = settings.firewall_backend;
    let ruleset_path = paths.root.join("zapret.nft");
    match backend {
        FirewallBackend::Nftables => {
            nftables::write_ruleset(&ruleset_path, &tcp_ports, &udp_ports, interface)?;
        }
        FirewallBackend::Iptables => {
            let script_path = paths.root.join("zapret.iptables.sh");
            iptables::write_script(&script_path, &tcp_ports, &udp_ports, interface)?;
        }
    }
    save_installed_strategy(paths, &strategy.id)?;
    elevate::make_world_readable(&paths.root);

    let unit = render_unit(paths, &args, backend, &ruleset_path);
    privileged::invoke(PrivilegedOp::InstallService {
        unit_name: SERVICE_NAME.to_string(),
        unit_path: unit_path(SERVICE_NAME).to_string_lossy().to_string(),
        unit_content: unit,
        legacy_name: LEGACY_SERVICE_NAME.to_string(),
        legacy_path: unit_path(LEGACY_SERVICE_NAME).to_string_lossy().to_string(),
    })?;

    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(10) {
        let state = service_state();
        if state.running {
            return Ok(format!(
                "Служба {SERVICE_NAME} установлена и запущена: {}",
                strategy.name
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    let status = run_hidden("systemctl", &["status", "--no-pager", "--lines=10", SERVICE_NAME])
        .map(|output| output_text(&output))
        .unwrap_or_default();
    bail!(
        "служба создана, но не перешла в состояние active. {}",
        status.trim()
    )
}

pub fn start_service() -> Result<()> {
    start_service_named(SERVICE_NAME)
}

fn start_service_named(name: &str) -> Result<()> {
    if !unit_path(name).is_file() {
        bail!("служба {name} не установлена");
    }
    privileged::invoke(PrivilegedOp::StartService {
        name: name.to_string(),
    })?;
    Ok(())
}

pub fn stop_service() -> Result<()> {
    stop_service_named(SERVICE_NAME)
}

fn stop_service_named(name: &str) -> Result<()> {
    if !unit_path(name).is_file() {
        return Ok(());
    }
    privileged::invoke(PrivilegedOp::StopService {
        name: name.to_string(),
    })?;
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(8) {
        if !service_state_named(name).running {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    bail!("служба не остановилась за отведённое время")
}

/// Stops and removes the GUI unit (and a legacy unit if present), plus the
/// zapret nftables table and saved strategy metadata.
pub fn delete_service() -> Result<()> {
    let units = vec![
        ServiceUnitSpec {
            name: SERVICE_NAME.to_string(),
            path: unit_path(SERVICE_NAME).to_string_lossy().to_string(),
        },
        ServiceUnitSpec {
            name: LEGACY_SERVICE_NAME.to_string(),
            path: unit_path(LEGACY_SERVICE_NAME).to_string_lossy().to_string(),
        },
    ];
    let root = AppPaths::resolve().root;
    let result = privileged::invoke(PrivilegedOp::DeleteService { units }).map(|_| ());
    let _ = std::fs::remove_file(root.join("gui_data").join("service.strategy"));
    result
}

pub fn open_path(path: &Path) -> Result<()> {
    Command::new("xdg-open")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("не удалось открыть {}", path.display()))?;
    Ok(())
}

/// Opens an external URL in the default browser through `xdg-open`.
pub fn open_url(url: &str) -> Result<()> {
    Command::new("xdg-open")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("не удалось открыть {url}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::strategies;

    #[test]
    fn uses_expected_systemd_unit_name() {
        assert_eq!(SERVICE_NAME, "zapret2");
        assert_eq!(LEGACY_SERVICE_NAME, "zapret");
        assert_eq!(unit_path("zapret2"), PathBuf::from("/etc/systemd/system/zapret2.service"));
    }

    #[test]
    fn quotes_systemd_arguments() {
        assert_eq!(quote_systemd_arg("--new"), "--new");
        assert_eq!(
            quote_systemd_arg("--name=Domain Quic"),
            "\"--name=Domain Quic\""
        );
        assert_eq!(
            quote_systemd_arg("--lua-init=@/var/cache/zapret2/lua/x.lua"),
            "--lua-init=@/var/cache/zapret2/lua/x.lua"
        );
        assert_eq!(quote_systemd_arg("--comment=100%"), "\"--comment=100%%\"");
        let tokens = split_systemd_args(
            r#""/var/cache/zapret2/bin/nfqws2" --uid=0:0 "--name=Domain Quic""#,
        );
        assert_eq!(tokens[0], "/var/cache/zapret2/bin/nfqws2");
        assert_eq!(tokens[1], "--uid=0:0");
        assert_eq!(tokens[2], "--name=Domain Quic");
    }

    #[test]
    fn unit_quotes_working_directory_with_spaces() {
        let paths = AppPaths::from_root("/tmp/zapret test");
        let unit = render_unit(
            &paths,
            &["--uid=0:0".to_string(), "--name=Domain Quic".to_string()],
            FirewallBackend::Nftables,
            Path::new("/tmp/zapret test/zapret.nft"),
        );
        assert!(unit.contains("WorkingDirectory=\"/tmp/zapret test/bin\"\n"));
        assert!(unit.contains("\"/tmp/zapret test/bin/nfqws2\""));
        assert!(unit.contains("ExecStartPre=") && unit.contains("-f \"/tmp/zapret test/zapret.nft\""));
    }

    #[test]
    fn quit_cleanup_is_only_needed_for_temporary_processes() {
        // Nothing running: quitting must be instant and password-free.
        assert!(!cleanup_needed(false, false, false));
        // Bypass disabled while the service is stopped: nothing to clean up.
        assert!(!cleanup_needed(false, false, true));
        // Service-owned nfqws2 must survive the GUI exit.
        assert!(!cleanup_needed(false, true, true));
        // A leftover quick-launch or an active auto-test needs cleanup.
        assert!(cleanup_needed(false, true, false));
        assert!(cleanup_needed(true, false, false));
        assert!(cleanup_needed(true, true, false));
    }

    #[test]
    fn iptables_unit_uses_helper_script() {
        let paths = AppPaths::from_root("/tmp/zapret test");
        let unit = render_unit(
            &paths,
            &["--uid=0:0".to_string()],
            FirewallBackend::Iptables,
            Path::new("/tmp/zapret test/zapret.nft"),
        );
        assert!(unit.contains("ExecStartPre="));
        assert!(unit.contains("zapret.iptables.sh\" up\n"));
        assert!(unit.contains("ExecStopPost=-") && unit.contains("zapret.iptables.sh\" down\n"));
        assert!(!unit.contains("nft"));
    }

    #[test]
    fn unknown_command_line_does_not_override_modes() {
        let (youtube, game, tcp, udp) = parse_runtime_args(&[]);
        assert_eq!(youtube, None);
        assert_eq!(game, None);
        assert_eq!(tcp, None);
        assert_eq!(udp, None);
    }

    #[test]
    fn detects_youtube_ws_and_game_filter_modes() {
        let args = strategies::split_windows_args(
            r#"--chdir --wf-tcp-out=80,443,12 --wf-udp-out=443,12
               --name=GooglevideoWS --lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero
               --new --name="GameFilter TCP" --filter-tcp=2000-3000
               --new --name="GameFilter UDP" --filter-udp=12"#,
        );
        let (youtube, game, tcp, udp) = parse_runtime_args(&args);
        assert_eq!(youtube, Some(YoutubeWsMode::WsDisorder2));
        assert_eq!(game, Some(GameFilterMode::Tcp));
        assert_eq!(tcp.as_deref(), Some("2000-3000"));
        assert_eq!(udp, None);
    }

    #[test]
    fn ws_disorder_is_not_confused_with_strategy_body() {
        let args = strategies::split_windows_args(
            r#"--chdir --wf-tcp-out=80,443,12
               --name="Googlevideo" --lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero
               --new
               --name=GooglevideoWS --lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero
               --new
               --name="Domain Quic" --filter-udp=443"#,
        );
        let (youtube, _, _, _) = parse_runtime_args(&args);
        assert_eq!(youtube, Some(YoutubeWsMode::WsDisorder));
    }

    #[test]
    fn detects_disabled_youtube_ws_without_profile() {
        let args = strategies::split_windows_args(
            r#"--chdir --wf-tcp-out=80,443,12
               --name="Googlevideo" --hostlist-domains=googlevideo.com --new"#,
        );
        let (youtube, _, _, _) = parse_runtime_args(&args);
        assert_eq!(youtube, Some(YoutubeWsMode::Disabled));
    }

    #[test]
    fn generated_ws_disorder_args_are_detected_as_ws_disorder() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let paths = AppPaths::from_root(root);
        if !paths.is_installed() {
            return;
        }

        let mut settings = Settings::default();
        settings.youtube_ws = YoutubeWsMode::WsDisorder;

        for id in ["general (ALT9)", "general (ALT14)"] {
            let bat = root.join(format!("{id}.bat"));
            if !bat.is_file() {
                continue;
            }
            let strategy = strategies::parse_file(&bat).expect("strategy was not parsed");
            let args = strategy.args(&paths, &settings);
            let (youtube, _, _, _) = parse_runtime_args(&args);
            assert_eq!(youtube, Some(YoutubeWsMode::WsDisorder), "{id}");
        }
    }

    #[test]
    fn renders_polkit_rule_with_escaped_program_path() {
        let content = polkit_rule_content("/opt/zapret \"test\"/bin\\zapret2-gui");
        assert!(content.contains(
            "action.lookup(\"program\") == \"/opt/zapret \\\"test\\\"/bin\\\\zapret2-gui\""
        ));
        assert!(content.contains("subject.isInGroup(\"wheel\") || subject.isInGroup(\"sudo\")"));
        assert!(content.contains("return polkit.Result.YES;"));
        assert!(content.contains("org.freedesktop.policykit.exec"));
        assert!(content.contains("\"org.freedesktop.policykit.exec\" &&"));
        assert_eq!(
            polkit_rule_content("/usr/bin/zapret2-gui"),
            "polkit.addRule(function(action, subject) {\n    if (action.id == \"org.freedesktop.policykit.exec\" &&\n        action.lookup(\"program\") == \"/usr/bin/zapret2-gui\" &&\n        (subject.isInGroup(\"wheel\") || subject.isInGroup(\"sudo\"))) {\n        return polkit.Result.YES;\n    }\n});\n"
        );
    }

    #[test]
    fn compares_installation_roots() {
        assert!(same_installation_root(
            Path::new("/var/cache/zapret2"),
            Path::new("/var/cache/zapret2/")
        ));
        assert!(!same_installation_root(
            Path::new("/var/cache/zapret2"),
            Path::new("/var/cache/other")
        ));
    }

    #[test]
    fn matches_strategy_from_expanded_arguments() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let paths = AppPaths::from_root(root);
        if !paths.is_installed() {
            return;
        }
        let strategies_list = strategies::discover(&paths);
        if strategies_list.is_empty() {
            return;
        }
        let strategy = &strategies_list[0];

        let runtime = Settings::default();
        let mut args = strategy.args(&paths, &runtime);
        args.insert(0, "--chdir".to_string());

        let matched = match_strategy(
            &args,
            root,
            &strategies_list,
            Some(runtime.youtube_ws),
            Some(runtime.game_filter),
            None,
            None,
        );
        assert_eq!(matched.as_deref(), Some(strategy.id.as_str()));
    }
}
