use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use super::AppPaths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GameFilterMode {
    #[default]
    Disabled,
    TcpUdp,
    Tcp,
    Udp,
}

impl GameFilterMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Disabled => "Выключен",
            Self::TcpUdp => "TCP + UDP",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

/// Standard Flowseal port range used by Game Filter for both TCP and UDP.
pub const GAME_FILTER_PORTS: &str = "1024-65535";

/// Flowseal 2.0.0 `YouTube WS` modes. The serialized names match
/// `utils/youtube_ws.enabled` (`mode=...`) and `service.bat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum YoutubeWsMode {
    #[serde(rename = "disabled")]
    Disabled,
    #[serde(rename = "ws-fake")]
    WsFake,
    #[default]
    #[serde(rename = "ws-disorder")]
    WsDisorder,
    #[serde(rename = "ws-disorder2")]
    WsDisorder2,
}

impl YoutubeWsMode {
    pub const ALL: [Self; 4] = [
        Self::Disabled,
        Self::WsFake,
        Self::WsDisorder,
        Self::WsDisorder2,
    ];

    pub fn label(self) -> &'static str {
        self.as_str()
    }

    /// Value written to `utils/youtube_ws.enabled` and `settings.json`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::WsFake => "ws-fake",
            Self::WsDisorder => "ws-disorder",
            Self::WsDisorder2 => "ws-disorder2",
        }
    }
}

pub fn parse_youtube_ws_mode(text: &str) -> YoutubeWsMode {
    match text.trim().to_ascii_lowercase().as_str() {
        "ws-fake" | "ws_fake" => YoutubeWsMode::WsFake,
        "ws-disorder" | "ws_disorder" => YoutubeWsMode::WsDisorder,
        "ws-disorder2" | "ws_disorder2" => YoutubeWsMode::WsDisorder2,
        _ => YoutubeWsMode::Disabled,
    }
}

/// Reads the `mode=` line of `utils/youtube_ws.enabled` exactly like
/// `service.bat` `:youtube_ws_status`. A missing file is handled by the caller:
/// the official script then falls back to `ws-disorder`.
pub fn parse_youtube_ws_flag(text: &str) -> YoutubeWsMode {
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("mode") {
            return parse_youtube_ws_mode(value);
        }
    }
    YoutubeWsMode::Disabled
}

/// Missing or unknown values fall back to `disabled` instead of discarding the
/// whole settings file.
fn deserialize_youtube_ws<'de, D>(deserializer: D) -> std::result::Result<YoutubeWsMode, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    Ok(value
        .as_deref()
        .map(parse_youtube_ws_mode)
        .unwrap_or_default())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IpsetMode {
    #[default]
    Loaded,
    None,
    Any,
}

impl IpsetMode {
    pub const ALL: [Self; 3] = [Self::Loaded, Self::None, Self::Any];

    pub fn label(self) -> &'static str {
        match self {
            Self::Loaded => "Загруженный список",
            Self::None => "Выключен",
            Self::Any => "Все адреса",
        }
    }
}

/// Display state of the IP set filter. Unlike [`IpsetMode`], it distinguishes
/// an empty list file (`Loaded` mode with no list yet) from the intentional
/// empty file used by Flowseal for the "all IPs" mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpsetStatus {
    Loaded,
    Empty,
    Disabled,
    Any,
}

impl IpsetStatus {
    /// Whether the IP set filter is actively filtering traffic.
    pub fn is_active(self) -> bool {
        matches!(self, Self::Loaded | Self::Any)
    }
}

/// Firewall backend used to divert traffic into NFQUEUE 200.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FirewallBackend {
    #[default]
    Nftables,
    Iptables,
}

impl FirewallBackend {
    pub const ALL: [Self; 2] = [Self::Nftables, Self::Iptables];

    pub fn label(self) -> &'static str {
        match self {
            Self::Nftables => "nftables",
            Self::Iptables => "iptables",
        }
    }
}

/// Value of the interface setting that disables interface filtering.
pub const ANY_INTERFACE: &str = "any";
/// Maximum Linux network interface name length (`IFNAMSIZ - 1`).
const MAX_INTERFACE_LEN: usize = 15;

/// Linux interface names are passed to nftables ruleset text and iptables
/// arguments, so only the conventional safe subset is accepted.
pub fn is_valid_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_INTERFACE_LEN
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | ':'))
}

/// Normalizes an interface value from settings; unknown/invalid values fall
/// back to `any` so a corrupted settings file cannot break the firewall rules.
pub fn normalize_interface(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.eq_ignore_ascii_case(ANY_INTERFACE) || !is_valid_interface_name(trimmed) {
        ANY_INTERFACE.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Interfaces selectable on Linux: `any` followed by every entry from
/// `/sys/class/net` (both physical and virtual devices).
pub fn available_interfaces() -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().into_string().ok() else {
                continue;
            };
            if name.eq_ignore_ascii_case(ANY_INTERFACE) || !is_valid_interface_name(&name) {
                continue;
            }
            names.push(name);
        }
    }
    names.sort();
    names.dedup();
    let mut result = Vec::with_capacity(names.len() + 1);
    result.push(ANY_INTERFACE.to_string());
    result.extend(names);
    result
}

/// Effective port switches passed to nfqws2 through `%GameFilterTCP%` etc.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameFilterPorts {
    pub tcp: String,
    pub udp: String,
    pub combined: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub strategy: Option<String>,
    pub game_filter: GameFilterMode,
    pub ipset_mode: IpsetMode,
    /// Flowseal `YouTube WS` additional profile (`disabled`, `ws-fake`, ...).
    #[serde(deserialize_with = "deserialize_youtube_ws")]
    pub youtube_ws: YoutubeWsMode,
    /// Last applied Discord fake (file name inside `bin/`).
    pub discord_fake: Option<String>,
    /// Last applied game fake (file name inside `bin/`).
    pub game_fake: Option<String>,
    /// Network interface the firewall rules are bound to (`any` or a Linux
    /// interface name such as `enp42s0`).
    pub interface: String,
    /// Firewall backend used for both the systemd service and the auto-tester.
    pub firewall_backend: FirewallBackend,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            strategy: None,
            game_filter: GameFilterMode::Disabled,
            ipset_mode: IpsetMode::Loaded,
            youtube_ws: YoutubeWsMode::WsDisorder,
            discord_fake: None,
            game_fake: None,
            interface: ANY_INTERFACE.to_string(),
            firewall_backend: FirewallBackend::Nftables,
        }
    }
}

impl Settings {
    pub fn load(paths: &AppPaths) -> Self {
        let mut settings = std::fs::read_to_string(&paths.settings_file)
            .ok()
            .and_then(|text| serde_json::from_str::<Self>(&text).ok())
            .unwrap_or_else(|| Self::detect_legacy(paths));

        settings.sanitize();
        settings
    }

    pub fn save(&self, paths: &AppPaths) -> Result<()> {
        if let Some(parent) = paths.settings_file.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("не удалось создать {}", parent.display()))?;
        }
        let text = serde_json::to_string_pretty(self)?;
        std::fs::write(&paths.settings_file, text).with_context(|| {
            format!(
                "не удалось записать настройки в {}",
                paths.settings_file.display()
            )
        })
    }

    /// Best-effort import of the official `utils/*.enabled` flags. Both files
    /// are optional: when neither exists the defaults apply, and the YouTube WS
    /// default is `ws-disorder` (the same fallback `service.bat` uses).
    fn detect_legacy(paths: &AppPaths) -> Self {
        let mut settings = Self::default();

        let youtube_flag = paths.utils.join("youtube_ws.enabled");
        if let Ok(text) = std::fs::read_to_string(&youtube_flag) {
            settings.youtube_ws = parse_youtube_ws_flag(&text);
        }

        let flag = paths.utils.join("game_filter.enabled");
        let Ok(text) = std::fs::read_to_string(&flag) else {
            return settings;
        };

        // The official script always writes `mode=`, `tcp=` and `udp=` lines,
        // so ranges must never imply a mode on their own. The GUI uses the
        // standard Flowseal range and only imports the selected mode.
        let mut mode = GameFilterMode::Disabled;
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();
            match key.as_str() {
                "mode" => {
                    mode = match value.to_ascii_lowercase().as_str() {
                        "all" | "tcp_udp" | "tcp+udp" => GameFilterMode::TcpUdp,
                        "tcp" => GameFilterMode::Tcp,
                        "udp" => GameFilterMode::Udp,
                        _ => GameFilterMode::Disabled,
                    };
                }
                "all" => mode = GameFilterMode::TcpUdp,
                _ => {}
            }
        }
        settings.game_filter = mode;
        settings
    }

    pub fn sanitize(&mut self) {
        if self.strategy.as_deref() == Some("") {
            self.strategy = None;
        }
        self.interface = normalize_interface(&self.interface);
    }

    /// Returns the interface to embed in firewall rules (`any` means no match).
    pub fn effective_interface(&self) -> &str {
        if self.interface.trim().eq_ignore_ascii_case(ANY_INTERFACE)
            || !is_valid_interface_name(self.interface.trim())
        {
            ANY_INTERFACE
        } else {
            self.interface.trim()
        }
    }

    pub fn game_filter_ports(&self) -> GameFilterPorts {
        // "12" is what service.bat uses for a disabled direction; port 12 is
        // never used by real traffic and keeps the nfqws2 command line valid.
        let tcp = match self.game_filter {
            GameFilterMode::Disabled | GameFilterMode::Udp => "12".to_string(),
            GameFilterMode::Tcp | GameFilterMode::TcpUdp => GAME_FILTER_PORTS.to_string(),
        };
        let udp = match self.game_filter {
            GameFilterMode::Disabled | GameFilterMode::Tcp => "12".to_string(),
            GameFilterMode::Udp | GameFilterMode::TcpUdp => GAME_FILTER_PORTS.to_string(),
        };
        let combined = match self.game_filter {
            GameFilterMode::Disabled => "12".to_string(),
            GameFilterMode::Tcp | GameFilterMode::Udp | GameFilterMode::TcpUdp => {
                GAME_FILTER_PORTS.to_string()
            }
        };
        GameFilterPorts { tcp, udp, combined }
    }
}

pub fn parse_ipset_mode(text: &str) -> IpsetMode {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        IpsetMode::Any
    } else if trimmed
        .lines()
        .any(|line| line.trim().starts_with("203.0.113.113/32"))
    {
        IpsetMode::None
    } else {
        IpsetMode::Loaded
    }
}

pub fn read_ipset_mode(paths: &AppPaths) -> IpsetMode {
    match std::fs::read_to_string(paths.lists.join("ipset-all.txt")) {
        Ok(text) => parse_ipset_mode(&text),
        Err(_) => IpsetMode::Loaded,
    }
}

/// Resolves the visible IPSet status from the selected mode and the actual
/// list file. An empty file is Flowseal's "all IPs" mode; "empty" is shown
/// only when the list mode is selected but no list has been loaded yet.
pub fn ipset_status(paths: &AppPaths, mode: IpsetMode) -> IpsetStatus {
    match mode {
        IpsetMode::Any => IpsetStatus::Any,
        IpsetMode::None => IpsetStatus::Disabled,
        IpsetMode::Loaded => {
            let loaded = std::fs::metadata(paths.lists.join("ipset-all.txt"))
                .map(|meta| meta.len() > 0)
                .unwrap_or(false);
            if loaded {
                IpsetStatus::Loaded
            } else {
                IpsetStatus::Empty
            }
        }
    }
}

pub fn write_ipset_file(path: &Path, text: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("не удалось создать {}", parent.display()))?;
    }
    std::fs::write(path, text).with_context(|| format!("не удалось записать {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_stored_in_lazy_gui_data_subdir() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path());
        assert_eq!(
            paths.settings_file,
            dir.path().join("gui_data").join("settings.json")
        );
        assert_eq!(
            paths.test_results_file,
            dir.path().join("gui_data").join("last_test_results.json")
        );

        // Reading a missing file must not create the writable folder.
        let _ = Settings::load(&paths);
        assert!(!paths.settings_file.parent().unwrap().exists());

        // The folder appears only when settings are actually saved.
        Settings::default().save(&paths).unwrap();
        assert!(paths.settings_file.is_file());
        assert!(Settings::load(&paths).strategy.is_none());
    }

    #[test]
    fn interface_and_backend_defaults_and_roundtrip() {
        let settings = Settings::default();
        assert_eq!(settings.interface, ANY_INTERFACE);
        assert_eq!(settings.firewall_backend, FirewallBackend::Nftables);

        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path());
        std::fs::create_dir_all(paths.settings_file.parent().unwrap()).unwrap();
        // Old settings files without the new fields stay valid.
        std::fs::write(&paths.settings_file, r#"{"strategy":"general"}"#).unwrap();
        let legacy = Settings::load(&paths);
        assert_eq!(legacy.interface, ANY_INTERFACE);
        assert_eq!(legacy.firewall_backend, FirewallBackend::Nftables);

        let mut custom = Settings::default();
        custom.interface = "enp42s0".to_string();
        custom.firewall_backend = FirewallBackend::Iptables;
        custom.save(&paths).unwrap();
        let saved = std::fs::read_to_string(&paths.settings_file).unwrap();
        assert!(saved.contains("\"interface\": \"enp42s0\""));
        assert!(saved.contains("\"firewall_backend\": \"iptables\""));
        let loaded = Settings::load(&paths);
        assert_eq!(loaded.interface, "enp42s0");
        assert_eq!(loaded.effective_interface(), "enp42s0");
        assert_eq!(loaded.firewall_backend, FirewallBackend::Iptables);
    }

    #[test]
    fn normalizes_interface_names() {
        assert_eq!(normalize_interface(" any "), ANY_INTERFACE);
        assert_eq!(normalize_interface("enp4s0"), "enp4s0");
        assert_eq!(normalize_interface("eth0; rm -rf /"), ANY_INTERFACE);
        assert_eq!(normalize_interface(""), ANY_INTERFACE);
        assert_eq!(
            normalize_interface("a-very-long-interface-name"),
            ANY_INTERFACE
        );
        let interfaces = available_interfaces();
        assert_eq!(interfaces.first().map(String::as_str), Some(ANY_INTERFACE));
    }

    #[test]
    fn game_filter_switches() {
        let mut settings = Settings::default();
        settings.game_filter = GameFilterMode::TcpUdp;
        let ports = settings.game_filter_ports();
        assert_eq!(ports.tcp, GAME_FILTER_PORTS);
        assert_eq!(ports.udp, GAME_FILTER_PORTS);
        assert_eq!(ports.combined, GAME_FILTER_PORTS);

        settings.game_filter = GameFilterMode::Tcp;
        let ports = settings.game_filter_ports();
        assert_eq!(ports.tcp, GAME_FILTER_PORTS);
        assert_eq!(ports.udp, "12");

        settings.game_filter = GameFilterMode::Udp;
        let ports = settings.game_filter_ports();
        assert_eq!(ports.tcp, "12");
        assert_eq!(ports.udp, GAME_FILTER_PORTS);

        settings.game_filter = GameFilterMode::Disabled;
        let ports = settings.game_filter_ports();
        assert_eq!(ports.tcp, "12");
        assert_eq!(ports.udp, "12");
        assert_eq!(ports.combined, "12");
    }

    #[test]
    fn imports_official_game_filter_flags() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path());
        std::fs::create_dir_all(&paths.utils).unwrap();
        let flag = paths.utils.join("game_filter.enabled");

        std::fs::write(&flag, "mode=disabled\ntcp=2000-3000\nudp=4000-5000\n").unwrap();
        let settings = Settings::load(&paths);
        assert_eq!(settings.game_filter, GameFilterMode::Disabled);

        std::fs::write(&flag, "mode=all\ntcp=2000-3000\nudp=4000-5000\n").unwrap();
        let settings = Settings::load(&paths);
        assert_eq!(settings.game_filter, GameFilterMode::TcpUdp);
    }

    #[test]
    fn reports_ipset_status_for_each_mode() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path());
        std::fs::create_dir_all(&paths.lists).unwrap();
        let list = paths.lists.join("ipset-all.txt");

        // Empty file is Flowseal's "all IPs" mode.
        std::fs::write(&list, "").unwrap();
        assert_eq!(ipset_status(&paths, IpsetMode::Any), IpsetStatus::Any);
        assert!(IpsetStatus::Any.is_active());
        assert_eq!(ipset_status(&paths, IpsetMode::Loaded), IpsetStatus::Empty);
        assert!(!IpsetStatus::Empty.is_active());

        // List mode with a populated file is loaded and active.
        std::fs::write(&list, "1.2.3.4/32\n").unwrap();
        assert_eq!(ipset_status(&paths, IpsetMode::Loaded), IpsetStatus::Loaded);
        assert!(IpsetStatus::Loaded.is_active());

        // Missing file under list mode is still reported as empty.
        std::fs::remove_file(&list).unwrap();
        assert_eq!(ipset_status(&paths, IpsetMode::Loaded), IpsetStatus::Empty);

        assert_eq!(ipset_status(&paths, IpsetMode::None), IpsetStatus::Disabled);
        assert!(!IpsetStatus::Disabled.is_active());
    }

    #[test]
    fn youtube_ws_clean_start_defaults_to_ws_disorder() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path());

        // No settings.json and no utils/youtube_ws.enabled yet: the official
        // service.bat fallback is ws-disorder and the GUI must match it.
        let settings = Settings::load(&paths);
        assert_eq!(settings.youtube_ws, YoutubeWsMode::WsDisorder);

        // With only the official flag present, its mode is imported.
        std::fs::create_dir_all(&paths.utils).unwrap();
        std::fs::write(
            paths.utils.join("youtube_ws.enabled"),
            "mode=ws-disorder2\n",
        )
        .unwrap();
        assert_eq!(
            Settings::load(&paths).youtube_ws,
            YoutubeWsMode::WsDisorder2
        );

        std::fs::write(paths.utils.join("youtube_ws.enabled"), "mode=ws-fake\n").unwrap();
        assert_eq!(Settings::load(&paths).youtube_ws, YoutubeWsMode::WsFake);

        // service.bat writes CRLF; both endings stay readable.
        std::fs::write(
            paths.utils.join("youtube_ws.enabled"),
            "mode=ws-disorder\r\n",
        )
        .unwrap();
        assert_eq!(Settings::load(&paths).youtube_ws, YoutubeWsMode::WsDisorder);
    }

    #[test]
    fn youtube_ws_defaults_to_ws_disorder_and_parses_known_modes() {
        assert_eq!(Settings::default().youtube_ws, YoutubeWsMode::WsDisorder);
        assert_eq!(parse_youtube_ws_mode("ws-fake"), YoutubeWsMode::WsFake);
        assert_eq!(
            parse_youtube_ws_mode("WS-DISORDER"),
            YoutubeWsMode::WsDisorder
        );
        assert_eq!(
            parse_youtube_ws_mode("ws-disorder2"),
            YoutubeWsMode::WsDisorder2
        );
        assert_eq!(parse_youtube_ws_mode("nonsense"), YoutubeWsMode::Disabled);

        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path());
        std::fs::create_dir_all(paths.settings_file.parent().unwrap()).unwrap();
        std::fs::write(
            &paths.settings_file,
            r#"{"youtube_ws": "ws-fake", "strategy": "general"}"#,
        )
        .unwrap();
        let settings = Settings::load(&paths);
        assert_eq!(settings.youtube_ws, YoutubeWsMode::WsFake);

        std::fs::write(&paths.settings_file, r#"{"youtube_ws": "broken"}"#).unwrap();
        let settings = Settings::load(&paths);
        assert_eq!(settings.youtube_ws, YoutubeWsMode::Disabled);

        let mut settings = Settings::default();
        settings.youtube_ws = YoutubeWsMode::WsDisorder2;
        settings.save(&paths).unwrap();
        let saved = std::fs::read_to_string(&paths.settings_file).unwrap();
        assert!(saved.contains("\"youtube_ws\": \"ws-disorder2\""));
        assert_eq!(
            Settings::load(&paths).youtube_ws,
            YoutubeWsMode::WsDisorder2
        );
    }
}
