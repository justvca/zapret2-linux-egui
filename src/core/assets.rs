use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use super::settings::{self, GameFilterMode, IpsetMode, Settings};
use super::AppPaths;

pub const IPSET_URL: &str =
    "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/refs/heads/main/.service/ipset-service.txt";
pub const LIST_GENERAL_URL: &str =
    "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/refs/heads/main/lists/list-general.txt";
/// Managed domain block for `/etc/hosts`
/// (Flowseal 2.0.0 menu item `10. Update Hosts File`).
pub const HOSTS_URL: &str =
    "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/refs/heads/main/.service/hosts";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeKind {
    Discord,
    Game,
}

impl FakeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Discord => "Discord UDP",
            Self::Game => "Game UDP",
        }
    }

    pub fn active_name(self) -> &'static str {
        match self {
            Self::Discord => "ACTIVE_DISCORD_UDP.bin",
            Self::Game => "ACTIVE_GAME_UDP.bin",
        }
    }
}

/// All selectable fakes in `bin/`, excluding the two active copies.
pub fn list_fakes(paths: &AppPaths) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(&paths.bin) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            if !path.is_file() {
                return None;
            }
            if !path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
            {
                return None;
            }
            let name = path.file_name()?.to_str()?.to_string();
            if name.to_ascii_uppercase().starts_with("ACTIVE_") {
                None
            } else {
                Some(name)
            }
        })
        .collect();
    names.sort_by_key(|name| name.to_ascii_lowercase());
    names
}

pub fn active_path(paths: &AppPaths, kind: FakeKind) -> PathBuf {
    paths.bin.join(kind.active_name())
}

/// Finds which candidate is byte-identical to the active fake.
pub fn current_fake(paths: &AppPaths, kind: FakeKind) -> Option<String> {
    let active = std::fs::read(active_path(paths, kind)).ok()?;
    for name in list_fakes(paths) {
        let candidate = match std::fs::read(paths.bin.join(&name)) {
            Ok(bytes) => bytes,
            Err(_) => continue,
        };
        if candidate == active {
            return Some(name);
        }
    }
    None
}

/// Copies a `.bin` file over the active fake used by the strategy.
pub fn set_fake(paths: &AppPaths, kind: FakeKind, candidate: &str) -> Result<()> {
    let candidate_path = safe_bin_child(paths, candidate)?;
    if !candidate_path.is_file() {
        bail!("файл фейка не найден: {}", candidate_path.display());
    }
    let target = active_path(paths, kind);
    let data = std::fs::read(&candidate_path)
        .with_context(|| format!("не удалось прочитать {}", candidate_path.display()))?;
    std::fs::write(&target, data)
        .with_context(|| format!("не удалось обновить {}", target.display()))?;
    Ok(())
}

fn safe_bin_child(paths: &AppPaths, name: &str) -> Result<PathBuf> {
    if name.is_empty() || name.contains(['/', '\\', ':', '\0']) || name == "." || name == ".." {
        bail!("недопустимое имя файла: {name}");
    }
    Ok(paths.bin.join(name))
}

pub fn ipset_mode(paths: &AppPaths) -> IpsetMode {
    settings::read_ipset_mode(paths)
}

fn ensure_list_file(path: &Path, contents: &str) -> Result<()> {
    if path.is_file() {
        return Ok(());
    }
    std::fs::write(path, contents).with_context(|| format!("не удалось создать {}", path.display()))
}

/// Creates the optional `-user` lists exactly like `service.bat load_user_lists`.
///
/// Flowseal strategies always pass `--hostlist=...-user.txt` and
/// `--ipset-exclude=...-user.txt`. If those files are missing nfqws2 fails while
/// registering the lists and exits immediately after launch.
pub fn ensure_user_lists(paths: &AppPaths) -> Result<()> {
    std::fs::create_dir_all(&paths.lists)
        .with_context(|| format!("не удалось создать {}", paths.lists.display()))?;
    ensure_list_file(
        &paths.lists.join("ipset-exclude-user.txt"),
        "203.0.113.113/32\n",
    )?;
    ensure_list_file(
        &paths.lists.join("list-general-user.txt"),
        "# Never leave this file empty\ndomain.example.abc\n",
    )?;
    ensure_list_file(
        &paths.lists.join("list-exclude-user.txt"),
        "domain.example.abc\n",
    )?;
    Ok(())
}

/// Applies one of the three Flowseal IPSet modes in the same way service.bat
/// does, keeping `ipset-all.txt.backup` intact.
pub fn apply_ipset(paths: &AppPaths, mode: IpsetMode) -> Result<()> {
    let list = paths.lists.join("ipset-all.txt");
    let backup = paths.lists.join("ipset-all.txt.backup");
    let current = ipset_mode(paths);

    match mode {
        IpsetMode::Loaded => {
            if current == IpsetMode::Loaded {
                return Ok(());
            }
            if !backup.is_file() {
                bail!("Резервная копия IPSet отсутствует. Сначала загрузите список или восстановите его вручную.");
            }
            let data = std::fs::read(&backup)
                .with_context(|| format!("не удалось прочитать {}", backup.display()))?;
            std::fs::write(&list, data)
                .with_context(|| format!("не удалось восстановить {}", list.display()))?;
        }
        IpsetMode::None => {
            backup_if_loaded(&list, &backup, current)?;
            settings::write_ipset_file(&list, "203.0.113.113/32\n")?;
        }
        IpsetMode::Any => {
            backup_if_loaded(&list, &backup, current)?;
            settings::write_ipset_file(&list, "")?;
        }
    }
    Ok(())
}

fn backup_if_loaded(list: &Path, backup: &Path, current: IpsetMode) -> Result<()> {
    if current != IpsetMode::Loaded {
        return Ok(());
    }
    let data = std::fs::read(list).unwrap_or_default();
    if data.is_empty() {
        return Ok(());
    }
    std::fs::write(backup, data).with_context(|| {
        format!(
            "не удалось сохранить резервную копию IPSet в {}",
            backup.display()
        )
    })?;
    Ok(())
}

/// Mirrors the GUI's game filter choice into the official `.bat` flag file so
/// both front-ends stay consistent.
pub fn sync_game_filter_flag(paths: &AppPaths, settings: &Settings) -> Result<()> {
    std::fs::create_dir_all(&paths.utils)
        .with_context(|| format!("не удалось создать {}", paths.utils.display()))?;
    let path = paths.utils.join("game_filter.enabled");
    let mode = match settings.game_filter {
        GameFilterMode::Disabled => "disabled",
        GameFilterMode::TcpUdp => "all",
        GameFilterMode::Tcp => "tcp",
        GameFilterMode::Udp => "udp",
    };
    // Keep the exact layout used by service.bat so both front-ends can edit
    // the same file without losing custom port ranges.
    let text = format!(
        "mode={mode}\ntcp={}\nudp={}\n",
        settings.game_filter_tcp, settings.game_filter_udp
    );
    std::fs::write(&path, text).with_context(|| format!("не удалось записать {}", path.display()))
}

/// Mirrors the GUI's YouTube WS mode into `utils/youtube_ws.enabled`, the same
/// file `service.bat` reads in `:youtube_ws_status`.
///
/// The official script parses the file with
/// `findstr /i /r /x /c:"mode=[a-z][a-z0-9-]*"`, which only matches
/// CRLF-terminated lines. A single `mode=<value>` line with a Windows line
/// ending is therefore required, exactly as `service.bat` writes it.
pub fn sync_youtube_ws_flag(paths: &AppPaths, settings: &Settings) -> Result<()> {
    std::fs::create_dir_all(&paths.utils)
        .with_context(|| format!("не удалось создать {}", paths.utils.display()))?;
    let path = paths.utils.join("youtube_ws.enabled");
    let text = format!("mode={}\r\n", settings.youtube_ws.as_str());
    std::fs::write(&path, text).with_context(|| format!("не удалось записать {}", path.display()))
}

/// Downloads a URL and returns its body, rejecting unexpectedly small files.
async fn fetch_bytes(client: &reqwest::Client, url: &str, min_bytes: usize) -> Result<Vec<u8>> {
    let response = client
        .get(url)
        .header(reqwest::header::CACHE_CONTROL, "no-cache")
        .send()
        .await
        .with_context(|| format!("запрос не выполнен: {url}"))?
        .error_for_status()
        .with_context(|| format!("сервер вернул ошибку: {url}"))?;
    let bytes = response
        .bytes()
        .await
        .with_context(|| format!("не удалось прочитать ответ: {url}"))?;
    if bytes.len() < min_bytes {
        bail!("загруженный файл неожиданно мал ({} байт)", bytes.len());
    }
    Ok(bytes.to_vec())
}

/// Downloads a list and writes it atomically (temp file + rename).
async fn download(
    client: &reqwest::Client,
    url: &str,
    destination: &Path,
    min_bytes: usize,
) -> Result<usize> {
    let bytes = fetch_bytes(client, url, min_bytes).await?;

    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temp = destination.with_extension("download");
    std::fs::write(&temp, &bytes)
        .with_context(|| format!("не удалось записать {}", temp.display()))?;
    // `rename` atomically replaces the destination on Unix.
    std::fs::rename(&temp, destination)
        .with_context(|| format!("не удалось заменить {}", destination.display()))?;
    Ok(bytes.len())
}

pub async fn update_ipset(client: &reqwest::Client, paths: &AppPaths) -> Result<String> {
    let list = paths.lists.join("ipset-all.txt");
    let backup = paths.lists.join("ipset-all.txt.backup");

    if ipset_mode(paths) == IpsetMode::Loaded {
        if let Ok(data) = std::fs::read(&list) {
            if !data.is_empty() {
                let _ = std::fs::write(&backup, data);
            }
        }
    }

    let size = download(client, IPSET_URL, &list, 1024).await?;
    Ok(format!(
        "ipset-all.txt обновлён ({:.1} KiB)",
        size as f64 / 1024.0
    ))
}

pub async fn update_list_general(client: &reqwest::Client, paths: &AppPaths) -> Result<String> {
    let list = paths.lists.join("list-general.txt");
    let size = download(client, LIST_GENERAL_URL, &list, 16).await?;
    Ok(format!(
        "list-general.txt обновлён ({:.1} KiB)",
        size as f64 / 1024.0
    ))
}

pub async fn update_all(client: &reqwest::Client, paths: &AppPaths) -> Result<Vec<String>> {
    let ipset = update_ipset(client, paths).await?;
    let general = update_list_general(client, paths).await?;
    Ok(vec![ipset, general])
}

/// Start/end markers of the block managed by this GUI inside the system hosts
/// file. Everything outside the markers (and every line that does not map a
/// Flowseal domain) is preserved.
const HOSTS_BLOCK_START: &str = "# >>> Flowseal hosts block (zapret2-gui) >>>";
const HOSTS_BLOCK_END: &str = "# <<< Flowseal hosts block (zapret2-gui) <<<";

pub fn hosts_path() -> std::path::PathBuf {
    std::path::PathBuf::from("/etc/hosts")
}

/// Downloads the current Flowseal hosts block, saves `hosts.bak` and replaces
/// only the managed entries. User lines for unrelated domains are kept.
pub async fn update_hosts(client: &reqwest::Client, _paths: &AppPaths) -> Result<String> {
    let bytes = fetch_bytes(client, HOSTS_URL, 64).await?;
    let block = String::from_utf8_lossy(&bytes)
        .trim_start_matches('\u{feff}')
        .to_string();
    // Reading/merging and especially `pkexec install` are blocking; run them
    // on a worker so the UI stays responsive while the password prompt is up.
    blocking_io(move || apply_hosts_block(&block)).await
}

fn apply_hosts_block(block: &str) -> Result<String> {
    let hosts = hosts_path();
    let current = std::fs::read(&hosts).unwrap_or_default();
    let merged = merge_hosts_block(&current, block);

    if merged == current {
        return Ok("Файл hosts уже содержит актуальный блок Flowseal".to_string());
    }

    let backup = hosts.with_file_name("hosts.bak");
    let mut files = Vec::new();
    if hosts.is_file() {
        files.push(super::privileged::SystemFileWrite {
            path: backup.to_string_lossy().to_string(),
            data: current,
            mode: "0644".to_string(),
        });
    }
    files.push(super::privileged::SystemFileWrite {
        path: hosts.to_string_lossy().to_string(),
        data: merged,
        mode: "0644".to_string(),
    });

    super::privileged::invoke(super::privileged::PrivilegedOp::WriteSystemFiles { files })
        .with_context(|| format!("не удалось записать {}", hosts.display()))?;

    let entries = block
        .lines()
        .filter(|line| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#')
        })
        .count();
    Ok(format!(
        "Файл hosts обновлён: {entries} записей · резервная копия {}",
        backup.display()
    ))
}

/// Replaces the managed block in `current` with `block`.
///
/// Lines are handled as raw bytes so ANSI comments written by other tools are
/// not re-encoded. Any existing mapping for a hostname managed by Flowseal is
/// removed (including blocks copied manually before the GUI added markers),
/// while every other user line stays untouched.
fn merge_hosts_block(current: &[u8], block: &str) -> Vec<u8> {
    use std::collections::HashSet;

    let block_lines: Vec<&str> = block
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let managed: HashSet<String> = block_lines
        .iter()
        .filter(|line| !line.starts_with('#'))
        .flat_map(|line| line.split_whitespace().skip(1))
        .map(|host| host.to_ascii_lowercase())
        .collect();

    let start = HOSTS_BLOCK_START.as_bytes();
    let end = HOSTS_BLOCK_END.as_bytes();

    let mut kept: Vec<Vec<u8>> = Vec::new();
    let mut inside_block = false;
    for raw in current.split(|byte| *byte == b'\n') {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        let trimmed = line.trim_ascii();
        if trimmed == start {
            inside_block = true;
            continue;
        }
        if trimmed == end {
            inside_block = false;
            continue;
        }
        if inside_block {
            continue;
        }
        if is_managed_hosts_line(trimmed, &managed) {
            continue;
        }
        kept.push(line.to_vec());
    }
    while kept.last().is_some_and(|line| line.is_empty()) {
        kept.pop();
    }

    let mut output = Vec::with_capacity(current.len() + block.len() + 128);
    for line in &kept {
        output.extend_from_slice(line);
        output.push(b'\n');
    }
    output.extend_from_slice(start);
    output.push(b'\n');
    for line in &block_lines {
        output.extend_from_slice(line.as_bytes());
        output.push(b'\n');
    }
    output.extend_from_slice(end);
    output.push(b'\n');
    output
}

fn is_managed_hosts_line(line: &[u8], managed: &std::collections::HashSet<String>) -> bool {
    if line.is_empty() || line[0] == b'#' {
        return false;
    }
    let Ok(text) = std::str::from_utf8(line) else {
        return false;
    };
    let mut parts = text.split_whitespace();
    if parts.next().is_none() {
        return false;
    }
    parts.any(|host| managed.contains(&host.to_ascii_lowercase()))
}


/// Pinned runtime release of `nfqws2` for Linux x86_64.
pub const RUNTIME_TAG: &str = "v1.0.8";
pub const RUNTIME_URL: &str =
    "https://github.com/bol-van/zapret2/releases/download/v1.0.8/zapret2-v1.0.8.tar.gz";
pub const RUNTIME_ARCHIVE_ROOT: &str = "zapret2-v1.0.8";
/// Pinned Flowseal release that carries `bin/`, `lists/`, `lua/` and `utils/`.
pub const STRATEGIES_TAG: &str = "2.0.0";
pub const STRATEGIES_URL: &str = "https://github.com/Flowseal/zapret-discord-youtube/releases/download/2.0.0/zapret-discord-youtube-2.0.0.zip";

fn has_strategies(paths: &AppPaths) -> bool {
    let has_strategy_bat = |dir: &Path, general_only: bool| {
        std::fs::read_dir(dir)
            .map(|entries| {
                entries.flatten().any(|entry| {
                    let path = entry.path();
                    if !path.is_file() {
                        return false;
                    }
                    if !path
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("bat"))
                    {
                        return false;
                    }
                    let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
                        return false;
                    };
                    if stem.eq_ignore_ascii_case("service") {
                        return false;
                    }
                    !general_only || stem.to_ascii_lowercase().starts_with("general")
                })
            })
            .unwrap_or(false)
    };
    // Mirrors `strategies::strategy_files`: a dedicated `strategies/` directory
    // wins when it contains launchers, otherwise `general*.bat` in the root.
    let has_bat = has_strategy_bat(&paths.strategies, false)
        || has_strategy_bat(&paths.root, true);
    let has_lua = paths.lua.join("zapret-lib.lua").is_file();
    let has_lists = paths.lists.join("list-general.txt").is_file();
    let has_fake = paths.bin.join("ACTIVE_DISCORD_UDP.bin").is_file();
    has_bat && has_lua && has_lists && has_fake
}

fn unpack_zip_filtered(archive_path: &Path, destination: &Path) -> Result<()> {
    use std::io::Read;
    let file = std::fs::File::open(archive_path)
        .with_context(|| format!("не удалось открыть {}", archive_path.display()))?;
    let mut archive = zip::ZipArchive::new(file)
        .with_context(|| format!("не удалось прочитать архив {}", archive_path.display()))?;

    std::fs::create_dir_all(destination)
        .with_context(|| format!("не удалось создать {}", destination.display()))?;

    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .with_context(|| format!("повреждённый zip-архив {}", archive_path.display()))?;
        let Some(enclosed) = entry.enclosed_name() else {
            continue;
        };
        // The Flowseal archive wraps everything in one top-level directory.
        let relative: PathBuf = enclosed
            .components()
            .skip(1)
            .collect::<PathBuf>();
        if relative.as_os_str().is_empty() {
            continue;
        }
        let dest = destination.join(&relative);
        if entry.is_dir() {
            let _ = std::fs::create_dir_all(&dest);
            continue;
        }
        let name = relative
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        // Skip Windows-only executables and libraries shipped by Flowseal.
        if name.ends_with(".exe") || name.ends_with(".dll") || name.ends_with(".sys") {
            continue;
        }
        // Only keep the directories/files this GUI uses.
        let first = relative
            .components()
            .next()
            .and_then(|component| component.as_os_str().to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let wanted = first == "bin"
            || first == "lists"
            || first == "lua"
            || first == "utils"
            || (first.starts_with("general") && first.ends_with(".bat"));
        if !wanted {
            continue;
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut bytes = Vec::with_capacity(entry.size() as usize);
        entry
            .read_to_end(&mut bytes)
            .with_context(|| format!("не удалось распаковать {}", relative.display()))?;
        std::fs::write(&dest, bytes)
            .with_context(|| format!("не удалось записать {}", dest.display()))?;
    }
    Ok(())
}

fn unpack_tar_gz_nfqws2(archive_path: &Path, destination: &Path) -> Result<()> {
    let file = std::fs::File::open(archive_path)
        .with_context(|| format!("не удалось открыть {}", archive_path.display()))?;
    let decoder = flate2::read::GzDecoder::new(file);
    let mut archive = tar::Archive::new(decoder);
    archive
        .unpack(destination)
        .with_context(|| format!("не удалось распаковать {}", archive_path.display()))?;
    Ok(())
}

fn find_file_recursive(dir: &Path, file_name: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_file_recursive(&path, file_name) {
                return Some(found);
            }
        } else if path.file_name().and_then(|name| name.to_str()) == Some(file_name) {
            return Some(path);
        }
    }
    None
}

/// Runs blocking filesystem/privileged work off the async executor so the UI
/// stays responsive while `pkexec` is waiting for authentication.
async fn blocking_io<T, F>(f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .context("фоновая задача завершилась с ошибкой")?
}

/// Downloads and installs `nfqws2` (Linux x86_64) into `<root>/bin/nfqws2`.
pub async fn install_runtime(client: &reqwest::Client, paths: &AppPaths) -> Result<String> {
    let root = paths.root.clone();
    blocking_io(move || super::elevate::ensure_writable_root(&root)).await?;
    let bytes = fetch_bytes(client, RUNTIME_URL, 1024).await?;
    let paths = paths.clone();
    blocking_io(move || {
        let tmp_dir = paths.root.join(".tmp_runtime_download");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir)
            .with_context(|| format!("не удалось создать {}", tmp_dir.display()))?;
        let archive_path = tmp_dir.join(format!("zapret2-{RUNTIME_TAG}.tar.gz"));
        std::fs::write(&archive_path, &bytes)
            .with_context(|| format!("не удалось записать {}", archive_path.display()))?;

        let unpack_dir = tmp_dir.join("unpack");
        std::fs::create_dir_all(&unpack_dir)?;
        unpack_tar_gz_nfqws2(&archive_path, &unpack_dir)?;
        let binaries = unpack_dir
            .join(RUNTIME_ARCHIVE_ROOT)
            .join("binaries")
            .join("linux-x86_64");
        let source = if binaries.join("nfqws2").is_file() {
            binaries.join("nfqws2")
        } else {
            find_file_recursive(&unpack_dir, "nfqws2")
                .with_context(|| "в архиве zapret2 не найден nfqws2 для linux-x86_64")?
        };

        std::fs::create_dir_all(&paths.bin)
            .with_context(|| format!("не удалось создать {}", paths.bin.display()))?;
        let destination = paths.nfqws2();
        std::fs::copy(&source, &destination)
            .with_context(|| format!("не удалось установить {}", destination.display()))?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o755))
                .with_context(|| format!("не удалось выставить права {}", destination.display()))?;
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
        super::elevate::make_world_readable(&paths.root);
        Ok(format!("nfqws2 {RUNTIME_TAG} установлен: {}", destination.display()))
    })
    .await
}

/// Downloads Flowseal `2.0.0` strategies/resources into the cache root.
pub async fn install_strategies(client: &reqwest::Client, paths: &AppPaths) -> Result<String> {
    let root = paths.root.clone();
    blocking_io(move || super::elevate::ensure_writable_root(&root)).await?;
    let bytes = fetch_bytes(client, STRATEGIES_URL, 1024).await?;
    let paths = paths.clone();
    blocking_io(move || {
        let tmp_path = paths.root.join(".tmp_strategies.zip");
        std::fs::write(&tmp_path, &bytes)
            .with_context(|| format!("не удалось записать {}", tmp_path.display()))?;
        unpack_zip_filtered(&tmp_path, &paths.root)?;
        let _ = std::fs::remove_file(&tmp_path);
        ensure_user_lists(&paths)?;
        super::elevate::make_world_readable(&paths.root);
        Ok(format!("Ресурсы Flowseal {STRATEGIES_TAG} установлены в {}", paths.root.display()))
    })
    .await
}

/// Ensures `nfqws2` and the Flowseal resources exist before the UI starts.
/// Missing pieces are downloaded automatically on first launch.
pub async fn bootstrap(client: &reqwest::Client, paths: &AppPaths) -> Result<Vec<String>> {
    let root = paths.root.clone();
    blocking_io(move || super::elevate::ensure_writable_root(&root)).await?;
    let mut messages = Vec::new();
    if !paths.is_installed() {
        messages.push(install_runtime(client, paths).await?);
    }
    if !has_strategies(paths) {
        messages.push(install_strategies(client, paths).await?);
    }
    let paths = paths.clone();
    blocking_io(move || {
        ensure_user_lists(&paths)?;
        super::elevate::make_world_readable(&paths.root);
        Ok(())
    })
    .await?;
    Ok(messages)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::settings::parse_ipset_mode;

    #[test]
    fn detects_ipset_modes() {
        assert_eq!(parse_ipset_mode(""), IpsetMode::Any);
        assert_eq!(parse_ipset_mode("203.0.113.113/32\n"), IpsetMode::None);
        assert_eq!(parse_ipset_mode("1.2.3.4/32\n"), IpsetMode::Loaded);
    }

    #[test]
    fn rejects_path_traversal_for_fakes() {
        let paths = AppPaths::from_root("/tmp/zapret-test");
        assert!(safe_bin_child(&paths, "../evil.bin").is_err());
        assert!(safe_bin_child(&paths, "ok.bin").is_ok());
    }

    #[test]
    fn creates_missing_user_lists_without_overwriting() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path());

        ensure_user_lists(&paths).unwrap();
        for name in [
            "ipset-exclude-user.txt",
            "list-general-user.txt",
            "list-exclude-user.txt",
        ] {
            assert!(paths.lists.join(name).is_file(), "{name} was not created");
        }

        let custom = paths.lists.join("list-exclude-user.txt");
        std::fs::write(&custom, "keep.me\n").unwrap();
        ensure_user_lists(&paths).unwrap();
        assert_eq!(std::fs::read_to_string(&custom).unwrap(), "keep.me\n");
    }

    #[test]
    fn hosts_merge_keeps_user_lines_and_replaces_managed_block() {
        let block = "149.154.167.220 telegram.org\n149.154.167.220 t.me\n";
        let current = "# my hosts\r\n127.0.0.1 localhost\r\n149.154.167.220 telegram.org\r\n10.0.0.5 router.lan\r\n";
        let merged = merge_hosts_block(current.as_bytes(), block);
        let text = String::from_utf8(merged).unwrap();

        assert!(text.contains("127.0.0.1 localhost"));
        assert!(text.contains("10.0.0.5 router.lan"));
        assert!(text.contains(HOSTS_BLOCK_START));
        assert!(text.contains("149.154.167.220 t.me"));
        // Linux hosts file: normalized to LF, no CRLF left behind.
        assert!(!text.contains('\r'));
        // The stale mapping outside the markers was replaced, not duplicated.
        assert_eq!(text.matches("149.154.167.220 telegram.org").count(), 1);
    }

    #[test]
    fn hosts_merge_is_idempotent() {
        let block = "149.154.167.220 telegram.org\n162.159.138.232 discord.com\n";
        let once = merge_hosts_block(b"# user line\n127.0.0.1 localhost\n", block);
        let twice = merge_hosts_block(&once, block);
        assert_eq!(once, twice);
        assert_eq!(
            String::from_utf8(once)
                .unwrap()
                .matches("162.159.138.232 discord.com")
                .count(),
            1
        );
    }

    #[test]
    fn has_strategies_accepts_root_bats_and_strategies_dir() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path());
        std::fs::create_dir_all(&paths.lua).unwrap();
        std::fs::create_dir_all(&paths.lists).unwrap();
        std::fs::create_dir_all(&paths.bin).unwrap();
        std::fs::write(paths.lua.join("zapret-lib.lua"), "-- lua\n").unwrap();
        std::fs::write(paths.lists.join("list-general.txt"), "example.com\n").unwrap();
        std::fs::write(paths.bin.join("ACTIVE_DISCORD_UDP.bin"), b"blob").unwrap();

        let root_bat = dir.path().join("general.bat");
        std::fs::write(&root_bat, "echo root\n").unwrap();
        assert!(has_strategies(&paths));

        // A dedicated strategies/ directory works without root-level bats.
        std::fs::remove_file(&root_bat).unwrap();
        assert!(!has_strategies(&paths));
        std::fs::create_dir_all(&paths.strategies).unwrap();
        std::fs::write(paths.strategies.join("service.bat"), "echo helper\n").unwrap();
        assert!(!has_strategies(&paths));
        std::fs::write(paths.strategies.join("general (ALT).bat"), "echo alt\n").unwrap();
        assert!(has_strategies(&paths));
    }

    #[test]
    fn youtube_ws_flag_uses_service_bat_layout() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path());
        let mut settings = Settings::default();
        settings.youtube_ws = settings::YoutubeWsMode::WsDisorder2;
        sync_youtube_ws_flag(&paths, &settings).unwrap();
        assert_eq!(
            std::fs::read_to_string(paths.utils.join("youtube_ws.enabled")).unwrap(),
            "mode=ws-disorder2\r\n"
        );
    }
}
