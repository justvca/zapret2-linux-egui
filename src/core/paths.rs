use std::path::{Path, PathBuf};

/// Default cache/installation root on Linux.
///
/// `nfqws2` drops privileges and loses `CAP_DAC_OVERRIDE`, so its working
/// lists, Lua scripts and payload blobs must be reachable by a process that no
/// longer has the right to traverse a private home directory. `/var/cache` is
/// world-traversable and is the same location the reference Linux wrapper uses.
pub const DEFAULT_ROOT: &str = "/var/cache/zapret2";

/// Resolves all directories used by zapret.
///
/// `ZAPRET2_ROOT` (or `ZAPRET2_CACHE_DIR`) overrides the root for development
/// and tests. Otherwise the application installs its runtime resources into
/// `/var/cache/zapret2` so that `nfqws2` can read them after dropping root
/// privileges.
#[derive(Debug, Clone)]
pub struct AppPaths {
    pub root: PathBuf,
    pub bin: PathBuf,
    pub lists: PathBuf,
    pub lua: PathBuf,
    pub utils: PathBuf,
    pub strategies: PathBuf,
    pub settings_file: PathBuf,
    pub test_results_file: PathBuf,
}

impl AppPaths {
    pub fn resolve() -> Self {
        let override_root = std::env::var("ZAPRET2_ROOT")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| {
                std::env::var("ZAPRET2_CACHE_DIR")
                    .ok()
                    .filter(|value| !value.trim().is_empty())
            })
            .map(PathBuf::from);

        let root = override_root.unwrap_or_else(|| PathBuf::from(DEFAULT_ROOT));
        Self::from_root(root)
    }

    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let gui_data = root.join("gui_data");
        Self {
            bin: root.join("bin"),
            lists: root.join("lists"),
            lua: root.join("lua"),
            utils: root.join("utils"),
            strategies: root.join("strategies"),
            settings_file: gui_data.join("settings.json"),
            test_results_file: gui_data.join("last_test_results.json"),
            root,
        }
    }

    pub fn nfqws2(&self) -> PathBuf {
        self.bin.join("nfqws2")
    }

    pub fn is_installed(&self) -> bool {
        self.nfqws2().is_file()
    }
}

/// Returns true when the given directory exists and can be written by the
/// current user. Used before deciding whether a privileged mkdir/chown is
/// needed for the cache root.
pub fn is_writable_dir(path: &Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    let probe = path.join(format!(".zapret2-write-test-{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}
