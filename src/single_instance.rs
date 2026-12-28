//! Single-instance protection for Linux.
//!
//! A per-user `flock` lock file guards the process: the first copy owns the
//! lock, later copies write an activation marker (so the running window is
//! restored on the next UI poll), notify the user when possible and exit.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::Command;

/// Title used for the main window.
pub const WINDOW_TITLE: &str = "Zapret 2 GUI";

const MESSAGE_TEXT: &str = "Программа уже запущена.";

fn uid() -> u32 {
    // SAFETY: getuid has no preconditions and never fails.
    unsafe { libc::getuid() }
}

fn runtime_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        let dir = PathBuf::from(dir);
        if !dir.as_os_str().is_empty() && dir.is_dir() {
            return dir;
        }
    }
    std::env::temp_dir()
}

fn lock_path() -> PathBuf {
    runtime_dir().join(format!("zapret2-gui-{}.lock", uid()))
}

fn activation_path() -> PathBuf {
    runtime_dir().join(format!("zapret2-gui-{}.activate", uid()))
}

/// Owns the single-instance lock file for the lifetime of the process.
#[derive(Debug)]
pub struct SingleInstance {
    _file: Option<File>,
}

impl SingleInstance {
    /// Acquires the lock or activates the already running copy and exits.
    pub fn acquire() -> Self {
        match Self::try_acquire() {
            Some(instance) => instance,
            None => {
                request_activation();
                notify_already_running();
                std::process::exit(0);
            }
        }
    }

    /// Acquires the lock without side effects. Returns `None` when another
    /// instance holds it.
    pub fn try_acquire() -> Option<Self> {
        let path = lock_path();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .ok()?;

        // SAFETY: `flock` operates on the valid descriptor owned by `file`.
        let locked = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if locked != 0 {
            return None;
        }

        let _ = file.set_len(0);
        let _ = writeln!(file, "{}", std::process::id());
        let _ = file.flush();
        Some(Self { _file: Some(file) })
    }
}

impl Drop for SingleInstance {
    fn drop(&mut self) {
        if let Some(file) = self._file.take() {
            // SAFETY: unlock uses the still-open descriptor; closing on drop
            // releases the lock as well.
            unsafe {
                libc::flock(file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

/// Leaves a marker that the running instance polls to restore its window.
fn request_activation() {
    let _ = fs::write(activation_path(), b"1");
}

/// Returns true once when another instance asked to show the window.
pub fn take_activation() -> bool {
    let path = activation_path();
    if path.is_file() {
        let _ = fs::remove_file(&path);
        true
    } else {
        false
    }
}

fn notify_already_running() {
    for program in ["notify-send", "kdialog"] {
        let args: &[&str] = if program == "notify-send" {
            &["Zapret 2 GUI", MESSAGE_TEXT]
        } else {
            &[
                "--title",
                "Zapret 2 GUI",
                "--passivepopup",
                MESSAGE_TEXT,
                "4",
            ]
        };
        if Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok()
        {
            return;
        }
    }
    eprintln!("Zapret 2 GUI: {MESSAGE_TEXT}");
}
