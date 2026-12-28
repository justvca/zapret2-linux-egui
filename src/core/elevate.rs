//! Privilege escalation helpers.
//!
//! The GUI runs as the desktop user and asks polkit for individual privileged
//! operations through `pkexec` instead of relaunching the whole application as
//! root. When the process is already root (for example a root session) the
//! same helpers execute directly.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

use super::paths::is_writable_dir;

/// True when the current process already has root privileges.
pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions and never fails.
    unsafe { libc::geteuid() == 0 }
}

/// Resolves a program name through `PATH`. `pkexec` expects an absolute path.
pub fn resolve_program(program: &str) -> String {
    if program.contains('/') {
        return program.to_string();
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(program);
            if candidate.is_file() {
                return candidate.to_string_lossy().to_string();
            }
        }
    }
    program.to_string()
}

/// Builds a command that runs `program` directly as root or through `pkexec`.
pub fn privileged_command(program: &str, args: &[&str]) -> Command {
    let resolved = resolve_program(program);
    let mut command = if is_root() {
        Command::new(&resolved)
    } else {
        let mut command = Command::new(resolve_program("pkexec"));
        command.arg(&resolved);
        command
    };
    command.args(args);
    command
}

/// Runs a command directly as root, or through `pkexec` when the GUI runs as
/// an ordinary user.
pub fn run_privileged(program: &str, args: &[&str]) -> Result<Output> {
    privileged_command(program, args)
        .output()
        .with_context(|| format!("не удалось выполнить {program}"))
}

/// Like [`run_privileged`], but turns a nonzero exit status into an error
/// carrying the captured stderr/stdout.
pub fn run_privileged_checked(program: &str, args: &[&str]) -> Result<Output> {
    let output = run_privileged(program, args)?;
    if output.status.success() {
        return Ok(output);
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let detail = if !stderr.is_empty() {
        stderr
    } else if !stdout.is_empty() {
        stdout
    } else {
        format!("код выхода {:?}", output.status.code())
    };
    bail!(
        "{program} {} завершился с ошибкой: {detail}",
        args.join(" ")
    )
}

/// Creates `root` and makes it writable by the current user while keeping its
/// mode traversable/readable (`0755`) for `nfqws2` after it drops privileges.
pub fn ensure_writable_root(root: &Path) -> Result<()> {
    if is_writable_dir(root) {
        let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o755));
        return Ok(());
    }

    if is_root() {
        fs::create_dir_all(root)
            .with_context(|| format!("не удалось создать {}", root.display()))?;
        fs::set_permissions(root, fs::Permissions::from_mode(0o755))
            .with_context(|| format!("не удалось изменить права {}", root.display()))?;
        return Ok(());
    }

    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let root_text = root.to_string_lossy().to_string();
    let script = "mkdir -p \"$1\" && chown -R \"$2:$3\" \"$1\" && chmod 0755 \"$1\"";
    run_privileged_checked(
        "/bin/sh",
        &[
            "-c",
            script,
            "zapret2-root",
            &root_text,
            &uid.to_string(),
            &gid.to_string(),
        ],
    )
    .with_context(|| format!("не удалось подготовить каталог {}", root.display()))?;

    if !is_writable_dir(root) {
        bail!(
            "каталог {} недоступен для записи после настройки прав",
            root.display()
        );
    }
    Ok(())
}

/// Makes a directory tree world-readable and traversable (`0755` for dirs,
/// `0644` for regular files, `0755` for executables). This is what keeps the
/// Lua scripts, hostlists and payload blobs reachable for `nfqws2` after its
/// uid/capability drop.
pub fn make_world_readable(root: &Path) {
    let Ok(metadata) = fs::symlink_metadata(root) else {
        return;
    };
    if metadata.file_type().is_symlink() {
        return;
    }
    if metadata.is_dir() {
        let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o755));
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                make_world_readable(&entry.path());
            }
        }
    } else if metadata.is_file() {
        let executable = metadata.permissions().mode() & 0o111 != 0;
        let mode = if executable { 0o755 } else { 0o644 };
        let _ = fs::set_permissions(root, fs::Permissions::from_mode(mode));
    }
}

/// Writes a system file atomically through `pkexec install` when necessary.
pub fn write_system_file(destination: &Path, data: &[u8], mode: &str) -> Result<()> {
    if is_root() {
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("не удалось создать {}", parent.display()))?;
        }
        fs::write(destination, data)
            .with_context(|| format!("не удалось записать {}", destination.display()))?;
        let numeric = u32::from_str_radix(mode, 8).unwrap_or(0o644);
        let _ = fs::set_permissions(destination, fs::Permissions::from_mode(numeric));
        return Ok(());
    }

    let temp = temp_path("write");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .with_context(|| format!("не удалось создать временный файл {}", temp.display()))?;
    file.write_all(data)
        .with_context(|| format!("не удалось записать {}", temp.display()))?;
    drop(file);
    let _ = fs::set_permissions(&temp, fs::Permissions::from_mode(0o644));

    let dest_text = destination.to_string_lossy().to_string();
    let temp_text = temp.to_string_lossy().to_string();
    let result = run_privileged_checked("install", &["-m", mode, &temp_text, &dest_text]);
    let _ = fs::remove_file(&temp);
    result.with_context(|| format!("не удалось записать {}", destination.display()))?;
    Ok(())
}

/// Removes a system file through `pkexec rm -f` when necessary.
pub fn remove_system_file(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    if is_root() {
        fs::remove_file(path).with_context(|| format!("не удалось удалить {}", path.display()))?;
        return Ok(());
    }
    let path_text = path.to_string_lossy().to_string();
    run_privileged_checked("rm", &["-f", &path_text])
        .with_context(|| format!("не удалось удалить {}", path.display()))?;
    Ok(())
}

fn temp_path(kind: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    std::env::temp_dir().join(format!("zapret2-gui-{kind}-{}-{nanos}", std::process::id()))
}
