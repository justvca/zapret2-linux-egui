//! Single-shot privileged operations executed inside one `pkexec` process.
//!
//! The GUI runs as the desktop user. Instead of spawning a separate `pkexec`
//! process for every `systemctl`, `install`, `rm`, `nft` or `sysctl` call, it
//! sends one JSON request to a hidden `--service-op` subcommand of itself. That
//! helper performs the complete action chain while it already has root
//! privileges, so Polkit asks for the password only once per user action.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::Stdio;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use super::{diagnostics, elevate, service};

/// Hidden subcommand handled before single-instance/GUI startup.
pub const SERVICE_OP_ARG: &str = "--service-op";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceUnitSpec {
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemFileWrite {
    pub path: String,
    pub data: Vec<u8>,
    pub mode: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PrivilegedOp {
    InstallService {
        unit_name: String,
        unit_path: String,
        unit_content: String,
        legacy_name: String,
        legacy_path: String,
    },
    DeleteService {
        units: Vec<ServiceUnitSpec>,
    },
    StartService {
        name: String,
    },
    StopService {
        name: String,
    },
    StopDirect,
    EnableTcpTimestamps,
    WriteSystemFiles {
        files: Vec<SystemFileWrite>,
    },
    StopConflicts {
        names: Vec<String>,
    },
}

#[derive(Debug, Default)]
pub struct OpOutput {
    pub message: Option<String>,
    pub lines: Vec<String>,
    pub flag: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct OpResponse {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    lines: Vec<String>,
    #[serde(default)]
    flag: bool,
}

/// Runs the hidden `--service-op` helper: reads one JSON operation from stdin
/// and writes one JSON response to stdout.
pub fn run_helper() -> Result<()> {
    let mut payload = String::new();
    std::io::stdin()
        .read_to_string(&mut payload)
        .context("не удалось прочитать запрос привилегированной операции из stdin")?;
    let op: PrivilegedOp = serde_json::from_str(&payload)
        .context("некорректный запрос привилегированной операции")?;

    let response = match execute(op) {
        Ok(output) => OpResponse {
            ok: true,
            error: None,
            message: output.message,
            lines: output.lines,
            flag: output.flag,
        },
        Err(err) => OpResponse {
            ok: false,
            error: Some(format!("{err:#}")),
            message: None,
            lines: Vec::new(),
            flag: false,
        },
    };

    let line = serde_json::to_string(&response).context("не удалось сериализовать ответ")?;
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{line}")?;
    stdout.flush()?;
    Ok(())
}

/// Executes one privileged operation directly when already root, otherwise
/// through a single `pkexec` invocation of this executable.
pub fn invoke(op: PrivilegedOp) -> Result<OpOutput> {
    if elevate::is_root() {
        return execute(op);
    }

    let exe = std::env::current_exe()
        .context("не удалось определить путь к исполняемому файлу zapret2-gui")?;
    let exe_text = exe.to_string_lossy().to_string();
    let mut command = elevate::privileged_command(&exe_text, &[SERVICE_OP_ARG]);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let payload = serde_json::to_vec(&op)
        .context("не удалось сериализовать привилегированную операцию")?;
    let mut child = command.spawn().with_context(|| {
        format!(
            "не удалось запустить привилегированный процесс {} {SERVICE_OP_ARG}",
            exe.display()
        )
    })?;

    if let Some(mut stdin) = child.stdin.take() {
        if let Err(err) = stdin.write_all(&payload) {
            let _ = child.kill();
            let _ = child.wait();
            bail!("не удалось передать запрос привилегированному процессу: {err}");
        }
    }

    let output = child
        .wait_with_output()
        .context("не удалось дождаться привилегированного процесса")?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    if let Ok(response) = serde_json::from_str::<OpResponse>(stdout.trim()) {
        if response.ok {
            return Ok(OpOutput {
                message: response.message,
                lines: response.lines,
                flag: response.flag,
            });
        }
        let message = response
            .error
            .unwrap_or_else(|| "привилегированная операция завершилась с ошибкой".to_string());
        bail!("{message}");
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout_text = stdout.trim();
    let detail = if !stderr.is_empty() {
        stderr
    } else if !stdout_text.is_empty() {
        stdout_text.to_string()
    } else {
        format!("код выхода {:?}", output.status.code())
    };
    bail!("привилегированная операция не выполнена: {detail}")
}

fn execute(op: PrivilegedOp) -> Result<OpOutput> {
    match op {
        PrivilegedOp::InstallService {
            unit_name,
            unit_path,
            unit_content,
            legacy_name,
            legacy_path,
        } => {
            service::install_service_direct(
                &unit_name,
                &unit_path,
                &unit_content,
                &legacy_name,
                &legacy_path,
            )?;
            Ok(OpOutput::default())
        }
        PrivilegedOp::DeleteService { units } => {
            service::delete_services_direct(&units)?;
            Ok(OpOutput::default())
        }
        PrivilegedOp::StartService { name } => {
            service::start_service_direct(&name)?;
            Ok(OpOutput::default())
        }
        PrivilegedOp::StopService { name } => {
            service::stop_service_direct(&name)?;
            Ok(OpOutput::default())
        }
        PrivilegedOp::StopDirect => {
            let stopped = service::stop_direct_root()?;
            Ok(OpOutput {
                flag: stopped,
                ..OpOutput::default()
            })
        }
        PrivilegedOp::EnableTcpTimestamps => {
            let output = elevate::run_privileged("sysctl", &["-w", "net.ipv4.tcp_timestamps=1"])?;
            if !output.status.success() {
                let mut text = String::from_utf8_lossy(&output.stdout).trim().to_string();
                let errors = String::from_utf8_lossy(&output.stderr);
                if !errors.trim().is_empty() {
                    if !text.is_empty() {
                        text.push('\n');
                    }
                    text.push_str(errors.trim());
                }
                let detail = if text.is_empty() {
                    format!("код выхода {:?}", output.status.code())
                } else {
                    text
                };
                bail!("sysctl завершился с ошибкой: {detail}");
            }
            Ok(OpOutput {
                message: Some("Метки времени TCP включены".to_string()),
                ..OpOutput::default()
            })
        }
        PrivilegedOp::WriteSystemFiles { files } => {
            for file in files {
                let path = PathBuf::from(file.path);
                elevate::write_system_file(&path, &file.data, &file.mode)
                    .with_context(|| format!("не удалось записать {}", path.display()))?;
            }
            Ok(OpOutput::default())
        }
        PrivilegedOp::StopConflicts { names } => {
            let lines = diagnostics::stop_conflict_names(&names);
            Ok(OpOutput {
                lines,
                ..OpOutput::default()
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_hidden_operation_requests() {
        let request = PrivilegedOp::StartService {
            name: "zapret2".to_string(),
        };
        let json = serde_json::to_string(&request).unwrap();
        assert!(json.contains("\"op\":\"start_service\""));
        let parsed: PrivilegedOp = serde_json::from_str(&json).unwrap();
        match parsed {
            PrivilegedOp::StartService { name } => assert_eq!(name, "zapret2"),
            _ => panic!("unexpected operation"),
        }
    }
}
