//! iptables/mangle rules that divert DPI-relevant traffic into NFQUEUE 200.
//!
//! The layout follows the reference Linux backend: dedicated `zapret_post`
//! (POSTROUTING) and `zapret_pre` (PREROUTING) chains linked from the mangle
//! table, with multiport port lists, connbytes packet ranges and the daemon
//! firewall mark exclusion.

use std::path::Path;

use anyhow::{bail, Context, Result};

use super::elevate;
use super::settings::{is_valid_interface_name, ANY_INTERFACE};

pub const CHAIN_POST: &str = "zapret_post";
pub const CHAIN_PRE: &str = "zapret_pre";

/// Cleans a Flowseal port list and converts ranges to iptables multiport
/// syntax (`1024-65535` -> `1024:65535`). Invalid tokens are dropped.
pub fn normalize_ports(ports: &str) -> String {
    let mut cleaned = Vec::new();
    for token in ports.split(',') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let value = if let Some((start, end)) = token.split_once('-') {
            match (start.trim().parse::<u16>(), end.trim().parse::<u16>()) {
                (Ok(start), Ok(end)) if start >= 1 && end >= start => {
                    format!("{start}:{end}")
                }
                _ => continue,
            }
        } else {
            match token.parse::<u16>() {
                Ok(port) if port >= 1 => port.to_string(),
                _ => continue,
            }
        };
        if !cleaned.iter().any(|existing| existing == &value) {
            cleaned.push(value);
        }
    }
    cleaned.join(",")
}

fn interface_filter(interface: &str) -> Option<&str> {
    let trimmed = interface.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case(ANY_INTERFACE)
        || !is_valid_interface_name(trimmed)
    {
        None
    } else {
        Some(trimmed)
    }
}

fn base_rule(chain: &str, interface_flag: Option<(&str, &str)>) -> Vec<String> {
    let mut args = vec![
        "-t".to_string(),
        "mangle".to_string(),
        "-A".to_string(),
        chain.to_string(),
    ];
    if let Some((flag, interface)) = interface_flag {
        args.push(flag.to_string());
        args.push(interface.to_string());
    }
    args
}

fn append_tcp_post(args: &mut Vec<String>, ports: &str) {
    args.extend(
        [
            "-p",
            "tcp",
            "-m",
            "multiport",
            "--dports",
            ports,
            "-m",
            "connbytes",
            "--connbytes-dir=original",
            "--connbytes-mode=packets",
            "--connbytes",
            "1:6",
            "-m",
            "mark",
            "!",
            "--mark",
            "0x40000000/0x40000000",
            "-j",
            "NFQUEUE",
            "--queue-num",
            "200",
            "--queue-bypass",
        ]
        .into_iter()
        .map(str::to_string),
    );
}

fn append_tcp_pre(args: &mut Vec<String>, ports: &str) {
    args.extend(
        [
            "-p",
            "tcp",
            "-m",
            "multiport",
            "--sports",
            ports,
            "-m",
            "connbytes",
            "--connbytes-dir=reply",
            "--connbytes-mode=packets",
            "--connbytes",
            "1:3",
            "-m",
            "mark",
            "!",
            "--mark",
            "0x40000000/0x40000000",
            "-j",
            "NFQUEUE",
            "--queue-num",
            "200",
            "--queue-bypass",
        ]
        .into_iter()
        .map(str::to_string),
    );
}

fn append_udp_post(args: &mut Vec<String>, ports: &str) {
    args.extend(
        [
            "-p",
            "udp",
            "-m",
            "multiport",
            "--dports",
            ports,
            "-m",
            "connbytes",
            "--connbytes-dir=original",
            "--connbytes-mode=packets",
            "--connbytes",
            "1:6",
            "-m",
            "mark",
            "!",
            "--mark",
            "0x40000000/0x40000000",
            "-j",
            "NFQUEUE",
            "--queue-num",
            "200",
            "--queue-bypass",
        ]
        .into_iter()
        .map(str::to_string),
    );
}

/// Commands that remove the linked chains and rules; safe to repeat.
pub fn clear_commands() -> Vec<Vec<String>> {
    [
        vec!["-t", "mangle", "-D", "POSTROUTING", "-j", CHAIN_POST],
        vec!["-t", "mangle", "-D", "PREROUTING", "-j", CHAIN_PRE],
        vec!["-t", "mangle", "-F", CHAIN_POST],
        vec!["-t", "mangle", "-F", CHAIN_PRE],
        vec!["-t", "mangle", "-X", CHAIN_POST],
        vec!["-t", "mangle", "-X", CHAIN_PRE],
    ]
    .into_iter()
    .map(|args| args.into_iter().map(str::to_string).collect())
    .collect()
}

/// Commands that create the chains and append the NFQUEUE rules.
///
/// The first two `-N` commands may fail when a stale chain could not be
/// removed; callers treat those failures as non-fatal.
pub fn setup_commands(tcp_ports: &str, udp_ports: &str, interface: &str) -> Vec<Vec<String>> {
    let tcp = normalize_ports(tcp_ports);
    let udp = normalize_ports(udp_ports);
    let iface = interface_filter(interface);

    let mut commands = vec![
        vec![
            "-t".to_string(),
            "mangle".to_string(),
            "-N".to_string(),
            CHAIN_POST.to_string(),
        ],
        vec![
            "-t".to_string(),
            "mangle".to_string(),
            "-N".to_string(),
            CHAIN_PRE.to_string(),
        ],
        vec![
            "-t".to_string(),
            "mangle".to_string(),
            "-I".to_string(),
            "POSTROUTING".to_string(),
            "-j".to_string(),
            CHAIN_POST.to_string(),
        ],
        vec![
            "-t".to_string(),
            "mangle".to_string(),
            "-I".to_string(),
            "PREROUTING".to_string(),
            "-j".to_string(),
            CHAIN_PRE.to_string(),
        ],
    ];

    if !tcp.is_empty() {
        let mut post = base_rule(CHAIN_POST, iface.map(|name| ("-o", name)));
        append_tcp_post(&mut post, &tcp);
        commands.push(post);

        let mut pre = base_rule(CHAIN_PRE, iface.map(|name| ("-i", name)));
        append_tcp_pre(&mut pre, &tcp);
        commands.push(pre);
    }

    if !udp.is_empty() {
        let mut post = base_rule(CHAIN_POST, iface.map(|name| ("-o", name)));
        append_udp_post(&mut post, &udp);
        commands.push(post);
    }

    commands
}

fn command_detail(output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !stderr.is_empty() {
        stderr
    } else if !stdout.is_empty() {
        stdout
    } else {
        format!("код выхода {:?}", output.status.code())
    }
}

/// Removes the zapret iptables chains; missing rules are not an error.
pub fn clear_firewall() -> Result<()> {
    let program = elevate::resolve_program("iptables");
    for command in clear_commands() {
        let args: Vec<&str> = command.iter().map(String::as_str).collect();
        let _ = elevate::run_privileged(&program, &args);
    }
    Ok(())
}

/// Clears old chains and installs the current NFQUEUE rules.
pub fn install_firewall(tcp_ports: &str, udp_ports: &str, interface: &str) -> Result<()> {
    clear_firewall()?;
    let program = elevate::resolve_program("iptables");
    for (index, command) in setup_commands(tcp_ports, udp_ports, interface)
        .into_iter()
        .enumerate()
    {
        let args: Vec<&str> = command.iter().map(String::as_str).collect();
        let output = elevate::run_privileged(&program, &args)
            .with_context(|| format!("не удалось выполнить iptables {}", command.join(" ")))?;
        if !output.status.success() && index >= 2 {
            bail!(
                "iptables {} завершился с ошибкой: {}",
                command.join(" "),
                command_detail(&output)
            );
        }
    }
    Ok(())
}

fn shell_quote(arg: &str) -> String {
    if !arg.is_empty()
        && arg.chars().all(|ch| {
            ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/' | ':' | '=' | ',' | '+' | '@')
        })
    {
        return arg.to_string();
    }
    format!("'{}'", arg.replace('\'', "'\\''"))
}

fn script_command(program_var: &str, command: &[String], ignore_error: bool) -> String {
    let mut line = format!("\"${program_var}\"");
    for arg in command {
        line.push(' ');
        line.push_str(&shell_quote(arg));
    }
    if ignore_error {
        line.push_str(" 2>/dev/null || true");
    } else {
        line.push_str(" || return 1");
    }
    line
}

/// Renders a standalone shell script used by the systemd unit for the
/// iptables backend (`up` clears then applies, `down` clears).
pub fn render_script(program: &str, tcp_ports: &str, udp_ports: &str, interface: &str) -> String {
    let mut script = String::new();
    script.push_str("#!/bin/sh\n");
    script.push_str("set -u\n");
    script.push_str(&format!("IPT={}\n\n", shell_quote(program)));

    script.push_str("clear_rules() {\n");
    for command in clear_commands() {
        script.push_str("    ");
        script.push_str(&script_command("IPT", &command, true));
        script.push('\n');
    }
    script.push_str("}\n\n");

    script.push_str("apply_rules() {\n");
    for (index, command) in setup_commands(tcp_ports, udp_ports, interface)
        .into_iter()
        .enumerate()
    {
        script.push_str("    ");
        script.push_str(&script_command("IPT", &command, index < 2));
        script.push('\n');
    }
    script.push_str("    return 0\n");
    script.push_str("}\n\n");

    script.push_str("case \"${1:-up}\" in\n");
    script.push_str("    up)\n");
    script.push_str("        clear_rules\n");
    script.push_str("        apply_rules || exit 1\n");
    script.push_str("        ;;\n");
    script.push_str("    down)\n");
    script.push_str("        clear_rules\n");
    script.push_str("        ;;\n");
    script.push_str("    *)\n");
    script.push_str("        echo \"usage: $0 up|down\" >&2\n");
    script.push_str("        exit 2\n");
    script.push_str("        ;;\n");
    script.push_str("esac\n");
    script
}

/// Writes the iptables systemd helper script to `path`.
pub fn write_script(
    path: &Path,
    tcp_ports: &str,
    udp_ports: &str,
    interface: &str,
) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("не удалось создать {}", parent.display()))?;
    }
    let program = elevate::resolve_program("iptables");
    let script = render_script(&program, tcp_ports, udp_ports, interface);
    std::fs::write(path, script)
        .with_context(|| format!("не удалось записать скрипт {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_ports_for_multiport() {
        assert_eq!(
            normalize_ports("80, 443,443, 1024-65535, bad, 0, 9000-8000"),
            "80,443,1024:65535"
        );
    }

    #[test]
    fn builds_reference_chain_commands() {
        let commands = setup_commands("80,443,1024-65535", "443,19294-19344", "enp42s0");
        let rendered: Vec<String> = commands
            .iter()
            .map(|args| args.join(" "))
            .collect();

        assert!(rendered.iter().any(|line| line
            == "-t mangle -A zapret_post -o enp42s0 -p tcp -m multiport --dports 80,443,1024:65535 -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:6 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 200 --queue-bypass"));
        assert!(rendered.iter().any(|line| line
            == "-t mangle -A zapret_pre -i enp42s0 -p tcp -m multiport --sports 80,443,1024:65535 -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:3 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 200 --queue-bypass"));
        assert!(rendered.iter().any(|line| line
            == "-t mangle -A zapret_post -o enp42s0 -p udp -m multiport --dports 443,19294:19344 -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:6 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 200 --queue-bypass"));
    }

    #[test]
    fn any_interface_omits_device_filter() {
        let commands = setup_commands("443", "", "any");
        let rendered: Vec<String> = commands
            .iter()
            .map(|args| args.join(" "))
            .collect();
        assert!(!rendered.iter().any(|line| line.contains(" -o ") || line.contains(" -i ")));
        assert!(rendered.iter().any(|line| line.contains("--dports 443")));
    }

    #[test]
    fn script_contains_clear_and_setup_paths() {
        let script = render_script("/usr/sbin/iptables", "443", "443", "eth0");
        assert!(script.contains("#!/bin/sh"));
        assert!(script.contains("clear_rules"));
        assert!(script.contains("\"$IPT\" -t mangle -D POSTROUTING -j zapret_post"));
        assert!(script.contains("-o eth0"));
        assert!(script.contains("-i eth0"));
        assert!(script.contains("--queue-num 200 --queue-bypass"));
        assert!(script.contains("down)"));
    }
}
