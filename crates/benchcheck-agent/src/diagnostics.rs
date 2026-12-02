use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use wait_timeout::ChildExt;

// ==================================================
// TCP CONNECTIVITY
// ==================================================

pub fn check_tcp_connection(host: &str, port: u16, timeout_seconds: u64) -> Result<String, String> {
    if host.trim().is_empty() {
        return Err("Network host cannot be empty.".to_string());
    }

    if port == 0 {
        return Err("Invalid TCP port.".to_string());
    }

    if timeout_seconds == 0 || timeout_seconds > 30 {
        return Err("Timeout must be between 1 and 30 seconds.".to_string());
    }

    let addresses: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|error| format!("DNS resolution failed for {}: {}", host, error))?
        .collect();

    if addresses.is_empty() {
        return Err(format!("No addresses found for {}.", host));
    }

    let started = Instant::now();
    let timeout = Duration::from_secs(timeout_seconds);
    let mut errors = Vec::new();

    for address in addresses {
        let remaining = timeout.saturating_sub(started.elapsed());

        if remaining.is_zero() {
            break;
        }

        match TcpStream::connect_timeout(&address, remaining) {
            Ok(_stream) => {
                return Ok(format!(
                    "Connected to {} in {} ms.",
                    address,
                    started.elapsed().as_millis()
                ));
            }

            Err(error) => {
                errors.push(format!("{}: {}", address, error));
            }
        }
    }

    Err(format!(
        "Connection to {}:{} failed. {}",
        host,
        port,
        errors.join(" | ")
    ))
}

// ==================================================
// WINDOWS SERVICE VALIDATION
// ==================================================

fn valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.')
        })
}

fn parse_service_state(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;

        if key.trim().eq_ignore_ascii_case("STATE") {
            value
                .split_whitespace()
                .last()
                .map(|state| state.to_ascii_uppercase())
        } else {
            None
        }
    })
}

// ==================================================
// QUERY WINDOWS SERVICE
// ==================================================

pub fn query_windows_service_state(service_name: &str) -> Result<String, String> {
    if !cfg!(windows) {
        return Err("Windows service checks require Windows.".to_string());
    }

    if !valid_service_name(service_name) {
        return Err("Invalid service name.".to_string());
    }

    // Execute sc.exe directly, without invoking a shell.
    let mut child = Command::new("sc.exe")
        .args(["query", service_name])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Could not start sc.exe: {}", error))?;

    let status = match child.wait_timeout(Duration::from_secs(10)) {
        Ok(Some(status)) => status,

        Ok(None) => {
            let _ = child.kill();
            let _ = child.wait();

            return Err("Windows service query timed out.".to_string());
        }

        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();

            return Err(format!("Windows service query failed: {}", error));
        }
    };

    let output = child
        .wait_with_output()
        .map_err(|error| error.to_string())?;

    if !status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);

        return Err(format!(
            "Could not query {}: {}",
            service_name,
            detail.trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);

    parse_service_state(&stdout)
        .ok_or_else(|| format!("Could not determine service state for {}.", service_name))
}

// ==================================================
// UNIT TESTS
// ==================================================

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn parses_running_service() {
        let output = "SERVICE_NAME: Dnscache\nSTATE : 4 RUNNING";

        assert_eq!(parse_service_state(output), Some("RUNNING".to_string()));
    }

    #[test]
    fn parses_stopped_service() {
        let output = "SERVICE_NAME: Example\nSTATE : 1 STOPPED";

        assert_eq!(parse_service_state(output), Some("STOPPED".to_string()));
    }

    #[test]
    fn rejects_invalid_service_names() {
        assert!(!valid_service_name(""));
        assert!(!valid_service_name("service;command"));
        assert!(valid_service_name("Dnscache"));
    }
}
