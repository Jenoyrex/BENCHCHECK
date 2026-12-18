use axum::{
    extract::{ConnectInfo, Request},
    http::{uri::Authority, HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::net::{IpAddr, SocketAddr};

fn is_local_address(address: IpAddr) -> bool {
    address.is_loopback()
}

fn has_valid_local_host(headers: &HeaderMap) -> bool {
    let mut host_values = headers.get_all("host").iter();
    let Some(value) = host_values.next() else {
        return false;
    };
    if host_values.next().is_some() {
        return false;
    }

    let Ok(value) = value.to_str() else {
        return false;
    };
    if value.is_empty()
        || value.bytes().any(|byte| {
            byte.is_ascii_whitespace() || matches!(byte, b'@' | b'/' | b'?' | b'#' | b'%')
        })
    {
        return false;
    }

    let Ok(authority) = value.parse::<Authority>() else {
        return false;
    };
    let host = authority.host();
    if !matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "[::1]"
    ) || !value
        .get(..host.len())
        .is_some_and(|value_host| value_host.eq_ignore_ascii_case(host))
    {
        return false;
    }

    let port = &value[host.len()..];
    port.is_empty()
        || (port.strip_prefix(':').is_some_and(|digits| {
            !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
        }) && port[1..].parse::<u16>().is_ok())
}

fn has_required_browser_marker(headers: &HeaderMap) -> bool {
    headers
        .get("x-benchcheck-request")
        .and_then(|value| value.to_str().ok())
        == Some("1")
}

pub async fn require_local_admin(request: Request, next: Next) -> Response {
    let remote_address = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(address)| address.ip());

    match remote_address {
        Some(address) if is_local_address(address) => {}
        _ => {
            return (
                StatusCode::FORBIDDEN,
                "BENCHCHECK Central administration is available locally only.",
            )
                .into_response();
        }
    }

    if !has_valid_local_host(request.headers()) {
        return (
            StatusCode::FORBIDDEN,
            "Invalid local administration request.",
        )
            .into_response();
    }

    if !has_required_browser_marker(request.headers()) {
        return (
            StatusCode::FORBIDDEN,
            "Invalid local administration request.",
        )
            .into_response();
    }

    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers_with_host(host: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("host", host.parse().unwrap());
        headers
    }

    #[test]
    fn accepts_loopback_host_authorities() {
        for host in [
            "localhost",
            "LOCALHOST",
            "localhost:8080",
            "127.0.0.1",
            "127.0.0.1:8080",
            "[::1]",
            "[::1]:8080",
        ] {
            assert!(has_valid_local_host(&headers_with_host(host)), "{host}");
        }
    }

    #[test]
    fn rejects_non_local_or_malformed_host_authorities() {
        for host in [
            "attacker.com",
            "localhost.attacker.com",
            "attacker-localhost.com",
            "127.0.0.1.attacker.com",
            "192.168.1.10",
            "[::1",
            "",
            "localhost:invalid",
            "user@localhost",
            "localhost/path",
        ] {
            assert!(!has_valid_local_host(&headers_with_host(host)), "{host}");
        }
    }

    #[test]
    fn rejects_missing_and_duplicate_host_headers() {
        assert!(!has_valid_local_host(&HeaderMap::new()));

        let mut headers = headers_with_host("localhost");
        headers.append("host", "127.0.0.1".parse().unwrap());
        assert!(!has_valid_local_host(&headers));
    }

    #[test]
    fn requires_the_custom_browser_marker() {
        let mut headers = HeaderMap::new();
        assert!(!has_required_browser_marker(&headers));
        headers.insert("x-benchcheck-request", "0".parse().unwrap());
        assert!(!has_required_browser_marker(&headers));
        headers.insert("x-benchcheck-request", "1".parse().unwrap());
        assert!(has_required_browser_marker(&headers));
    }

    #[test]
    fn accepts_ipv4_loopback() {
        assert!(is_local_address("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn accepts_ipv6_loopback() {
        assert!(is_local_address("::1".parse().unwrap()));
    }

    #[test]
    fn rejects_private_lan_addresses() {
        assert!(!is_local_address("192.168.1.20".parse().unwrap()));
        assert!(!is_local_address("10.0.0.20".parse().unwrap()));
    }
}
