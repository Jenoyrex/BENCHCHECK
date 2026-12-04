use axum::{
    extract::{ConnectInfo, Request},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::net::{IpAddr, SocketAddr};

fn is_local_address(address: IpAddr) -> bool {
    address.is_loopback()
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

    let browser_marker = request
        .headers()
        .get("x-benchcheck-request")
        .and_then(|value| value.to_str().ok());

    if browser_marker != Some("1") {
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
