//! GitHub Actions OIDC JWT client (`audience=edge`).

use std::env;
use std::net::SocketAddr;
use std::sync::Arc;

use rustls::RootCertStore;
use serde::Deserialize;

use crate::error::RelayError;
use crate::net::http_client::{HttpRequest, send_request};

/// Required audience parameter sent to the GitHub Actions OIDC endpoint.
pub const OIDC_AUDIENCE: &str = "edge";

/// Configuration for fetching a GitHub Actions OIDC token.
#[derive(Debug, Clone)]
pub struct OidcProvider {
    /// Base URL from `ACTIONS_ID_TOKEN_REQUEST_URL`.
    pub request_url: String,
    /// Bearer token from `ACTIONS_ID_TOKEN_REQUEST_TOKEN`.
    pub request_token: String,
    /// Root certificate store used when dialing the OIDC server.
    pub roots: Arc<RootCertStore>,
    /// Optional socket addresses overriding DNS lookup (for tests).
    pub connect_addrs: Option<Vec<SocketAddr>>,
}

impl OidcProvider {
    /// Reads `ACTIONS_ID_TOKEN_REQUEST_URL` and
    /// `ACTIONS_ID_TOKEN_REQUEST_TOKEN` from the env.
    ///
    /// # Errors
    ///
    /// Returns an error if either environment variable is unset or empty.
    pub fn from_env(roots: Arc<RootCertStore>) -> Result<Self, RelayError> {
        let request_url = read_non_empty_env("ACTIONS_ID_TOKEN_REQUEST_URL")?;
        let request_token = read_non_empty_env("ACTIONS_ID_TOKEN_REQUEST_TOKEN")?;
        Ok(Self {
            request_url,
            request_token,
            roots,
            connect_addrs: None,
        })
    }

    /// Fetches a fresh OIDC JWT with `audience=edge`.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, returns non-2xx, or lacks
    /// `value`.
    pub async fn fetch_jwt(&self) -> Result<String, RelayError> {
        let target_url = append_audience(&self.request_url, OIDC_AUDIENCE);
        let auth = format!("Bearer {}", self.request_token);
        let response = send_request(HttpRequest {
            method: "GET",
            url: &target_url,
            headers: &[
                ("Authorization", auth.as_str()),
                ("Accept", "application/json"),
            ],
            body: &[],
            connect_addrs: self.connect_addrs.as_deref(),
            roots: Arc::clone(&self.roots),
            client_cert: None,
        })
        .await?;

        if !(200..300).contains(&response.status) {
            let preview = String::from_utf8_lossy(&response.body)
                .chars()
                .take(256)
                .collect();
            return Err(RelayError::OidcRejected {
                status: response.status,
                body: preview,
            });
        }

        let parsed: OidcTokenResponse =
            serde_json::from_slice(&response.body).map_err(RelayError::OidcJson)?;
        if parsed.jwt.is_empty() {
            return Err(RelayError::OidcRejected {
                status: response.status,
                body: "empty oidc token".to_owned(),
            });
        }
        Ok(parsed.jwt)
    }
}

#[derive(Debug, Deserialize)]
struct OidcTokenResponse {
    #[serde(rename = "value")]
    jwt: String,
}

fn read_non_empty_env(name: &'static str) -> Result<String, RelayError> {
    let Ok(val) = env::var(name) else {
        return Err(RelayError::MissingOidcEnv { name });
    };
    if val.trim().is_empty() {
        return Err(RelayError::MissingOidcEnv { name });
    }
    Ok(val)
}

/// Appends `audience=<aud>` to `base_url` using `?` or `&`.
#[must_use]
pub fn append_audience(base_url: &str, audience: &str) -> String {
    let separator = if base_url.contains('?') { '&' } else { '?' };
    format!("{base_url}{separator}audience={audience}")
}
