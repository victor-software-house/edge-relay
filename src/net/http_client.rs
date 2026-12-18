//! Minimal bounded HTTP/1.1 client over `tokio` + `rustls`.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use std::{io, str};

use rustls::client::ResolvesClientCert;
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::error::HttpClientError;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_HEADER_BYTES: usize = 32 * 1024;

/// Parsed `https://` endpoint target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    /// Hostname (without brackets for IPv6 literals).
    pub host: String,
    /// Target TCP port (defaults to 443).
    pub port: u16,
    /// Request path and optional query string starting with `/`.
    pub path_and_query: String,
    /// Host header value (`host` or `host:port`).
    pub host_header: String,
}

/// HTTP/1.1 response returned by [`send_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Numeric HTTP status code.
    pub status: u16,
    /// Response body bytes.
    pub body: Vec<u8>,
}

/// Outbound HTTP/1.1 request payload and target overrides.
#[derive(Debug)]
pub struct HttpRequest<'a> {
    /// HTTP method (`GET` or `POST`).
    pub method: &'a str,
    /// Full `https://...` URL.
    pub url: &'a str,
    /// Request headers as `(name, value)` pairs.
    pub headers: &'a [(&'a str, &'a str)],
    /// Request body bytes.
    pub body: &'a [u8],
    /// Optional pre-resolved upstream socket addresses (bypasses DNS /
    /// `/etc/hosts`).
    pub connect_addrs: Option<&'a [SocketAddr]>,
    /// Root certificate store that validates the upstream server cert.
    pub roots: Arc<RootCertStore>,
    /// Optional client certificate resolver for mTLS requests.
    pub client_cert: Option<Arc<dyn ResolvesClientCert>>,
}

/// Builds the default Mozilla CA root store via `webpki-roots`.
#[must_use]
pub fn default_root_store() -> Arc<RootCertStore> {
    let mut store = RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(store)
}

/// Parses an `https://` URL into host, port, `Host` header, and path/query.
///
/// # Errors
///
/// Returns an error if the scheme is not `https://`, the host is missing, or the port
/// is invalid.
pub fn parse_https_url(url: &str) -> Result<ParsedUrl, HttpClientError> {
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(HttpClientError::InvalidUrl {
            url: url.to_owned(),
            reason: "scheme must be https://",
        });
    };
    let (authority, path_and_query) = rest
        .find('/')
        .map_or((rest, "/"), |idx| (&rest[..idx], &rest[idx..]));
    if authority.is_empty() {
        return Err(HttpClientError::InvalidUrl {
            url: url.to_owned(),
            reason: "missing host",
        });
    }
    let (host, port) = split_authority(authority, url)?;
    let host_header = if port == 443 { host.clone() } else { format!("{host}:{port}") };
    Ok(ParsedUrl {
        host,
        port,
        path_and_query: path_and_query.to_owned(),
        host_header,
    })
}

fn split_authority(authority: &str, url: &str) -> Result<(String, u16), HttpClientError> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some(end_bracket) = bracketed.find(']') else {
            return Err(HttpClientError::InvalidUrl {
                url: url.to_owned(),
                reason: "unclosed ipv6 host",
            });
        };
        let host = &bracketed[..end_bracket];
        let remainder = &bracketed[end_bracket + 1..];
        let port = if let Some(port_str) = remainder.strip_prefix(':') {
            parse_port(port_str, url)?
        } else if remainder.is_empty() {
            443
        } else {
            return Err(HttpClientError::InvalidUrl {
                url: url.to_owned(),
                reason: "unexpected trailing host characters",
            });
        };
        return Ok((host.to_owned(), port));
    }

    match authority.rsplit_once(':') {
        Some((host, port_str)) if !host.is_empty() => {
            let port = parse_port(port_str, url)?;
            Ok((host.to_owned(), port))
        }
        _ => Ok((authority.to_owned(), 443)),
    }
}

fn parse_port(port_str: &str, url: &str) -> Result<u16, HttpClientError> {
    let Ok(port) = port_str.parse::<u16>() else {
        return Err(HttpClientError::InvalidUrl {
            url: url.to_owned(),
            reason: "invalid port number",
        });
    };
    if port == 0 {
        return Err(HttpClientError::InvalidUrl {
            url: url.to_owned(),
            reason: "port must be nonzero",
        });
    }
    Ok(port)
}

/// Resolves all socket addresses for `(host, port)` before `/etc/hosts`
/// mutations.
///
/// # Errors
///
/// Returns an error if DNS lookup fails or yields no socket addresses.
pub async fn resolve_host_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>, HttpClientError> {
    let addrs: Vec<SocketAddr> = lookup_host((host, port))
        .await
        .map_err(|source| HttpClientError::Connect {
            host: host.to_owned(),
            source,
        })?
        .collect();
    if addrs.is_empty() {
        return Err(HttpClientError::NoResolvedAddresses {
            host: host.to_owned(),
        });
    }
    Ok(addrs)
}

/// Sends a single HTTP/1.1 request over TLS (optionally with mTLS and pinned
/// addresses).
///
/// # Errors
///
/// Returns an error on invalid URL, DNS/TCP/TLS failure, timeout, or malformed
/// HTTP.
pub async fn send_request(request: HttpRequest<'_>) -> Result<HttpResponse, HttpClientError> {
    let parsed = parse_https_url(request.url)?;
    let addrs = match request.connect_addrs {
        Some(slice) if !slice.is_empty() => slice.to_vec(),
        _ => resolve_host_addrs(&parsed.host, parsed.port).await?,
    };
    let server_name = ServerName::try_from(parsed.host.clone()).map_err(|source| {
        HttpClientError::InvalidServerName {
            host: parsed.host.clone(),
            source,
        }
    })?;
    let tls_config = build_client_config(request.roots, request.client_cert)?;
    let tcp = connect_any(&parsed.host, &addrs).await?;
    let connector = TlsConnector::from(tls_config);
    let Ok(handshake) = timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp)).await else {
        return Err(HttpClientError::Timeout { host: parsed.host });
    };
    let mut tls = handshake.map_err(|source| HttpClientError::Connect {
        host: parsed.host.clone(),
        source,
    })?;

    let wire = format_http_request(
        request.method,
        &parsed.path_and_query,
        &parsed.host_header,
        request.headers,
        request.body,
    );
    let Ok(write_res) = timeout(IO_TIMEOUT, write_all_and_flush(&mut tls, &wire)).await else {
        return Err(HttpClientError::Timeout { host: parsed.host });
    };
    write_res.map_err(|source| HttpClientError::Transport {
        host: parsed.host.clone(),
        source,
    })?;

    let Ok(read_res) = timeout(IO_TIMEOUT, read_http_response(&mut tls, &parsed.host)).await else {
        return Err(HttpClientError::Timeout { host: parsed.host });
    };
    read_res
}

fn build_client_config(
    roots: Arc<RootCertStore>,
    client_cert: Option<Arc<dyn ResolvesClientCert>>,
) -> Result<Arc<ClientConfig>, HttpClientError> {
    let builder = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(HttpClientError::TlsConfig)?
        .with_root_certificates(roots);
    let config = match client_cert {
        Some(resolver) => builder.with_client_cert_resolver(resolver),
        None => builder.with_no_client_auth(),
    };
    Ok(Arc::new(config))
}

async fn connect_any(host: &str, addrs: &[SocketAddr]) -> Result<TcpStream, HttpClientError> {
    let mut last_err = None;
    for addr in addrs {
        match timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(err)) => last_err = Some(err),
            Err(_) => {
                last_err = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "tcp connect timed out",
                ));
            }
        }
    }
    Err(HttpClientError::Connect {
        host: host.to_owned(),
        source: last_err.unwrap_or_else(|| io::Error::other("no addresses attempted")),
    })
}

async fn write_all_and_flush<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    bytes: &[u8],
) -> io::Result<()> {
    writer.write_all(bytes).await?;
    writer.flush().await
}

fn format_http_request(
    method: &str,
    path: &str,
    host_header: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    let mut head = String::new();
    let _ = write!(head, "{method} {path} HTTP/1.1\r\n");
    let _ = write!(head, "Host: {host_header}\r\n");
    let _ = write!(head, "Connection: close\r\n");
    let mut has_content_length = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        }
        let _ = write!(head, "{name}: {value}\r\n");
    }
    if !has_content_length && (!body.is_empty() || method.eq_ignore_ascii_case("POST")) {
        let _ = write!(head, "Content-Length: {}\r\n", body.len());
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

async fn read_http_response<R: AsyncRead + Unpin>(
    reader: &mut R,
    host: &str,
) -> Result<HttpResponse, HttpClientError> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(HttpClientError::ResponseTooLarge {
                host: host.to_owned(),
                limit: MAX_HEADER_BYTES,
            });
        }
        let n = reader
            .read(&mut chunk)
            .await
            .map_err(|source| HttpClientError::Transport {
                host: host.to_owned(),
                source,
            })?;
        if n == 0 {
            return Err(HttpClientError::MalformedResponse {
                host: host.to_owned(),
                reason: "eof before end of headers",
            });
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head_bytes = &buf[..header_end];
    let Ok(head_str) = str::from_utf8(head_bytes) else {
        return Err(HttpClientError::MalformedResponse {
            host: host.to_owned(),
            reason: "non-utf8 headers",
        });
    };
    let (status, content_length, is_chunked) = parse_response_head(head_str, host)?;
    let mut rest = buf[header_end + 4..].to_vec();
    while rest.len() < MAX_RESPONSE_BYTES {
        if let Some(expected) = content_length
            && rest.len() >= expected
        {
            rest.truncate(expected);
            break;
        }
        let n = reader
            .read(&mut chunk)
            .await
            .map_err(|source| HttpClientError::Transport {
                host: host.to_owned(),
                source,
            })?;
        if n == 0 {
            break;
        }
        rest.extend_from_slice(&chunk[..n]);
    }
    if rest.len() > MAX_RESPONSE_BYTES {
        return Err(HttpClientError::ResponseTooLarge {
            host: host.to_owned(),
            limit: MAX_RESPONSE_BYTES,
        });
    }
    let body = if is_chunked { decode_chunked(&rest, host)? } else { rest };
    Ok(HttpResponse { status, body })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_response_head(
    head: &str,
    host: &str,
) -> Result<(u16, Option<usize>, bool), HttpClientError> {
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(HttpClientError::MalformedResponse {
        host: host.to_owned(),
        reason: "missing status line",
    })?;
    let mut parts = status_line.split_whitespace();
    let _version = parts.next().ok_or(HttpClientError::MalformedResponse {
        host: host.to_owned(),
        reason: "missing http version",
    })?;
    let status_str = parts.next().ok_or(HttpClientError::MalformedResponse {
        host: host.to_owned(),
        reason: "missing status code",
    })?;
    let Ok(status) = status_str.parse::<u16>() else {
        return Err(HttpClientError::MalformedResponse {
            host: host.to_owned(),
            reason: "invalid status code",
        });
    };

    let mut content_length = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                let Ok(len) = value.trim().parse::<usize>() else {
                    return Err(HttpClientError::MalformedResponse {
                        host: host.to_owned(),
                        reason: "invalid content-length header",
                    });
                };
                content_length = Some(len);
            } else if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }
    Ok((status, content_length, is_chunked))
}

fn decode_chunked(raw: &[u8], host: &str) -> Result<Vec<u8>, HttpClientError> {
    let mut out = Vec::new();
    let mut cursor = raw;
    loop {
        let Some(crlf) = cursor.windows(2).position(|window| window == b"\r\n") else {
            return Err(HttpClientError::MalformedResponse {
                host: host.to_owned(),
                reason: "truncated chunked header",
            });
        };
        let Ok(size_line) = str::from_utf8(&cursor[..crlf]) else {
            return Err(HttpClientError::MalformedResponse {
                host: host.to_owned(),
                reason: "non-utf8 chunk size",
            });
        };
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            return Err(HttpClientError::MalformedResponse {
                host: host.to_owned(),
                reason: "invalid chunk size",
            });
        };
        cursor = &cursor[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        let Some(needed) = chunk_len.checked_add(2) else {
            return Err(HttpClientError::MalformedResponse {
                host: host.to_owned(),
                reason: "chunk size overflow",
            });
        };
        if cursor.len() < needed {
            return Err(HttpClientError::MalformedResponse {
                host: host.to_owned(),
                reason: "truncated chunk body",
            });
        }
        out.extend_from_slice(&cursor[..chunk_len]);
        cursor = &cursor[needed..];
    }
    Ok(out)
}
