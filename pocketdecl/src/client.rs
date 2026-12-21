//! The Pocket ID HTTP client: `ureq` + `rustls`, the API key in the
//! `X-API-KEY` header only, paginated lists, and the shell's error format
//! `HTTP <code> from <METHOD> <path>: <first 300 bytes>` where `<path>` is
//! the path as the shell's `api()` saw it (without the `/api` prefix).
//!
//! `CA_FILE` empty means the platform verifier (system roots) and plain
//! HTTP still works in tests; a non-empty `CA_FILE` is read up front and
//! only its certificates are trusted.

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use ureq::tls::{parse_pem, Certificate, PemItem, RootCerts, TlsConfig};

pub struct Client {
    agent: ureq::Agent,
    base_url: String,
    api_key: String,
}

impl Client {
    /// Build the agent. `ca_pem` is the trust store read from a non-empty
    /// `CA_FILE`; `None` (empty/unset `CA_FILE`) selects the platform
    /// verifier. A file that holds no certificates trusts nothing over
    /// HTTPS (plain HTTP is unaffected).
    pub fn agent_with_roots(
        ca_pem: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<ureq::Agent, String> {
        let root_certs = match ca_pem {
            None => RootCerts::PlatformVerifier,
            Some(bytes) => {
                let certs: Vec<Certificate<'static>> = parse_pem(bytes)
                    .filter_map(|item| match item {
                        Ok(PemItem::Certificate(cert)) => Some(cert.to_owned()),
                        _ => None,
                    })
                    .collect();
                RootCerts::Specific(Arc::new(certs))
            }
        };
        #[allow(deprecated)] // ring keeps the static build free of a C toolchain beyond cc
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = TlsConfig::builder()
            .root_certs(root_certs)
            .unversioned_rustls_crypto_provider(provider)
            .build();
        Ok(ureq::Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .timeout_global(Some(timeout))
            .build()
            .into())
    }

    pub fn new(base_url: &str, api_key: &str, agent: ureq::Agent) -> Client {
        Client {
            agent,
            base_url: base_url.trim_end_matches('/').to_owned(),
            api_key: api_key.to_owned(),
        }
    }

    /// One `/api` round trip. `path` is the path the shell's `api()` was
    /// handed (e.g. `/oidc/clients`); the URL is `$POCKET_ID_URL/api<path>`.
    /// On a non-2xx answer the error is the shell's
    /// `HTTP <code> from <METHOD> <path>: <body>` with the body truncated to
    /// its first 300 bytes.
    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
        let url = format!("{}/api{path}", self.base_url);
        let resp = match method {
            "GET" => self
                .agent
                .get(&url)
                .header("X-API-KEY", self.api_key.clone())
                .call()
                .map_err(|e| describe(&e))?,
            "POST" => {
                let bytes = serde_json::to_vec(body.unwrap()).map_err(|e| e.to_string())?;
                self.agent
                    .post(&url)
                    .header("X-API-KEY", self.api_key.clone())
                    .header("Content-Type", "application/json")
                    .send(bytes)
                    .map_err(|e| describe(&e))?
            }
            "PUT" => {
                let bytes = serde_json::to_vec(body.unwrap()).map_err(|e| e.to_string())?;
                self.agent
                    .put(&url)
                    .header("X-API-KEY", self.api_key.clone())
                    .header("Content-Type", "application/json")
                    .send(bytes)
                    .map_err(|e| describe(&e))?
            }
            "DELETE" => self
                .agent
                .delete(&url)
                .header("X-API-KEY", self.api_key.clone())
                .call()
                .map_err(|e| describe(&e))?,
            _ => return Err(format!("unsupported method {method}")),
        };
        let status = resp.status().as_u16();
        let bytes = resp.into_body().read_to_vec().map_err(|e| e.to_string())?;
        if !(200..300).contains(&status) {
            let shown = String::from_utf8_lossy(&bytes[..bytes.len().min(300)]);
            return Err(format!("HTTP {status} from {method} {path}: {shown}"));
        }
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid JSON from {method} {path}: {e}"))
    }

    /// `GET /healthz` for the wait loop: true only on 2xx.
    pub fn health_ok(&self) -> bool {
        let url = format!("{}/healthz", self.base_url);
        match self
            .agent
            .get(&url)
            .header("X-API-KEY", self.api_key.clone())
            .call()
        {
            Ok(resp) => (200..300).contains(&resp.status().as_u16()),
            Err(_) => false,
        }
    }

    pub fn get(&self, path: &str) -> Result<Value, String> {
        self.call("GET", path, None)
    }

    pub fn post(&self, path: &str, body: &Value) -> Result<Value, String> {
        self.call("POST", path, Some(body))
    }

    pub fn put(&self, path: &str, body: &Value) -> Result<Value, String> {
        self.call("PUT", path, Some(body))
    }

    pub fn delete(&self, path: &str) -> Result<Value, String> {
        self.call("DELETE", path, None)
    }

    /// Every page of a paginated list, concatenated `.data` in page order.
    /// An answer without its list or its counts, and fewer entries than the
    /// server counts, are a failed read: an unread list is never an empty one.
    pub fn list(&self, path: &str) -> Result<Vec<Value>, String> {
        let mut out: Vec<Value> = Vec::new();
        let mut page: u64 = 1;
        let mut pages: u64 = 1;
        let mut total: u64 = 0;
        while page <= pages {
            let p = format!("{path}?pagination%5Blimit%5D=100&pagination%5Bpage%5D={page}");
            let v = self.get(&p)?;
            let unread = || format!("GET {path}: the answer is not a page of a list");
            let count = |key: &str| {
                v.get("pagination")
                    .and_then(|pg| pg.get(key))
                    .and_then(Value::as_u64)
            };
            pages = count("totalPages").ok_or_else(unread)?;
            total = count("totalItems").ok_or_else(unread)?;
            match v.get("data") {
                Some(Value::Array(data)) => out.extend(data.iter().cloned()),
                Some(Value::Null) if total == 0 => {}
                _ => return Err(unread()),
            }
            page += 1;
        }
        if (out.len() as u64) < total {
            return Err(format!(
                "GET {path}: {} of {total} entries were answered",
                out.len()
            ));
        }
        Ok(out)
    }
}

fn describe(e: &ureq::Error) -> String {
    // ureq errors never carry request bodies or headers; keep the message short.
    e.to_string()
}
