//! The LLDAP HTTP and GraphQL client: login, queries and mutations, exactly the
//! texts the shell program and the upstream `bootstrap.sh` (lldap v0.6.3) sent.
//!
//! Everything goes through the request body as JSON, never through a command
//! line, so a large payload (the live directory, avatars) has no size limit
//! here. The admin password lives only in memory in this process and is sent
//! in the login body; the token is sent only in an `Authorization` header.

use std::sync::Arc;

use serde_json::{json, Value};
use ureq::tls::{parse_pem, Certificate, PemItem, RootCerts, TlsConfig};

pub struct Client {
    agent: ureq::Agent,
    base_url: String,
    token: String,
}

impl Client {
    /// Build the agent. `ca_pem` is the DER/PEM trust store from `LLDAP_CA_FILE`;
    /// an empty file means no roots (the shell's curl with an empty `--cacert`
    /// file behaves the same for plain HTTP, and refuses every certificate for
    /// HTTPS). A missing file fails here, before any request, like curl's
    /// `--cacert` error.
    pub fn agent_with_roots(ca_pem: &[u8]) -> Result<ureq::Agent, String> {
        let certs: Vec<Certificate<'static>> = parse_pem(ca_pem)
            .filter_map(|item| match item {
                Ok(PemItem::Certificate(cert)) => Some(cert.to_owned()),
                _ => None,
            })
            .collect();
        #[allow(deprecated)] // ring keeps the static build free of a C toolchain beyond cc
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::Specific(Arc::new(certs)))
            .unversioned_rustls_crypto_provider(provider)
            .build();
        Ok(ureq::Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .build()
            .into())
    }

    pub fn with_agent(base_url: &str, agent: ureq::Agent) -> Client {
        Client {
            agent,
            base_url: base_url.trim_end_matches('/').to_owned(),
            token: String::new(),
        }
    }

    /// One HTTP round trip. Returns the status and the body. An empty body on
    /// a health check is fine; callers decide what counts as failure.
    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Vec<u8>), String> {
        let url = format!("{}{}", self.base_url, path);
        let auth = if self.token.is_empty() {
            None
        } else {
            Some(format!("Bearer {}", self.token))
        };
        let resp = if method == "GET" {
            let mut req = self.agent.get(&url);
            if let Some(a) = &auth {
                req = req.header("Authorization", a.clone());
            }
            req.call().map_err(|e| describe(&e))?
        } else {
            let mut req = self
                .agent
                .post(&url)
                .header("Content-Type", "application/json");
            if let Some(a) = &auth {
                req = req.header("Authorization", a.clone());
            }
            match body {
                Some(b) => req
                    .send(serde_json::to_vec(b).map_err(|e| e.to_string())?)
                    .map_err(|e| describe(&e))?,
                None => req.send(Vec::<u8>::new()).map_err(|e| describe(&e))?,
            }
        };
        let status = resp.status().as_u16();
        let bytes = resp.into_body().read_to_vec().map_err(|e| e.to_string())?;
        Ok((status, bytes))
    }

    /// `GET /health` as the shell's wait loop sees it: success only on 2xx.
    pub fn health_ok(&self) -> bool {
        match self.call("GET", "/health", None) {
            Ok((status, _)) => (200..300).contains(&status),
            Err(_) => false,
        }
    }

    /// `POST /auth/simple/login` with {username, password}; returns the token.
    /// On a non-2xx answer or a missing token the shell's pipeline (`curl -f` |
    /// `jq -er .token`) died with curl's or jq's exit code; here that is an
    /// error the caller turns into exit 4 (`PROTOCOL_EXIT`).
    pub fn login(&mut self, username: &str, password: &str) -> Result<(), String> {
        let body = json!({"username": username, "password": password});
        let (status, bytes) = self.call("POST", "/auth/simple/login", Some(&body))?;
        if !(200..300).contains(&status) {
            return Err(format!("login answered HTTP {status}"));
        }
        let v: Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("the login answer is not JSON: {e}"))?;
        let token = v
            .get("token")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| "the login answer carries no token".to_owned())?;
        self.token = token.to_owned();
        Ok(())
    }

    /// One GraphQL call with an explicit operation name, the shape the upstream
    /// script's `make_query` sends: {"query": ..., "operationName": ..., "variables": {...}}.
    pub fn gql_named(
        &self,
        query: &str,
        operation: &str,
        variables: Value,
    ) -> Result<Value, String> {
        let body = json!({"query": query, "operationName": operation, "variables": variables});
        self.gql_body(&body)
    }

    /// One GraphQL call with only {"query": ...}, the shape the shell's `gql()` sends.
    pub fn gql_query(&self, query: &str) -> Result<Value, String> {
        let body = json!({"query": query});
        self.gql_body(&body)
    }

    fn gql_body(&self, body: &Value) -> Result<Value, String> {
        let (status, bytes) = self.call("POST", "/api/graphql", Some(body))?;
        if !(200..300).contains(&status) {
            return Err(format!("the GraphQL endpoint answered HTTP {status}"));
        }
        serde_json::from_slice(&bytes).map_err(|e| format!("the GraphQL answer is not JSON: {e}"))
    }
}

fn describe(e: &ureq::Error) -> String {
    // ureq errors never carry request bodies or headers; keep the message short.
    e.to_string()
}

/// True when a mutation answer has no `errors` and every `data.*.ok` is true,
/// the shell's prune check: `(.errors | not) and ([.data[]?.ok] | all)`.
pub fn mutation_ok(v: &Value) -> bool {
    if v.get("errors").is_some_and(|e| !e.is_null()) {
        return false;
    }
    let Some(data) = v.get("data").and_then(Value::as_object) else {
        return false;
    };
    data.values()
        .all(|field| field.get("ok") == Some(&Value::Bool(true)))
}
