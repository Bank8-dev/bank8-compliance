// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Compliance
// SPDX-License-Identifier: Apache-2.0

//! Compliance configuration.
//!
//! URLs only - no tokens. Compliance's inputs are Bus events and its
//! outputs (alert/case/suspicious:detected) ride the local outbox →
//! shell relay (compliance DESIGN.md §8) - `suspicious:detected` reaches
//! Reporting through Bus, never a direct call. The only outbound identity
//! is the worker's own certificate-presenting Bus client built in
//! `worker.rs` (CERTFREE-4V - single identity plane, principles §4.1):
//! a failed certificate mint fails the consume closed; there is no
//! static-token fallback.

use std::env;

use sentin8::auth::client::{Client as AuthClient, ClientOptions};

/// Compliance configuration.
#[derive(Clone)]
pub struct ComplianceConfig {
    pub port: u16,
    pub database_url: String,
    pub sentin8_auth_issuer: String,
    pub sentin8_auth_jwks_url: String,
    pub sentin8_bus_url: String,
    /// Bus stream families the screening worker consumes
    /// (`payments`, `ledger`).
    pub consume_families: Vec<String>,
    /// Shared Auth client - constructed once so the discovery and JWKS
    /// caches are reused across every request.
    pub sentin8_auth_client: AuthClient,
    /// Sandbox-only simulators (SIM-5): the identity verification simulator
    /// answers only when this gate is on. Off by default, so a production
    /// deployment never serves a scripted check as a real one.
    pub sandbox: bool,
    /// The ledger's base URL - an onboarding application that is approved
    /// issues its accounts through the ledger's public API. Derived from the
    /// deployment domain, never hardcoded.
    pub sentin8_ledger_url: String,
    /// The Simul8:Data base URL - an environment that adopted the mdoc
    /// verifier simulator points this at the simulator; unset (or empty)
    /// keeps the in-service scripted verification. Nothing defaults to a
    /// simulator.
    pub simul8_data_url: String,
    /// Certificate-presenting transport for the `bank8-compliance-simul8`
    /// workload: the mdoc verifier simulator is an outside party reached
    /// over TLS with this workload's certificate.
    pub simul8_http: Option<reqwest::Client>,
    /// Certificate-presenting transport for the `bank8-compliance-ledger`
    /// workload: the approval path issues accounts through the ledger's public
    /// API, and the TLS handshake IS the identity. `None` means the transport
    /// could not be built at boot, so an approval leaves the account issuance
    /// owed rather than degrading to a weaker channel.
    pub ledger_http: Option<reqwest::Client>,
}

impl ComplianceConfig {
    pub fn from_env() -> Self {
        let cfg = sentin8::config::Sentin8Config::from_env();
        Self {
            port: env::var("BANK8_COMPLIANCE_PORT")
                .expect("BANK8_COMPLIANCE_PORT must be set by captain")
                .parse()
                .expect("BANK8_COMPLIANCE_PORT must be a valid u16"),
            database_url: env::var("BANK8_COMPLIANCE_DATABASE_URL").unwrap_or_else(|_| {
                env::var("DATABASE_URL").unwrap_or_else(|_| {
                    sentin8::config::Sentin8Config::default_database_url().to_string()
                })
            }),
            sentin8_auth_issuer: env::var("SENTIN8_AUTH_ISSUER")
                .unwrap_or_else(|_| cfg.sentin8_auth_issuer()),
            sentin8_auth_jwks_url: env::var("SENTIN8_AUTH_JWKS_URL")
                .unwrap_or_else(|_| cfg.sentin8_auth_jwks_url()),
            sentin8_bus_url: env::var("SENTIN8_BUS_URL").unwrap_or_else(|_| cfg.sentin8_bus_url()),
            consume_families: env::var("BANK8_COMPLIANCE_CONSUME_FAMILIES")
                .map(|s| {
                    s.split(',')
                        .map(|f| f.trim().to_string())
                        .filter(|f| !f.is_empty())
                        .collect()
                })
                .unwrap_or_else(|_| vec!["payments".into(), "ledger".into()]),
            sentin8_auth_client: AuthClient::new(ClientOptions {
                base_url: env::var("SENTIN8_AUTH_ISSUER")
                    .unwrap_or_else(|_| cfg.sentin8_auth_issuer()),
                ..Default::default()
            }),
            sandbox: match env::var("BANK8_COMPLIANCE_FEATURE_SANDBOX") {
                Ok(v) if v.is_empty() => false,
                Ok(v) => matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes"),
                Err(_) => false,
            },
            sentin8_ledger_url: env::var("BANK8_LEDGER_URL")
                .unwrap_or_else(|_| format!("https://{}", cfg.platform_domain("bank8:ledger"))),
            simul8_data_url: env::var("BANK8_COMPLIANCE_SIMUL8_DATA_URL")
                .unwrap_or_default()
                .trim_end_matches('/')
                .to_string(),
            simul8_http: None,
            ledger_http: None,
        }
    }
}
