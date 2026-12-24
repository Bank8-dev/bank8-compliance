// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Compliance
// SPDX-License-Identifier: Apache-2.0

//! Sentin8:Policy wiring for Bank8:Compliance.
//!
//! The policy contract itself lives in `bank8-policy-harness` so it is written
//! and fixed once rather than eight times. What stays here is the part that is
//! genuinely service-specific: **the list of actions this service's handlers
//! declare**. That list is the claim the coverage check verifies, so sharing it
//! would defeat its purpose.
//!
//! If a handler starts requiring a new action, add it below - the harness fails
//! until the declared scope-mirror permits it.

use bank8_compliance_server::registration::SCOPE_MIRROR_POLICIES;

const SERVICE: &str = "bank8:compliance";

/// Every action a handler in this service requires. Keep in sync with the
/// `EvalTarget::new(...)` calls in `src/handlers.rs`.
const HANDLER_ACTIONS: &[&str] = &[
    "bank8:compliance:alerts:read",
    "bank8:compliance:alerts:write",
    "bank8:compliance:cases:read",
    "bank8:compliance:cases:write",
    "bank8:compliance:kyc:read",
    "bank8:compliance:kyc:write",
    "bank8:compliance:sandbox:write",
    "bank8:compliance:onboarding:read",
    "bank8:compliance:onboarding:write",
];

#[test]
fn the_service_satisfies_the_platform_policy_contract() {
    bank8_policy_harness::assert_policy_contract(SERVICE, SCOPE_MIRROR_POLICIES, HANDLER_ACTIONS);
}

/// SIM-5: the identity verification simulator answers only behind the sandbox
/// SIM-5 (migrated to Simul8:Data): the mdoc verifier is an outside party
/// resolved by the environment's provider configuration, never an in-service
/// simulator. No configured verifier = no document check.
#[test]
fn the_mdoc_verifier_is_the_configured_outside_party() {
    let src = |name: &str| {
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(name))
            .unwrap_or_else(|e| panic!("{name}: {e}"))
    };

    let config = src("src/config.rs");
    assert!(
        config.contains("BANK8_COMPLIANCE_SIMUL8_DATA_URL") && config.contains("pub simul8_data_url"),
        "the verifier URL is configured per environment, never defaulted"
    );
    assert!(
        config.contains("pub sandbox: bool"),
        "the sandbox gate is still off by default"
    );

    let handlers = src("src/handlers.rs");
    let start = handlers
        .find("pub async fn sandbox_verify_identity(")
        .expect("the identity verification handler");
    let rest = &handlers[start..];
    let end = rest.find("\n/// ").unwrap_or(rest.len());
    let body = &rest[..end];
    assert!(
        body.contains("if !state.config.sandbox"),
        "the endpoint answers only when the sandbox gate is on"
    );
    assert!(
        body.contains("bank8:compliance:sandbox:write"),
        "the endpoint is behind its own Shield action"
    );
    assert!(
        body.contains("verify_mdoc_via_outside_party("),
        "the verification asks the configured outside party"
    );
    assert!(
        body.contains("INSERT INTO sandbox_simulations"),
        "each run is recorded so a demonstration's scripted answers stay auditable"
    );

    let help = handlers
        .find("async fn verify_mdoc_via_outside_party(")
        .expect("the outside-party helper");
    let help_body = &handlers[help..help + 2000];
    assert!(
        help_body.contains("/v1/mdoc/verify"),
        "the call addresses the mdoc verifier's own endpoint"
    );
    assert!(
        help_body.contains("no mdoc verifier is configured for this environment"),
        "an environment with no verifier fails closed, never invents a check"
    );

    // The in-service simulator is gone: the outside party owns the protocol.
    assert!(
        !std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("src/identity_verification_simulator.rs")
            .exists(),
        "the in-service identity verification simulator has been removed"
    );

    let server = src("src/server.rs");
    assert!(
        server.contains("/v1/sandbox/identity/verify"),
        "the verification route is served"
    );
    let reg = src("src/registration.rs");
    assert!(
        reg.contains("scope: \"bank8:compliance:sandbox:write\""),
        "the sandbox scope is declared"
    );
    assert!(
        reg.contains("bank8-compliance-simul8"),
        "the outbound workload grant to the configured verifier is declared"
    );
}

/// BRD-10: onboarding with identity verification - the application, its
/// identity check, the operator decision and the account issuance on approval.
#[test]
fn onboarding_runs_the_identity_check_and_issues_accounts_on_approval() {
    let src = |name: &str| {
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(name))
            .unwrap_or_else(|e| panic!("{name}: {e}"))
    };
    let handlers = src("src/handlers.rs");
    let start = handlers
        .find("pub async fn create_onboarding_application(")
        .expect("the onboarding application handler");
    let rest = &handlers[start..];
    let end = rest.find("\n/// ").unwrap_or(rest.len());
    let body = &rest[..end];
    assert!(
        body.contains("bank8:compliance:onboarding:write"),
        "the application is behind its own Shield action"
    );
    assert!(
        body.contains("verify_mdoc_via_outside_party("),
        "the identity check asks the configured outside party"
    );
    assert!(
        body.contains("INSERT INTO onboarding_applications"),
        "the application is recorded"
    );
    assert!(
        body.contains("issue_account("),
        "an approval issues the first account through the ledger's public API"
    );

    let issue_start = handlers
        .find("async fn issue_account(")
        .expect("the account issuance helper");
    let issue = &handlers[issue_start..];
    let issue_end = issue.find("\n/// ").unwrap_or(issue.len());
    let issue_body = &issue[..issue_end];
    assert!(
        issue_body.contains("/v1/accounts") && issue_body.contains("/v1/products"),
        "the issuance calls the ledger's public account and product routes"
    );
    assert!(
        issue_body.contains("ledger_http"),
        "the issuance presents the workload certificate transport"
    );

    let decide = handlers
        .find("pub async fn decide_onboarding_application(")
        .expect("the operator decision handler");
    let decide_body = &handlers[decide..];
    let decide_end = decide_body.find("\n/// ").unwrap_or(decide_body.len());
    let d = &decide_body[..decide_end];
    assert!(
        d.contains("already '{current}'") || d.contains("already decided"),
        "a decided application is terminal"
    );
    assert!(
        d.contains("decided_by"),
        "the operator who decided is recorded"
    );

    let server = src("src/server.rs");
    assert!(
        server.contains("/v1/onboarding/applications") && server.contains("/v1/admin/onboarding"),
        "the onboarding routes are served"
    );
    let reg = src("src/registration.rs");
    assert!(
        reg.contains("scope: \"bank8:compliance:onboarding:write\"")
            && reg.contains("bank8-compliance-ledger"),
        "the onboarding scopes and the ledger workload grant are declared"
    );
    let sql = src("sql/init.sql");
    assert!(
        sql.contains("CREATE TABLE IF NOT EXISTS compliance.onboarding_applications"),
        "the applications table exists"
    );
}
