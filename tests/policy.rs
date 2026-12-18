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
/// gate, and the presentation exchange it follows is the standard's own.
#[test]
fn the_identity_verification_simulator_is_gated_and_standard_shaped() {
    let src = |name: &str| {
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(name))
            .unwrap_or_else(|e| panic!("{name}: {e}"))
    };

    let config = src("src/config.rs");
    assert!(
        config.contains("BANK8_COMPLIANCE_FEATURE_SANDBOX") && config.contains("pub sandbox: bool"),
        "the sandbox gate is off by default and read from the environment"
    );

    let handlers = src("src/handlers.rs");
    let start = handlers
        .find("pub async fn sandbox_verify_identity(")
        .expect("the identity verification simulator handler");
    let rest = &handlers[start..];
    let end = rest.find("\n/// ").unwrap_or(rest.len());
    let body = &rest[..end];
    assert!(
        body.contains("if !state.config.sandbox"),
        "the simulator answers only when the sandbox gate is on"
    );
    assert!(
        body.contains("bank8:compliance:sandbox:write"),
        "the simulator is behind its own Shield action"
    );
    assert!(
        body.contains("build_device_request(")
            && body.contains("present_document(")
            && body.contains("verify_response("),
        "the standard's presentation exchange is run, not imitated"
    );
    assert!(
        body.contains("INSERT INTO sandbox_simulations"),
        "each run is recorded so a demonstration's scripted answers stay auditable"
    );

    let sim = src("src/identity_verification_simulator.rs");
    assert!(
        sim.contains("pub const SIMULATED: bool = true;"),
        "the module is marked simulated for the exposure guard"
    );
    assert!(
        sim.contains("org.iso.18013.5.1.mDL") && sim.contains("org.iso.23220.1.pid"),
        "the document types are the standard's own"
    );

    let server = src("src/server.rs");
    assert!(
        server.contains("/v1/sandbox/identity/verify"),
        "the simulator route is served"
    );
    let reg = src("src/registration.rs");
    assert!(
        reg.contains("scope: \"bank8:compliance:sandbox:write\""),
        "the simulator scope is declared"
    );
}

/// SIM-5: the verifier refuses an over-disclosure, a missing element and an
/// unsigned response - the three ways a presentation can be wrong.
#[test]
fn the_verifier_refuses_a_presentation_that_does_not_answer_the_request() {
    use bank8_compliance_server::identity_verification_simulator as sim;
    use std::collections::BTreeMap;

    let mut subject = BTreeMap::new();
    subject.insert("family_name".to_string(), "Applicant".to_string());
    subject.insert("given_name".to_string(), "Avery".to_string());

    let request = sim::build_device_request("nfc", sim::DOC_TYPE_MDL, &["family_name"]).unwrap();
    let response = sim::present_document(&request, &subject);
    let verified = sim::verify_response(&request, &response).expect("the presentation verifies");
    assert_eq!(
        verified.elements.len(),
        1,
        "only the requested element is read"
    );

    // Over-disclosure: the holder adds an element the verifier never asked for.
    let mut over = response.clone();
    over.documents[0]
        .issuer_signed
        .name_spaces
        .get_mut(sim::NS_MDL)
        .unwrap()
        .insert("given_name".into(), "Avery".into());
    assert!(sim::verify_response(&request, &over).is_err());

    // Missing element: the response omits what the request named.
    let request2 =
        sim::build_device_request("qr", sim::DOC_TYPE_MDL, &["family_name", "given_name"]).unwrap();
    let mut missing = sim::present_document(&request2, &subject);
    missing.documents[0]
        .issuer_signed
        .name_spaces
        .get_mut(sim::NS_MDL)
        .unwrap()
        .remove("given_name");
    assert!(sim::verify_response(&request2, &missing).is_err());

    // Unsigned: the issuer's signature does not cover the elements.
    let mut unsigned = response.clone();
    unsigned.documents[0].issuer_signed.issuer_auth = false;
    assert!(sim::verify_response(&request, &unsigned).is_err());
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
        body.contains("sim::scripted_verification(") && body.contains("sim::Scene::parse("),
        "the identity check is the compliance service's own"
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
