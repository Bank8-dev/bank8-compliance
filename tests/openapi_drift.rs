// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Compliance
// SPDX-License-Identifier: Apache-2.0

//! OpenAPI drift detection - the real comparison.
//!
//! An earlier guard only asserted that the committed `docs/openapi.json`
//! contained at least N operations. That cannot detect the failure that
//! actually matters: an operation being **removed or renamed**, or a committed
//! spec that no longer matches the annotations it was generated from. A floor
//! of 30 passes happily while 20 operations drift away.
//!
//! This guard builds the spec from the running code and requires the committed
//! artifact to match it on the surfaces a client depends on:
//!
//! * every `path -> method` served by the code must exist in the committed
//!   document (nothing silently dropped),
//! * nothing may exist in the committed document that the code no longer
//!   serves (nothing silently stale - a client would call a dead endpoint),
//! * each operation's documented response status codes must match.
//!
//! Regenerate the artifact with:
//!
//! ```text
//! cargo run --offline --quiet -- --print-registration --section=openapi \
//!     > docs/openapi.json
//! ```

use std::collections::{BTreeMap, BTreeSet};
use utoipa::OpenApi as _;

/// The HTTP methods an OpenAPI path item can carry.
const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// `(path, method)` for every operation in a spec.
fn operations(spec: &serde_json::Value) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    let Some(paths) = spec.get("paths").and_then(|p| p.as_object()) else {
        return out;
    };
    for (path, item) in paths {
        let Some(item) = item.as_object() else {
            continue;
        };
        for method in METHODS {
            if item.contains_key(method) {
                out.insert((path.clone(), method.to_string()));
            }
        }
    }
    out
}

/// Per-operation response status codes.
fn response_codes(spec: &serde_json::Value) -> BTreeMap<(String, String), BTreeSet<String>> {
    let mut out = BTreeMap::new();
    let Some(paths) = spec.get("paths").and_then(|p| p.as_object()) else {
        return out;
    };
    for (path, item) in paths {
        let Some(item) = item.as_object() else {
            continue;
        };
        for method in METHODS {
            let Some(op) = item.get(method) else { continue };
            let codes: BTreeSet<String> = op
                .get("responses")
                .and_then(|r| r.as_object())
                .map(|r| r.keys().cloned().collect())
                .unwrap_or_default();
            out.insert((path.clone(), method.to_string()), codes);
        }
    }
    out
}

/// Compare a committed spec against a freshly-built one and return every
/// discrepancy. An empty vector means the artifact is current.
fn diffs(committed: &serde_json::Value, live: &serde_json::Value) -> Vec<String> {
    let mut problems = Vec::new();

    let committed_ops = operations(committed);
    let live_ops = operations(live);

    for (path, method) in live_ops.difference(&committed_ops) {
        problems.push(format!(
            "MISSING from docs/openapi.json: {} {path} - the code serves it but the committed spec does not. Regenerate the artifact.",
            method.to_uppercase()
        ));
    }
    for (path, method) in committed_ops.difference(&live_ops) {
        problems.push(format!(
            "STALE in docs/openapi.json: {} {path} - documented but no longer served, so a client would call a dead endpoint. Regenerate the artifact.",
            method.to_uppercase()
        ));
    }

    let committed_codes = response_codes(committed);
    let live_codes = response_codes(live);
    for ((path, method), live_set) in &live_codes {
        let key = (path.clone(), method.clone());
        let Some(committed_set) = committed_codes.get(&key) else {
            continue; // already reported as missing or stale
        };
        if committed_set != live_set {
            problems.push(format!(
                "RESPONSES differ for {} {path}: committed {:?} vs code {:?}",
                method.to_uppercase(),
                committed_set.iter().collect::<Vec<_>>(),
                live_set.iter().collect::<Vec<_>>()
            ));
        }
    }

    problems
}

/// Assert the committed spec matches the code, with a useful failure message.
fn assert_no_drift(committed: &serde_json::Value, live: &serde_json::Value) {
    let problems = diffs(committed, live);
    assert!(
        problems.is_empty(),
        "docs/openapi.json has drifted from the code ({} issue(s)):\n  {}\n\nRegenerate it:\n  cargo run --offline --quiet -- --print-registration --section=openapi > docs/openapi.json",
        problems.len(),
        problems.join("\n  ")
    );
}

fn load_committed() -> serde_json::Value {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/openapi.json"))
        .expect(
        "docs/openapi.json must exist - regenerate it with --print-registration --section=openapi",
    );
    serde_json::from_str(&text).expect("docs/openapi.json must be valid JSON")
}

#[test]
fn compliance_spec_matches_the_code() {
    let live = serde_json::to_value(bank8_compliance_server::openapi::ComplianceOpenApi::openapi())
        .expect("serialise live spec");
    assert_no_drift(&load_committed(), &live);
}

#[test]
fn the_drift_detector_detects_a_removed_operation() {
    // Guard the guard: a floor-based check would pass here, which is exactly
    // the failure this test exists to prevent.
    let live = serde_json::json!({
        "paths": {
            "/v1/a": { "get": { "responses": { "200": {} } } },
            "/v1/b": { "post": { "responses": { "201": {} } } }
        }
    });
    let committed = serde_json::json!({
        "paths": {
            "/v1/a": { "get": { "responses": { "200": {} } } }
        }
    });
    let problems = diffs(&committed, &live);
    assert_eq!(problems.len(), 1, "exactly the missing operation");
    assert!(
        problems[0].contains("MISSING") && problems[0].contains("/v1/b"),
        "the message must name the dropped operation, got {problems:?}"
    );
}

#[test]
fn the_drift_detector_detects_a_stale_operation() {
    let live = serde_json::json!({
        "paths": { "/v1/a": { "get": { "responses": { "200": {} } } } }
    });
    let committed = serde_json::json!({
        "paths": {
            "/v1/a": { "get": { "responses": { "200": {} } } },
            "/v1/gone": { "delete": { "responses": { "204": {} } } }
        }
    });
    let problems = diffs(&committed, &live);
    assert_eq!(problems.len(), 1);
    assert!(
        problems[0].contains("STALE") && problems[0].contains("/v1/gone"),
        "the message must name the dead endpoint, got {problems:?}"
    );
}

#[test]
fn the_drift_detector_detects_changed_response_codes() {
    let live = serde_json::json!({
        "paths": { "/v1/a": { "get": { "responses": { "200": {}, "409": {} } } } }
    });
    let committed = serde_json::json!({
        "paths": { "/v1/a": { "get": { "responses": { "200": {} } } } }
    });
    let problems = diffs(&committed, &live);
    assert_eq!(problems.len(), 1);
    assert!(
        problems[0].contains("RESPONSES") && problems[0].contains("409"),
        "the message must name the undocumented status, got {problems:?}"
    );
}

#[test]
fn an_identical_spec_reports_no_drift() {
    let spec = serde_json::json!({
        "paths": { "/v1/a": { "get": { "responses": { "200": {} } } } }
    });
    assert!(
        diffs(&spec, &spec).is_empty(),
        "a spec compared with itself has no drift"
    );
}

#[test]
fn path_parameters_are_not_mistaken_for_operations() {
    // `parameters` sits alongside methods on a path item; it must not be
    // treated as an operation or every spec would report phantom drift.
    let spec = serde_json::json!({
        "paths": {
            "/v1/a/{id}": {
                "parameters": [],
                "get": { "responses": { "200": {} } }
            }
        }
    });
    let ops = operations(&spec);
    assert_eq!(ops.len(), 1, "only the GET is an operation");
    assert!(ops.contains(&("/v1/a/{id}".to_string(), "get".to_string())));
}
