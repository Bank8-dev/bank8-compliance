// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Compliance
// SPDX-License-Identifier: Apache-2.0

//! Behavioural tests for the compliance screening pipeline.
//!
//! These assert what a screening engine must never get wrong, because the
//! failure mode is a missed or duplicated case rather than a wrong number:
//!
//! * a subject is found under any of the producer's key names, so an
//!   upstream naming choice cannot silently skip screening,
//! * an empty or whitespace subject never screens as a real party,
//! * an amount must be a positive decimal, and is never approximated,
//! * the same event screened twice yields the same subject, so alert
//!   deduplication is stable.

use bank8_compliance_server::worker::{extract_amount, extract_subject};
use rust_decimal::Decimal;
use serde_json::json;

fn d(s: &str) -> Decimal {
    s.parse().expect("decimal literal")
}

#[test]
fn a_subject_is_found_under_every_supported_key() {
    // Each producer names the party differently; all must screen.
    let cases = [
        ("subject", "party-a"),
        ("customer_id", "party-b"),
        ("debtor_id", "party-c"),
        ("beneficiary_id", "party-d"),
        ("account_id", "party-e"),
    ];
    for (key, value) in cases {
        let payload = json!({ key: value });
        assert_eq!(
            extract_subject(&payload).as_deref(),
            Some(value),
            "a party carried under {key:?} must be screened"
        );
    }
}

#[test]
fn the_first_present_subject_key_wins_deterministically() {
    // A payload carrying several identifiers must resolve to the same one
    // every time, or two screenings of one event could alert as two cases.
    let payload = json!({
        "subject": "primary",
        "customer_id": "secondary",
        "account_id": "tertiary"
    });
    let first = extract_subject(&payload).expect("subject");
    let second = extract_subject(&payload).expect("subject");
    assert_eq!(first, "primary");
    assert_eq!(first, second, "resolution must be stable across replays");
}

#[test]
fn an_absent_subject_yields_none() {
    for payload in [
        json!({}),
        json!({ "amount": "100" }),
        json!({ "unrelated": "value" }),
    ] {
        assert!(
            extract_subject(&payload).is_none(),
            "payload {payload} names no party"
        );
    }
}

#[test]
fn an_empty_or_whitespace_only_subject_never_screens() {
    // Screening "" against a sanctions list is a meaningless clear result that
    // would still be recorded as evidence - it must be refused instead.
    for value in ["", " ", "\t"] {
        let payload = json!({ "subject": value });
        assert!(
            extract_subject(&payload).is_none(),
            "empty subject {value:?} must not be screened"
        );
    }
}

#[test]
fn a_non_string_subject_is_ignored() {
    // Numbers and objects are not identities; falling back to them would
    // create a bogus subject.
    for payload in [
        json!({ "subject": 12345 }),
        json!({ "subject": {} }),
        json!({ "subject": [] }),
        json!({ "subject": null }),
    ] {
        assert!(
            extract_subject(&payload).is_none(),
            "payload {payload} carries no usable subject"
        );
    }
}

#[test]
fn a_subject_falls_through_a_non_string_key_to_the_next() {
    // `subject` present but unusable must not stop the search: the customer
    // id is still a valid identity to screen.
    let payload = json!({ "subject": null, "customer_id": "cust-9" });
    assert_eq!(extract_subject(&payload).as_deref(), Some("cust-9"));
}

#[test]
fn an_amount_is_read_from_a_decimal_string_exactly() {
    let payload = json!({ "amount": "1234.5678901234" });
    assert_eq!(
        extract_amount(&payload),
        Some(d("1234.5678901234")),
        "a reporting threshold must not lose precision"
    );
}

#[test]
fn a_non_positive_or_unusable_amount_yields_none() {
    for payload in [
        json!({}),
        json!({ "amount": "0" }),
        json!({ "amount": "0.00" }),
        json!({ "amount": "-100" }),
        json!({ "amount": "abc" }),
        json!({ "amount": null }),
        json!({ "amount": 100 }),
    ] {
        assert!(
            extract_amount(&payload).is_none(),
            "payload {payload} must not produce a monitoring amount"
        );
    }
}

#[test]
fn a_threshold_comparison_is_exact_at_the_boundary() {
    // Regulatory thresholds are inclusive and exact; a float round trip would
    // make a 10 000.00 transaction occasionally read as 9 999.99.
    let at_threshold = json!({ "amount": "10000.00" });
    let amount = extract_amount(&at_threshold).expect("amount");
    assert_eq!(amount, d("10000.00"));
    assert!(amount >= d("10000"), "exactly at the threshold triggers");
    assert!(amount <= d("10000"), "and is not above it");
}
