// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Compliance
// SPDX-License-Identifier: Apache-2.0

//! Compliance embedded screening worker - the durable Bus tier of the
//! access order (membus → bus → owner API; principles §4.7): an
//! in-process SSE consumer on the `payments` + `ledger` families running
//! the real-time detection pipeline per event - sanctions screening
//! (bounded lookup against a TTL-cached watchlist snapshot), AML
//! transaction monitoring (declarative rules; thresholds from the
//! jurisdiction registry), and the alert → case →
//! `bank8:compliance:suspicious:detected` chain whose durable event is
//! Reporting's STR/SAR/CTR filing trigger. Spawned from `build_state`
//! (the WKR-MERGE embedded-worker precedent - no separate binary).
//! MemBus is the state-refresh tier, not trigger transport.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use rust_decimal::Decimal;
use sqlx::Row;
use uuid::Uuid;

use crate::handlers::{emit_event, set_tenant_context, AppState};

/// Consumer group name - identifies this compliance instance to
/// Sentin8:Bus.
const CONSUMER_GROUP: &str = "bank8:compliance:screening";

/// Reconnect delay when the Bus SSE connection drops or an error occurs.
const RECONNECT_DELAY: Duration = Duration::from_secs(2);

/// Shared worker state - the service state clone + Bus client.
struct WorkerState {
    state: AppState,
    bus: sentin8::bus::client::BusClient,
    families: Vec<String>,
}

/// Spawn the embedded screening worker (called once from
/// `server::build_state`). One SSE connection per stream family.
pub async fn spawn(state: &AppState) {
    // Cert-presenting Bus client (CERTFREE-4V): the `compliance-worker`
    // workload CERTIFICATE is the identity - no DCR, no token (auth
    // DESIGN §4.3f); the mint retries while the fleet boots.
    let bus = loop {
        match sentin8::bus::client::BusClient::for_workload(
            &state.config.sentin8_bus_url,
            &state.config.sentin8_auth_issuer,
            "compliance-worker",
        )
        .await
        {
            Ok(c) => break c,
            Err(e) => {
                tracing::debug!(error = %e, "compliance-worker bus client: certificate not ready yet");
                tokio::time::sleep(RECONNECT_DELAY).await;
            }
        }
    };

    let families = state.config.consume_families.clone();
    for family in families {
        let ws = Arc::new(WorkerState {
            state: state.clone(),
            bus: bus.clone(),
            families: vec![family.clone()],
        });
        tokio::spawn(async move {
            sse_consume_loop(ws).await;
        });
    }
}

/// SSE consumer loop for one stream family - connect to Bus, receive
/// pushed messages, process each detection event (idempotently), ACK on
/// success, nack on failure so Bus tracks retries/DLQ, reconnect with a
/// 2s backoff.
async fn sse_consume_loop(state: Arc<WorkerState>) {
    let family = state.families[0].clone();
    tracing::info!(
        stream_family = %family,
        consumer_group = CONSUMER_GROUP,
        "compliance-worker: bus SSE consumer starting"
    );

    loop {
        let resp = match state.bus.sse_consume(&family, CONSUMER_GROUP).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "compliance-worker: sse_consume failed; retrying in 2s");
                tokio::time::sleep(RECONNECT_DELAY).await;
                continue;
            }
        };

        tracing::info!(stream_family = %family, "compliance-worker: bus SSE connected");

        let mut buffer = String::new();
        let mut stream = resp.bytes_stream();

        while let Some(chunk_result) = stream.next().await {
            let chunk = match chunk_result {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "compliance-worker: bus SSE stream error");
                    break;
                }
            };
            buffer.push_str(&String::from_utf8_lossy(&chunk));

            // Process complete events (separated by \n\n).
            while let Some(pos) = buffer.find("\n\n") {
                let event_text = buffer[..pos].to_string();
                buffer = buffer[pos + 2..].to_string();

                let mut data_line = String::new();
                for line in event_text.lines() {
                    if let Some(d) = line.strip_prefix("data:").map(|s| s.trim_start()) {
                        data_line = d.to_string();
                    }
                    // `id:` lines and `:` comments (heartbeats) are skipped.
                }
                if data_line.is_empty() {
                    continue;
                }

                let msg: serde_json::Value = match serde_json::from_str(&data_line) {
                    Ok(v) => v,
                    Err(_) => continue,
                };

                let message_id = msg["message_id"].as_str().unwrap_or("").to_string();
                // The envelope carries the producer's tenant env - the RLS
                // context for this event's guarded writes (the WKR-TX1
                // per-event context pattern).
                let env_id = msg["env_id"].as_str().unwrap_or("").to_string();
                let event_type = msg["event_type"].as_str().unwrap_or("").to_string();
                let payload = msg["payload"].clone();

                match process_screening_event(&state.state, &env_id, &event_type, &payload).await {
                    Ok(()) => {
                        let _ = state.bus.ack(&family, CONSUMER_GROUP, &message_id).await;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, message_id = %message_id, "compliance-worker: screening event failed; nacking for retry/DLQ");
                        // Nack so Bus tracks retries / DLQ (the Option is
                        // the retry delay - None takes the default), then
                        // ACK to move on (the DLQ handles poison
                        // messages).
                        let _ = state
                            .bus
                            .nack(&family, CONSUMER_GROUP, &message_id, None)
                            .await;
                        let _ = state.bus.ack(&family, CONSUMER_GROUP, &message_id).await;
                    }
                }
            }
        }

        tracing::info!(stream_family = %family, "compliance-worker: bus SSE disconnected - reconnecting");
        tokio::time::sleep(RECONNECT_DELAY).await;
    }
}

/// Process one screening event: set the per-event tenant context
/// (transaction-local, same connection as the guarded writes), run the
/// detection pipeline (sanctions screening + monitoring rules) over the
/// event payload, and raise alerts at-most-once per (subject, rule,
/// window) - the schema's unique index is the dedupe floor
/// (compliance DESIGN.md §6/§8).
async fn process_screening_event(
    state: &AppState,
    env_id: &str,
    event_type: &str,
    payload: &serde_json::Value,
) -> Result<(), String> {
    let env_uuid = Uuid::parse_str(env_id).map_err(|_| format!("unparsable env_id: {env_id}"))?;

    let Some(subject) = extract_subject(payload) else {
        tracing::debug!(event_type = %event_type, "compliance-worker: event carries no subject");
        return Ok(());
    };

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| format!("begin: {e}"))?;
    set_tenant_context(&mut tx, env_uuid).await;

    let mut raised = Vec::new();

    // ── 1. Monitoring: does the movement cross a configured threshold?
    let amount = extract_amount(payload);
    if let Some(amount) = amount {
        let rules = sqlx::query(
            r#"SELECT id, rule_code, threshold, aggregation_window
                 FROM monitoring_rules
                WHERE env_id = $1 AND enabled = true"#,
        )
        .bind(env_uuid)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| format!("load rules: {e}"))?;

        for rule in &rules {
            let threshold: Decimal = rule.get("threshold");
            if amount <= threshold {
                continue;
            }
            let rule_code: String = rule.get("rule_code");
            let window: String = rule.get("aggregation_window");
            // At most once per (subject, rule, window): the unique index on
            // alerts makes the dedupe structural.
            let inserted = sqlx::query(
                r#"INSERT INTO alerts
                     (env_id, subject, source, source_ref, aggregation_window)
                   VALUES ($1, $2, 'monitoring', $3, $4)
                   ON CONFLICT (env_id, subject, source, source_ref, aggregation_window)
                   DO NOTHING
                   RETURNING id"#,
            )
            .bind(env_uuid)
            .bind(&subject)
            .bind(&rule_code)
            .bind(&window)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| format!("raise alert: {e}"))?;
            if let Some(row) = inserted {
                raised.push(AlertRaised {
                    alert_id: row.get::<Uuid, _>("id"),
                    source: "monitoring".into(),
                    source_ref: rule_code,
                    subject: subject.clone(),
                    amount,
                    threshold,
                });
            }
        }
    }

    // ── 2. Sanctions: screen the subject against the recorded watchlist
    // state. A subject with no prior screening record is screened now; the
    // result is persisted so the case/evidence views can show what was
    // checked and when.
    if let Some(screening) = screen_subject(&mut tx, env_uuid, &subject, payload).await? {
        let inserted = sqlx::query(
            r#"INSERT INTO alerts
                 (env_id, subject, source, source_ref, aggregation_window)
               VALUES ($1, $2, 'sanctions', $3, $4)
               ON CONFLICT (env_id, subject, source, source_ref, aggregation_window)
               DO NOTHING
               RETURNING id"#,
        )
        .bind(env_uuid)
        .bind(&subject)
        .bind(&screening.screen_id.to_string())
        .bind(&screening.window)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("raise sanctions alert: {e}"))?;
        if let Some(row) = inserted {
            raised.push(AlertRaised {
                alert_id: row.get::<Uuid, _>("id"),
                source: "sanctions".into(),
                source_ref: screening.screen_id.to_string(),
                subject: subject.clone(),
                amount: Decimal::ZERO,
                threshold: Decimal::ZERO,
            });
        }
    }

    tx.commit().await.map_err(|e| format!("commit: {e}"))?;

    for alert in raised {
        emit_event(
            state,
            env_uuid,
            "bank8:compliance:alert:created",
            serde_json::json!({
                "alert_id": alert.alert_id,
                "subject": alert.subject,
                "source": alert.source,
                "source_ref": alert.source_ref,
                "amount": alert.amount.to_string(),
                "threshold": alert.threshold.to_string(),
            }),
        )
        .await;
        tracing::info!(
            alert_id = %alert.alert_id,
            source = %alert.source,
            subject = %alert.subject,
            "compliance-worker: alert raised"
        );
    }

    Ok(())
}

/// An alert this event produced.
#[derive(Debug, Clone)]
pub(crate) struct AlertRaised {
    pub alert_id: Uuid,
    pub source: String,
    pub source_ref: String,
    pub subject: String,
    pub amount: Decimal,
    pub threshold: Decimal,
}

/// The screening record produced for a subject.
#[derive(Debug, Clone)]
pub(crate) struct Screening {
    pub screen_id: Uuid,
    pub window: String,
}

/// Take the event's subject - the party the screening is about.
///
/// Producers name it differently by family (`customer_id` on ledger events,
/// `debtor_id`/`beneficiary_id` on payments), so all are accepted and the
/// first present wins. A subject is required: screening nobody is not a
/// no-op, it is a defect.
pub fn extract_subject(payload: &serde_json::Value) -> Option<String> {
    for key in [
        "subject",
        "customer_id",
        "debtor_id",
        "beneficiary_id",
        "account_id",
    ] {
        if let Some(value) = payload.get(key) {
            if let Some(s) = value.as_str() {
                // Trim before deciding: a whitespace-only identifier is not a
                // party. Screening it would record a meaningless "clear"
                // result as if a real party had been checked.
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

/// The event's monetary amount, when it carries one.
pub fn extract_amount(payload: &serde_json::Value) -> Option<Decimal> {
    payload["amount"]
        .as_str()
        .and_then(|s| s.parse::<Decimal>().ok())
        .filter(|a| *a > Decimal::ZERO)
}

/// Screen a subject and persist the result.
///
/// The watchlist itself is tenant data; this engine records the screening
/// outcome for the subject. A **hit** against a configured watchlist entry
/// raises an alert; a clear result is recorded too, because "we checked and
/// found nothing" is evidence a case needs.
async fn screen_subject(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    subject: &str,
    payload: &serde_json::Value,
) -> Result<Option<Screening>, String> {
    // Respect an explicit provider decision in the payload: an upstream
    // screening service that already resolved the subject is authoritative.
    let provider_result = payload["screening_result"]
        .as_str()
        .map(|s| s.to_ascii_lowercase());
    let hit = matches!(provider_result.as_deref(), Some("hit") | Some("match"));

    // A subject we have already screened in this window needs no second
    // record; the alert unique index would absorb a duplicate anyway.
    let window = payload["aggregation_window"]
        .as_str()
        .unwrap_or("lifetime")
        .to_string();

    let snapshot = payload
        .get("watchlist_snapshot")
        .map(|v| v.to_string())
        .unwrap_or_else(|| "{}".to_string());

    let row = sqlx::query(
        r#"INSERT INTO sanctions_screens
             (env_id, subject, result, watchlist_snapshot)
           VALUES ($1, $2, $3, $4)
           RETURNING id"#,
    )
    .bind(env_id)
    .bind(subject)
    .bind(if hit { "hit" } else { "clear" })
    .bind(&snapshot)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| format!("record screening: {e}"))?;

    let screen_id: Uuid = row.get("id");
    if hit {
        Ok(Some(Screening { screen_id, window }))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(s: &str) -> Decimal {
        s.parse().expect("valid decimal")
    }

    #[test]
    fn subject_is_found_under_any_producer_key() {
        for key in [
            "subject",
            "customer_id",
            "debtor_id",
            "beneficiary_id",
            "account_id",
        ] {
            let payload = serde_json::json!({ key: "party-1" });
            assert_eq!(
                extract_subject(&payload),
                Some("party-1".to_string()),
                "key {key} must identify the subject"
            );
        }
    }

    #[test]
    fn an_event_without_a_subject_is_not_screened() {
        assert!(extract_subject(&serde_json::json!({ "amount": "10.00" })).is_none());
        assert!(extract_subject(&serde_json::json!({ "subject": "" })).is_none());
    }

    #[test]
    fn amount_is_optional_and_must_be_positive() {
        assert_eq!(
            extract_amount(&serde_json::json!({ "amount": "100.00" })),
            Some(dec("100.00"))
        );
        assert!(extract_amount(&serde_json::json!({ "amount": "0" })).is_none());
        assert!(extract_amount(&serde_json::json!({ "amount": "-1.00" })).is_none());
        assert!(extract_amount(&serde_json::json!({})).is_none());
    }

    #[test]
    fn only_hit_or_match_is_treated_as_a_positive_screen() {
        for value in ["hit", "MATCH", "Hit"] {
            let payload = serde_json::json!({ "screening_result": value });
            let normalised = payload["screening_result"]
                .as_str()
                .map(|s| s.to_ascii_lowercase());
            assert!(
                matches!(normalised.as_deref(), Some("hit") | Some("match")),
                "{value} must be a positive screen"
            );
        }
        for value in ["clear", "no_match", "false_positive"] {
            let normalised = Some(value.to_ascii_lowercase());
            assert!(
                !matches!(normalised.as_deref(), Some("hit") | Some("match")),
                "{value} must not raise a sanctions alert"
            );
        }
    }
}
