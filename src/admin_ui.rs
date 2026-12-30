// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Compliance
// SPDX-License-Identifier: Apache-2.0

//! Bank8:Compliance Admin UI handlers - SDUI (Server-Driven UI)
//! definitions for the alert queue and case investigation pages. Icons
//! are Material Icons code points (hex strings), per principles §4.15.

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    Json,
};
use sentin8::sdui::page::*;
use sentin8::sdui::response::AdminUiResponse;
use sentin8::sdui::widget::*;
use sqlx::Row;

use crate::auth;
use crate::handlers::{set_tenant_context, AppState};

/// GET /v1/admin/ui/{page} - return the SDUI definition for the requested
/// admin page.
#[utoipa::path(
    get,
    path = "/v1/admin/ui/{page}",
    params(
        ("page" = String, Path, description = "SDUI page name"),
        ("target_env_id" = String, Query, description = "Target env (RLS context)")
    ),
    responses(
        (status = 200, description = "SDUI page definition", body = sentin8::sdui::AdminUiResponse),
        (status = 403, description = "Caller lacks the admin scope"),
    ),
    security(("bank8:admin" = [])),
    tag = "admin-ui",
)]
pub async fn get_admin_ui(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(page): Path<String>,
) -> Result<Json<AdminUiResponse>, (axum::http::StatusCode, String)> {
    let _a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &_a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:alerts:read"),
    )
    .await?;

    let page_def = match page.as_str() {
        "overview" => overview_page(),
        "alerts" => alerts_page(),
        "cases" => cases_page(),
        "onboarding" => onboarding_page(),
        // ── Policy Studio (design §3.7) - shared page constructors; the
        // guard guarantees `Some` (§3.7 dispatch).
        p if sentin8::sdui::policy_page("bank8:compliance", p).is_some() => {
            sentin8::sdui::policy_page("bank8:compliance", p)
                .expect("policy_page checked in guard")
                .build()
        }
        // ── Relations (ReBAC) + attributes (ABAC) - shared vertical pages ──
        "relations" => bank8::sdui::relations_page(),
        "attributes" => bank8::sdui::attributes_page(),
        _ => {
            return Err((
                axum::http::StatusCode::NOT_FOUND,
                format!("Unknown admin UI page: {page}"),
            ))
        }
    };

    Ok(Json(AdminUiResponse::page(page_def)))
}

fn overview_page() -> AdminUiPage {
    AdminPage::new("Compliance Overview")
        .widget(SduiWidget::Card(WidgetCard {
            title: Some("Detection & Investigation".into()),
            subtitle: None,
            children: vec![
                SduiWidget::Text(WidgetText { text: "Sanctions screening and AML transaction monitoring run the moment a transaction or customer event happens; alerts escalate to cases with audited actor claims, and suspicious activities hand off to Reporting - the single filing executor.".into(), text_type: WidgetTextType::Body, align: TextAlign::Left, max_lines: None }),
            ],
            actions: vec![],
        }))
        .build()
}

fn alerts_page() -> AdminUiPage {
    AdminPage::new("Alert Queue")
        .widget(SduiWidget::Card(WidgetCard {
            title: Some("Open Alerts".into()),
            subtitle: None,
            children: vec![
                SduiWidget::Text(WidgetText { text: "Filter by source (sanctions/monitoring/risk breach), status, and subject rating - an alert is raised at most once per (subject, rule, window).".into(), text_type: WidgetTextType::Body, align: TextAlign::Left, max_lines: None }),
            ],
            actions: vec![],
        }))
        .build()
}

/// The operator's onboarding queue every application,
/// newest first, with the referral held for an operator in plain words.
///
/// The data endpoint is `/v1/admin/onboarding`; the table lists the
/// applicant, the identity check's outcome, the state and when it arrived.
/// A referred application is the queue's priority - the one state with a
/// customer waiting on the other end.
pub fn onboarding_page() -> AdminUiPage {
    AdminPage::new("Onboarding Queue")
        .widget(SduiWidget::Card(WidgetCard {
            title: Some("Applications".into()),
            subtitle: None,
            children: vec![SduiWidget::Text(WidgetText {
                text: "Every account application, newest first. A referred application is held for an operator: approve or reject it and the customer sees the decision on the page at their next check."
                    .into(),
                text_type: WidgetTextType::Body,
                align: TextAlign::Left,
                max_lines: None,
            })],
            actions: vec![],
        }))
        .widget(SduiWidget::DataTable(WidgetDataTable {
            columns: vec![
                WidgetDataTableColumn {
                    key: "display_name".into(),
                    label: "Applicant".into(),
                    sortable: false,
                    width: None,
                    format: None,
                },
                WidgetDataTableColumn {
                    key: "status".into(),
                    label: "Status".into(),
                    sortable: true,
                    width: None,
                    format: None,
                },
                WidgetDataTableColumn {
                    key: "document_check".into(),
                    label: "Document".into(),
                    sortable: false,
                    width: None,
                    format: None,
                },
                WidgetDataTableColumn {
                    key: "reason".into(),
                    label: "Reason".into(),
                    sortable: false,
                    width: None,
                    format: None,
                },
                WidgetDataTableColumn {
                    key: "created_at".into(),
                    label: "Applied".into(),
                    sortable: true,
                    width: None,
                    format: Some("datetime".into()),
                },
            ],
            data_endpoint: "/onboarding".into(),
            sortable: true,
            filterable: true,
            page_size: 20,
            empty_message: Some("No onboarding applications yet.".into()),
            row_link: None,
            row_actions: vec![],
        }))
        .build()
}

fn cases_page() -> AdminUiPage {
    AdminPage::new("Case Investigation")
        .widget(SduiWidget::Card(WidgetCard {
            title: Some("Investigations".into()),
            subtitle: None,
            children: vec![
                SduiWidget::Text(WidgetText { text: "Claim, review evidence, and conclude - a concluded suspicious case files through Reporting, never Compliance; case actor claims are first-class audit entries.".into(), text_type: WidgetTextType::Body, align: TextAlign::Left, max_lines: None }),
            ],
            actions: vec![],
        }))
        .build()
}

/// GET /v1/admin/overview - the data endpoint behind the overview page:
/// alert/case counts for the tenant env.
/// Overview counters for the compliance admin landing page (typed body).
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AdminOverviewStats {
    /// Open alerts.
    pub alerts_open: i64,
    /// Open cases.
    pub cases_open: i64,
    /// Suspicious-activity records.
    pub suspicious_activities: i64,
    /// The service identifier.
    pub service: String,
}

/// GET /v1/admin/overview - the data endpoint behind the overview page:
/// limit/breach counts for the tenant env.
#[utoipa::path(
    get,
    path = "/v1/admin/overview",
    params(("target_env_id" = String, Query, description = "Target env (RLS context)")),
    responses(
        (status = 200, description = "alert/case counts", body = AdminOverviewStats),
        (status = 403, description = "Caller lacks the admin scope"),
    ),
    security(("bank8:admin" = [])),
    tag = "admin-ui",
)]
pub async fn admin_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AdminOverviewStats>, (axum::http::StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:alerts:read"),
    )
    .await?;

    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;

    let alerts_open = sqlx::query(
        "SELECT count(*) AS n FROM alerts WHERE env_id = $1 AND status IN ('open', 'reviewing')",
    )
    .bind(a.env_id())
    .fetch_one(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?
    .get::<i64, _>("n");
    let cases_open = sqlx::query(
        "SELECT count(*) AS n FROM cases WHERE env_id = $1 AND status IN ('open', 'investigating')",
    )
    .bind(a.env_id())
    .fetch_one(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?
    .get::<i64, _>("n");
    let suspicious =
        sqlx::query("SELECT count(*) AS n FROM suspicious_activities WHERE env_id = $1")
            .bind(a.env_id())
            .fetch_one(&mut *conn)
            .await
            .map_err(crate::errors::err_db)?
            .get::<i64, _>("n");

    Ok(Json(AdminOverviewStats {
        alerts_open,
        cases_open,
        suspicious_activities: suspicious,
        service: "bank8:compliance".into(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_onboarding_queue_page_lists_the_operator_queue() {
        // the operator works a queue of referrals. The page is the
        // queue's own view - its rows carry the applicant, the state and the
        // reason, and the data endpoint is the admin onboarding list the
        // console fetches.
        let page = onboarding_page();
        assert_eq!(page.title, "Onboarding Queue");
        let table = page
            .widgets
            .iter()
            .find_map(|w| match w {
                SduiWidget::DataTable(t) => Some(t),
                _ => None,
            })
            .expect("the onboarding queue page carries a data table");
        assert_eq!(table.data_endpoint, "/onboarding");
        let keys: Vec<&str> = table.columns.iter().map(|c| c.key.as_str()).collect();
        for key in [
            "display_name",
            "status",
            "document_check",
            "reason",
            "created_at",
        ] {
            assert!(keys.contains(&key), "the onboarding queue lists {key}");
        }
        assert!(table.empty_message.is_some(), "an empty queue says so");
    }
}
