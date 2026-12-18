// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Compliance
// SPDX-License-Identifier: Apache-2.0

//! The identity verification simulator's script (DESIGN.md "The identity
//! verification simulator", SIM-5).
//!
//! The simulator plays the two outside parties of an in-person / remote
//! identity check: the HOLDER (the customer's phone presenting a mobile
//! document) and the VERIFIER (the bank reading it). It is pure and
//! deterministic - no I/O, no clock, no randomness - so every run of a
//! scripted applicant produces the same result.
//!
//! The presentation exchange follows the ISO/IEC 18013-5 mobile document
//! (`mdoc`) flow:
//!
//! 1. **Device engagement.** The holder's device is engaged by one of the
//!    standard's retrieval methods (`nfc`, `qr`, `wifi_aware`, `ble`).
//! 2. **Device request.** The verifier sends one `DeviceRequest` naming the
//!    document type (`org.iso.18013.5.1.mDL` for a mobile driving licence, or
//!    a PID / national identity document) and, per namespace, the data
//!    elements it asks for (`family_name`, `given_name`, `birth_date`,
//!    `issuing_authority`, `document_number`, `expiry_date`, `age_over_18`).
//!    Only the requested elements are presented by the holder.
//! 3. **Device response.** The holder answers with a `DeviceResponse`
//!    carrying the document: the issuer-signed elements (`issuerSigned`,
//!    namespaced and covered by the issuer's signature) and the
//!    device-authenticated elements (`deviceSigned`).
//! 4. **Verification.** The verifier validates the response against its
//!    request: the document type and the element names are exactly what was
//!    requested, no element outside the request is disclosed, and the issuer
//!    signature covers the presented elements.
//!
//! A malformed or over-disclosing response is refused rather than accepted:
//! the verifier never trusts an element the holder was not asked for.
//!
//! On top of the document check the simulator answers a LIVENESS result: the
//! presentation must be live (a real person in front of the document), not a
//! replay. The scripted scenes are `approve`, `refer` and `reject`.

/// Marks this module as a simulator component for the exposure guard.
pub const SIMULATED: bool = true;

use std::collections::BTreeMap;

/// The document type of a mobile driving licence (ISO/IEC 18013-5).
pub const DOC_TYPE_MDL: &str = "org.iso.18013.5.1.mDL";
/// The document type of a mobile identity document (PID).
pub const DOC_TYPE_PID: &str = "org.iso.23220.1.pid";
/// The mDL element namespace.
pub const NS_MDL: &str = "org.iso.18013.5.1";

/// The engagement methods the specification names for retrieving a document.
pub const ENGAGEMENT_METHODS: &[&str] = &["nfc", "qr", "wifi_aware", "ble"];

/// The elements of the mDL namespace the simulator knows.
pub const MDL_ELEMENTS: &[&str] = &[
    "family_name",
    "given_name",
    "birth_date",
    "document_number",
    "issuing_authority",
    "expiry_date",
    "age_over_18",
];

/// The scripted outcomes an applicant can produce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scene {
    /// The document is genuine and the presentation is live.
    Approve,
    /// The document reads but a field needs a human to look at it.
    Refer,
    /// The document does not match, is unreadable, or the presentation is a
    /// replay.
    Reject,
}

impl Scene {
    /// Parse a scene from the API's word (`approve`, `refer`, `reject`).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "approve" => Some(Self::Approve),
            "refer" => Some(Self::Refer),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }

    /// The scene's own word.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Refer => "refer",
            Self::Reject => "reject",
        }
    }
}

/// The document check result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocumentCheck {
    /// The document presented, matched and its issuer signature verified.
    Verified,
    /// The document presented and read, but a field needs manual review.
    NeedsReview,
    /// The document did not match, or was unreadable.
    Failed,
}

impl DocumentCheck {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::NeedsReview => "needs_review",
            Self::Failed => "failed",
        }
    }
}

/// The liveness result of the presentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Liveness {
    /// A live person presented the document.
    Live,
    /// The presentation was not live (a replay or a photograph).
    NotLive,
}

impl Liveness {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::NotLive => "not_live",
        }
    }
}

/// The verification outcome the bank's onboarding consumes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The applicant passed: open the account.
    Approved,
    /// The applicant is held for the operator console.
    Referred,
    /// The applicant is refused.
    Rejected,
}

impl Outcome {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Referred => "referred",
            Self::Rejected => "rejected",
        }
    }
}

/// The document a verifier asks for: one document type, per namespace the
/// elements it needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocRequest {
    pub doc_type: String,
    /// Namespace -> the elements requested from it.
    pub name_spaces: BTreeMap<String, Vec<String>>,
}

/// The verifier's request over an engaged session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRequest {
    pub version: String,
    pub device_engagement: String,
    pub doc_requests: Vec<DocRequest>,
}

/// The elements the issuer signed for one document, namespaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerSigned {
    /// Namespace -> element name -> value.
    pub name_spaces: BTreeMap<String, BTreeMap<String, String>>,
    /// Whether the issuer's signature covers the presented elements. A
    /// response whose elements are not covered is refused.
    pub issuer_auth: bool,
}

/// The elements the holder's device authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSigned {
    /// Namespace -> element name -> value.
    pub name_spaces: BTreeMap<String, BTreeMap<String, String>>,
    /// Whether the device's own authentication is present.
    pub device_auth: bool,
}

/// One presented document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    pub doc_type: String,
    pub issuer_signed: IssuerSigned,
    pub device_signed: Option<DeviceSigned>,
}

/// The holder's answer to a `DeviceRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceResponse {
    /// `1.0` is the specification's current version.
    pub version: String,
    /// `0` is success; any other value is an error (`11` invalid parameter,
    /// `12` session terminated, `20` unable to decode).
    pub status: u8,
    pub documents: Vec<Document>,
}

/// A refused presentation: the response does not answer the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentationError(pub String);

impl std::fmt::Display for PresentationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Build the verifier's request for one document type and its elements.
///
/// # Errors
/// `PresentationError` when the engagement method is not one the
/// specification names, or the document type has no known namespace.
pub fn build_device_request(
    device_engagement: &str,
    doc_type: &str,
    elements: &[&str],
) -> Result<DeviceRequest, PresentationError> {
    let method = device_engagement.trim();
    if !ENGAGEMENT_METHODS.contains(&method) {
        return Err(PresentationError(format!(
            "unknown device engagement method '{method}': expected one of {}",
            ENGAGEMENT_METHODS.join(", ")
        )));
    }
    let namespace = match doc_type.trim() {
        DOC_TYPE_MDL => NS_MDL,
        DOC_TYPE_PID => NS_MDL,
        other => {
            return Err(PresentationError(format!(
                "unknown document type '{other}': expected {DOC_TYPE_MDL} or {DOC_TYPE_PID}"
            )))
        }
    };
    let mut requested = Vec::new();
    for e in elements {
        let element = e.trim();
        if !MDL_ELEMENTS.contains(&element) {
            return Err(PresentationError(format!(
                "unknown data element '{element}' in namespace {namespace}"
            )));
        }
        if !requested.iter().any(|x: &String| x == element) {
            requested.push(element.to_string());
        }
    }
    if requested.is_empty() {
        return Err(PresentationError(
            "a device request must ask for at least one data element".into(),
        ));
    }
    let mut name_spaces = BTreeMap::new();
    name_spaces.insert(namespace.to_string(), requested);
    Ok(DeviceRequest {
        version: "1.0".into(),
        device_engagement: method.to_string(),
        doc_requests: vec![DocRequest {
            doc_type: doc_type.trim().to_string(),
            name_spaces,
        }],
    })
}

/// The holder presents the document: only the elements the request names are
/// disclosed, and the issuer's signature covers what is presented.
///
/// `subject` is the applicant's identity as the issuer's document holds it.
/// The builder filters it to the requested elements, so the presentation can
/// never over-disclose.
#[must_use]
pub fn present_document(
    request: &DeviceRequest,
    subject: &BTreeMap<String, String>,
) -> DeviceResponse {
    let mut documents = Vec::new();
    for doc_request in &request.doc_requests {
        let mut issuer_spaces = BTreeMap::new();
        for (namespace, elements) in &doc_request.name_spaces {
            let mut presented = BTreeMap::new();
            for element in elements {
                if let Some(value) = subject.get(element) {
                    presented.insert(element.clone(), value.clone());
                }
            }
            issuer_spaces.insert(namespace.clone(), presented);
        }
        documents.push(Document {
            doc_type: doc_request.doc_type.clone(),
            issuer_signed: IssuerSigned {
                name_spaces: issuer_spaces,
                issuer_auth: true,
            },
            device_signed: Some(DeviceSigned {
                name_spaces: BTreeMap::new(),
                device_auth: true,
            }),
        });
    }
    DeviceResponse {
        version: "1.0".into(),
        status: 0,
        documents,
    }
}

/// A verified presentation: the document type and the elements read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub doc_type: String,
    pub elements: BTreeMap<String, String>,
}

/// Verify the holder's response against the verifier's request.
///
/// The response must answer the request exactly: the same document type, the
/// requested elements and no element outside the request (an over-disclosure
/// is refused), a success status, and an issuer signature covering what was
/// presented.
///
/// # Errors
/// `PresentationError` naming the first violation found.
pub fn verify_response(
    request: &DeviceRequest,
    response: &DeviceResponse,
) -> Result<Verified, PresentationError> {
    if response.status != 0 {
        return Err(PresentationError(format!(
            "the presentation did not succeed: status {}",
            response.status
        )));
    }
    let Some(doc_request) = request.doc_requests.first() else {
        return Err(PresentationError(
            "the request named no document to present".into(),
        ));
    };
    let Some(document) = response
        .documents
        .iter()
        .find(|d| d.doc_type == doc_request.doc_type)
    else {
        return Err(PresentationError(format!(
            "the response carries no {} document",
            doc_request.doc_type
        )));
    };
    if !document.issuer_signed.issuer_auth {
        return Err(PresentationError(
            "the issuer's signature is absent: the elements are not authenticated".into(),
        ));
    }
    // Only the requested elements may be disclosed: an element outside the
    // request is refused rather than ignored.
    for (namespace, values) in &document.issuer_signed.name_spaces {
        let Some(requested) = doc_request.name_spaces.get(namespace) else {
            return Err(PresentationError(format!(
                "the response discloses namespace '{namespace}', which the request did not ask for"
            )));
        };
        for element in values.keys() {
            if !requested.contains(element) {
                return Err(PresentationError(format!(
                    "the response discloses '{element}' in {namespace}, which the request did not ask for"
                )));
            }
        }
    }
    if let Some(device_signed) = &document.device_signed {
        for (namespace, values) in &device_signed.name_spaces {
            let Some(requested) = doc_request.name_spaces.get(namespace) else {
                return Err(PresentationError(format!(
                    "the device discloses namespace '{namespace}', which the request did not ask for"
                )));
            };
            for element in values.keys() {
                if !requested.contains(element) {
                    return Err(PresentationError(format!(
                        "the device discloses '{element}' in {namespace}, which the request did not ask for"
                    )));
                }
            }
        }
    }
    // Every requested element must be present: a response that silently omits
    // one is not an answer to the request.
    let mut elements = BTreeMap::new();
    for (namespace, requested) in &doc_request.name_spaces {
        let presented = document
            .issuer_signed
            .name_spaces
            .get(namespace)
            .cloned()
            .unwrap_or_default();
        for element in requested {
            let Some(value) = presented.get(element) else {
                return Err(PresentationError(format!(
                    "the response omits the requested element '{element}' in {namespace}"
                )));
            };
            elements.insert(element.clone(), value.clone());
        }
    }
    Ok(Verified {
        doc_type: document.doc_type.clone(),
        elements,
    })
}

/// The verdict of one scripted verification: what the document check and the
/// liveness result say, and the outcome the bank's onboarding consumes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationResult {
    pub scene: Scene,
    pub outcome: Outcome,
    pub document_check: DocumentCheck,
    pub liveness: Liveness,
    /// The plain-word reason when the outcome is not an approval.
    pub reason: Option<String>,
}

/// Script the verification for a scene (the applicant's scripted answer).
///
/// `approve` - the document verifies and the presentation is live.
/// `refer` - the document verifies but the liveness or a field needs an
/// operator's review (the applicant is held for the operator console).
/// `reject` - the document does not match or the presentation is not live.
#[must_use]
pub fn scripted_verification(scene: Scene) -> VerificationResult {
    match scene {
        Scene::Approve => VerificationResult {
            scene,
            outcome: Outcome::Approved,
            document_check: DocumentCheck::Verified,
            liveness: Liveness::Live,
            reason: None,
        },
        Scene::Refer => VerificationResult {
            scene,
            outcome: Outcome::Referred,
            document_check: DocumentCheck::NeedsReview,
            liveness: Liveness::Live,
            reason: Some("a field on the document needs an operator's review".into()),
        },
        Scene::Reject => VerificationResult {
            scene,
            outcome: Outcome::Rejected,
            document_check: DocumentCheck::Failed,
            liveness: Liveness::NotLive,
            reason: Some("the document did not match or the presentation was not live".into()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subject() -> BTreeMap<String, String> {
        let mut s = BTreeMap::new();
        s.insert("family_name".into(), "Applicant".into());
        s.insert("given_name".into(), "Avery".into());
        s.insert("birth_date".into(), "1990-01-01".into());
        s.insert("document_number".into(), "DL-123456".into());
        s.insert("issuing_authority".into(), "Registry".into());
        s.insert("expiry_date".into(), "2030-01-01".into());
        s.insert("age_over_18".into(), "true".into());
        s
    }

    #[test]
    fn the_device_request_names_the_document_and_its_elements() {
        let r = build_device_request("nfc", DOC_TYPE_MDL, &["family_name", "given_name"]).unwrap();
        assert_eq!(r.version, "1.0");
        assert_eq!(r.device_engagement, "nfc");
        assert_eq!(r.doc_requests.len(), 1);
        let doc = &r.doc_requests[0];
        assert_eq!(doc.doc_type, DOC_TYPE_MDL);
        assert_eq!(
            doc.name_spaces.get(NS_MDL).unwrap(),
            &vec!["family_name".to_string(), "given_name".to_string()]
        );
    }

    #[test]
    fn the_presentation_round_trips_through_the_verifier() {
        let r = build_device_request("qr", DOC_TYPE_MDL, &["family_name", "birth_date"]).unwrap();
        let response = present_document(&r, &subject());
        let verified = verify_response(&r, &response).unwrap();
        assert_eq!(verified.doc_type, DOC_TYPE_MDL);
        assert_eq!(verified.elements.len(), 2);
        assert_eq!(verified.elements["family_name"], "Applicant");
        assert_eq!(verified.elements["birth_date"], "1990-01-01");
    }

    #[test]
    fn only_the_requested_elements_are_disclosed() {
        let r = build_device_request("nfc", DOC_TYPE_MDL, &["family_name"]).unwrap();
        let response = present_document(&r, &subject());
        let verified = verify_response(&r, &response).unwrap();
        assert_eq!(verified.elements.len(), 1);
        assert!(verified.elements.contains_key("family_name"));
        assert!(!verified.elements.contains_key("document_number"));
    }

    #[test]
    fn an_over_disclosure_is_refused_rather_than_ignored() {
        let r = build_device_request("nfc", DOC_TYPE_MDL, &["family_name"]).unwrap();
        let mut response = present_document(&r, &subject());
        // The holder adds an element the verifier never asked for.
        response.documents[0]
            .issuer_signed
            .name_spaces
            .get_mut(NS_MDL)
            .unwrap()
            .insert("document_number".into(), "DL-123456".into());
        let err = verify_response(&r, &response).unwrap_err();
        assert!(err.0.contains("document_number"), "{}", err.0);
    }

    #[test]
    fn a_missing_signature_or_a_failed_status_is_refused() {
        let r = build_device_request("nfc", DOC_TYPE_MDL, &["family_name"]).unwrap();
        let mut unsigned = present_document(&r, &subject());
        unsigned.documents[0].issuer_signed.issuer_auth = false;
        assert!(verify_response(&r, &unsigned).is_err());

        let mut failed = present_document(&r, &subject());
        failed.status = 12;
        assert!(verify_response(&r, &failed).is_err());
    }

    #[test]
    fn a_response_that_omits_a_requested_element_is_refused() {
        let r = build_device_request("nfc", DOC_TYPE_MDL, &["family_name", "given_name"]).unwrap();
        let mut response = present_document(&r, &subject());
        response.documents[0]
            .issuer_signed
            .name_spaces
            .get_mut(NS_MDL)
            .unwrap()
            .remove("given_name");
        let err = verify_response(&r, &response).unwrap_err();
        assert!(err.0.contains("given_name"), "{}", err.0);
    }

    #[test]
    fn an_unknown_method_document_type_or_element_is_refused() {
        assert!(build_device_request("fax", DOC_TYPE_MDL, &["family_name"]).is_err());
        assert!(build_device_request("nfc", "org.example.nope", &["family_name"]).is_err());
        assert!(build_device_request("nfc", DOC_TYPE_MDL, &["shoe_size"]).is_err());
        assert!(build_device_request("nfc", DOC_TYPE_MDL, &[]).is_err());
    }

    #[test]
    fn the_scenes_script_their_document_check_liveness_and_outcome() {
        let a = scripted_verification(Scene::Approve);
        assert_eq!(a.outcome, Outcome::Approved);
        assert_eq!(a.document_check, DocumentCheck::Verified);
        assert_eq!(a.liveness, Liveness::Live);
        assert!(a.reason.is_none());

        let r = scripted_verification(Scene::Refer);
        assert_eq!(r.outcome, Outcome::Referred);
        assert_eq!(r.document_check, DocumentCheck::NeedsReview);
        assert!(r.reason.is_some());

        let j = scripted_verification(Scene::Reject);
        assert_eq!(j.outcome, Outcome::Rejected);
        assert_eq!(j.document_check, DocumentCheck::Failed);
        assert_eq!(j.liveness, Liveness::NotLive);
    }

    #[test]
    fn the_scene_words_round_trip_and_an_unknown_scene_is_refused() {
        for scene in [Scene::Approve, Scene::Refer, Scene::Reject] {
            assert_eq!(Scene::parse(scene.as_str()), Some(scene));
        }
        assert_eq!(Scene::parse("maybe"), None);
    }

    #[test]
    fn the_module_is_marked_as_simulated() {
        let src = include_str!("identity_verification_simulator.rs");
        assert!(src.contains("pub const SIMULATED: bool = true;"));
    }
}
