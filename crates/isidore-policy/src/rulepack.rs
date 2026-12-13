#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Adaptive declarative compliance policy engine with strictest-wins lattice
//! composition, cryptographic signature verification, and embedded jurisdiction
//! rulepacks.

use isidore_crypto::sign::{verify_payload, DEFAULT_SIG_ALG};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use thiserror::Error;

const BUILTIN_TRACE_ACT: &str = include_str!("../../../policy/trace-act-hr11301.json");
const BUILTIN_EU_AI_ACT: &str = include_str!("../../../policy/eu-ai-act-gpai.json");
const BUILTIN_OPEN_LOCAL: &str = include_str!("../../../policy/open-local-only.json");
const BUILTIN_STRICT_ZERO_TRUST: &str = include_str!("../../../policy/strict-zero-trust.json");

/// Name of the built-in default compliance rulepack.
pub const DEFAULT_POLICY_NAME: &str = "trace-act-hr11301";

static BUILTIN_POLICY_NAMES: &[&str] = &[
    "trace-act-hr11301",
    "eu-ai-act-gpai",
    "open-local-only",
    "strict-zero-trust",
];

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("{0}")]
    Invalid(String),
    #[error("Policy signature verification failed: {0}")]
    Signature(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceTier {
    Open,
    Covered,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferAction {
    Upload,
    Download,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceLevel {
    None,
    KycL1,
    KycL2,
    Institutional,
}

impl AssuranceLevel {
    pub fn rank(self) -> u8 {
        match self {
            Self::None => 0,
            Self::KycL1 => 1,
            Self::KycL2 => 2,
            Self::Institutional => 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrontierThresholds {
    #[serde(default = "default_min_params")]
    pub min_parameters_billions: f64,
    #[serde(default = "default_min_flops")]
    pub min_training_flops_exponent: f64,
}

fn default_min_params() -> f64 {
    100.0
}
fn default_min_flops() -> f64 {
    26.0
}
fn default_true() -> bool {
    true
}
fn default_assurance() -> AssuranceLevel {
    AssuranceLevel::KycL1
}
fn default_ttl() -> u64 {
    86400
}
fn default_version() -> String {
    "1.0.0".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRulepack {
    pub policy_id: String,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub effective_date: String,
    #[serde(default)]
    pub source_reference: String,
    #[serde(default = "default_true")]
    pub fail_closed_on_missing_metadata: bool,
    #[serde(default = "default_true")]
    pub require_attestation_for_covered_upload: bool,
    #[serde(default = "default_true")]
    pub require_attestation_for_covered_download: bool,
    #[serde(default)]
    pub refuse_all_covered_models: bool,
    #[serde(default = "default_true")]
    pub block_unsafe_weight_formats: bool,
    #[serde(default)]
    pub allowed_weight_extensions: BTreeSet<String>,
    #[serde(default)]
    pub blocked_weight_extensions: BTreeSet<String>,
    #[serde(default)]
    pub covered_origin_countries: BTreeSet<String>,
    #[serde(default)]
    pub covered_categories: BTreeSet<String>,
    #[serde(default = "default_thresholds")]
    pub frontier_thresholds: FrontierThresholds,
    #[serde(default = "default_assurance")]
    pub minimum_assurance_level: AssuranceLevel,
    #[serde(default = "default_ttl")]
    pub max_attestation_ttl_seconds: u64,
}

fn default_thresholds() -> FrontierThresholds {
    FrontierThresholds {
        min_parameters_billions: default_min_params(),
        min_training_flops_exponent: default_min_flops(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelMetadata {
    pub model_id: String,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub license: String,
    pub origin_country: String,
    pub parameters_billions: Option<f64>,
    pub training_flops_exponent: Option<f64>,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub publisher_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub tier: ComplianceTier,
    pub attestation_required: bool,
    pub allowed: bool,
    pub policy_id: String,
    pub reasons: Vec<String>,
    pub minimum_assurance: AssuranceLevel,
}

/// Compose multiple jurisdiction rulepacks using strictest-wins lattice semantics.
pub fn compose_policies(policies: &[PolicyRulepack]) -> Result<PolicyRulepack, PolicyError> {
    if policies.is_empty() {
        return Err(PolicyError::Invalid(
            "compose_policies requires at least one policy.".into(),
        ));
    }
    if policies.len() == 1 {
        return Ok(policies[0].clone());
    }
    let unique_ids: BTreeSet<String> = policies.iter().map(|p| p.policy_id.clone()).collect();
    let policy_id = if unique_ids.len() == 1 {
        unique_ids.into_iter().next().unwrap_or_default()
    } else {
        format!(
            "composed:{}",
            unique_ids.into_iter().collect::<Vec<_>>().join("+")
        )
    };

    let mut blocked_ext: BTreeSet<String> = BTreeSet::new();
    let mut covered_countries: BTreeSet<String> = BTreeSet::new();
    let mut covered_categories: BTreeSet<String> = BTreeSet::new();
    let mut titles: BTreeSet<String> = BTreeSet::new();
    let mut dates: BTreeSet<String> = BTreeSet::new();
    let mut refs: BTreeSet<String> = BTreeSet::new();

    for p in policies {
        for e in &p.blocked_weight_extensions {
            blocked_ext.insert(e.to_ascii_lowercase());
        }
        for c in &p.covered_origin_countries {
            covered_countries.insert(c.to_ascii_uppercase());
        }
        for cat in &p.covered_categories {
            covered_categories.insert(cat.to_ascii_lowercase());
        }
        if !p.title.is_empty() {
            titles.insert(p.title.clone());
        }
        if !p.effective_date.is_empty() {
            dates.insert(p.effective_date.clone());
        }
        if !p.source_reference.is_empty() {
            refs.insert(p.source_reference.clone());
        }
    }

    let non_empty_allowed: Vec<BTreeSet<String>> = policies
        .iter()
        .filter(|p| !p.allowed_weight_extensions.is_empty())
        .map(|p| {
            p.allowed_weight_extensions
                .iter()
                .map(|e| e.to_ascii_lowercase())
                .collect()
        })
        .collect();
    let allowed_ext: BTreeSet<String> = if let Some(first) = non_empty_allowed.first() {
        first
            .iter()
            .filter(|ext| {
                non_empty_allowed.iter().all(|set| set.contains(*ext))
                    && !blocked_ext.contains(*ext)
            })
            .cloned()
            .collect()
    } else {
        BTreeSet::new()
    };
    // An empty allowlist means "allowlist disabled" downstream, so a non-empty
    // intersection that collapses to nothing must be rejected, never emitted.
    if !non_empty_allowed.is_empty() && allowed_ext.is_empty() {
        return Err(PolicyError::Invalid(
            "Composed policies have no mutually allowed weight extensions.".into(),
        ));
    }

    let min_params = policies
        .iter()
        .map(|p| p.frontier_thresholds.min_parameters_billions)
        .fold(f64::INFINITY, f64::min);
    let min_flops = policies
        .iter()
        .map(|p| p.frontier_thresholds.min_training_flops_exponent)
        .fold(f64::INFINITY, f64::min);
    let min_ttl = policies
        .iter()
        .map(|p| p.max_attestation_ttl_seconds)
        .min()
        .unwrap_or(86400);
    let strictest_assurance = policies
        .iter()
        .map(|p| p.minimum_assurance_level)
        .max_by_key(|a| a.rank())
        .unwrap_or(AssuranceLevel::KycL1);

    Ok(PolicyRulepack {
        policy_id,
        version: "1.0.0".to_string(),
        title: titles.into_iter().collect::<Vec<_>>().join(" + "),
        effective_date: dates.into_iter().next_back().unwrap_or_default(),
        source_reference: refs.into_iter().collect::<Vec<_>>().join("; "),
        fail_closed_on_missing_metadata: policies.iter().any(|p| p.fail_closed_on_missing_metadata),
        require_attestation_for_covered_upload: policies
            .iter()
            .any(|p| p.require_attestation_for_covered_upload),
        require_attestation_for_covered_download: policies
            .iter()
            .any(|p| p.require_attestation_for_covered_download),
        refuse_all_covered_models: policies.iter().any(|p| p.refuse_all_covered_models),
        block_unsafe_weight_formats: policies.iter().any(|p| p.block_unsafe_weight_formats),
        allowed_weight_extensions: allowed_ext,
        blocked_weight_extensions: blocked_ext,
        covered_origin_countries: covered_countries,
        covered_categories,
        frontier_thresholds: FrontierThresholds {
            min_parameters_billions: min_params,
            min_training_flops_exponent: min_flops,
        },
        minimum_assurance_level: strictest_assurance,
        max_attestation_ttl_seconds: min_ttl,
    })
}

pub fn evaluate_metadata(
    meta: &ModelMetadata,
    policy: &PolicyRulepack,
    action: TransferAction,
    unsafe_files: &[String],
) -> PolicyDecision {
    if policy.block_unsafe_weight_formats && !unsafe_files.is_empty() {
        return PolicyDecision {
            tier: ComplianceTier::Blocked,
            attestation_required: false,
            allowed: false,
            policy_id: policy.policy_id.clone(),
            reasons: unsafe_files
                .iter()
                .map(|f| format!("Unsafe weight file blocked: {f}"))
                .collect(),
            minimum_assurance: AssuranceLevel::None,
        };
    }

    let mut triggers: Vec<String> = Vec::new();
    let origin_raw = meta.origin_country.trim();
    let origin = origin_raw.to_ascii_uppercase();
    // Only an exact ISO-3166-style two-letter ASCII code is a usable origin.
    // Anything else (empty, "China", "N/A", dotless-i homoglyphs, long text) is
    // unknown metadata and must fail closed instead of bypassing coverage.
    let origin_is_country_code =
        origin_raw.len() == 2 && origin_raw.bytes().all(|b| b.is_ascii_alphabetic());
    if !origin_is_country_code || origin == "UNKNOWN" || origin == "UNSPECIFIED" {
        if policy.fail_closed_on_missing_metadata {
            triggers
                .push("Missing origin_country triggers fail-closed covered classification.".into());
        }
    } else if policy
        .covered_origin_countries
        .iter()
        .any(|c| c.eq_ignore_ascii_case(&origin))
    {
        triggers.push(format!(
            "Origin country '{origin}' is listed in covered_origin_countries."
        ));
    }

    match meta.parameters_billions {
        None => {
            if policy.fail_closed_on_missing_metadata {
                triggers.push(
                    "Missing parameters_billions triggers fail-closed covered classification."
                        .into(),
                );
            }
        }
        Some(params) if !params.is_finite() || params <= 0.0 => {
            if policy.fail_closed_on_missing_metadata {
                triggers.push(
                    "Invalid (non-positive or non-finite) parameters_billions triggers fail-closed covered classification."
                        .into(),
                );
            }
        }
        Some(params) if params >= policy.frontier_thresholds.min_parameters_billions => {
            triggers.push(format!(
                "Parameter count ({params}B) meets or exceeds frontier threshold ({}B).",
                policy.frontier_thresholds.min_parameters_billions
            ));
        }
        _ => {}
    }

    match meta.training_flops_exponent {
        None => {
            if policy.fail_closed_on_missing_metadata {
                triggers.push(
                    "Missing training_flops_exponent triggers fail-closed covered classification."
                        .into(),
                );
            }
        }
        Some(flops) if !flops.is_finite() || flops <= 0.0 => {
            if policy.fail_closed_on_missing_metadata {
                triggers.push(
                    "Invalid (non-positive or non-finite) training_flops_exponent triggers fail-closed covered classification."
                        .into(),
                );
            }
        }
        Some(flops) if flops >= policy.frontier_thresholds.min_training_flops_exponent => {
            triggers.push(format!(
                "Training compute (10^{flops} FLOPs) meets or exceeds threshold (10^{}).",
                policy.frontier_thresholds.min_training_flops_exponent
            ));
        }
        _ => {}
    }

    let matched_cats: Vec<String> = meta
        .categories
        .iter()
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|cat| {
            policy
                .covered_categories
                .iter()
                .any(|covered| covered.eq_ignore_ascii_case(cat))
        })
        .collect();
    if !matched_cats.is_empty() {
        triggers.push(format!(
            "Model category matches covered scope: {}.",
            matched_cats.join(", ")
        ));
    }

    if !triggers.is_empty() {
        if policy.refuse_all_covered_models {
            triggers.push("Active policy refuses all covered models locally.".into());
            return PolicyDecision {
                tier: ComplianceTier::Blocked,
                attestation_required: true,
                allowed: false,
                policy_id: policy.policy_id.clone(),
                reasons: triggers,
                minimum_assurance: policy.minimum_assurance_level,
            };
        }
        let req = match action {
            TransferAction::Upload => policy.require_attestation_for_covered_upload,
            TransferAction::Download => policy.require_attestation_for_covered_download,
        };
        return PolicyDecision {
            tier: ComplianceTier::Covered,
            attestation_required: req,
            allowed: true,
            policy_id: policy.policy_id.clone(),
            reasons: triggers,
            minimum_assurance: if req {
                policy.minimum_assurance_level
            } else {
                AssuranceLevel::None
            },
        };
    }

    PolicyDecision {
        tier: ComplianceTier::Open,
        attestation_required: false,
        allowed: true,
        policy_id: policy.policy_id.clone(),
        reasons: vec![
            "Model is below frontier thresholds and outside covered jurisdictions and categories."
                .into(),
        ],
        minimum_assurance: AssuranceLevel::None,
    }
}

pub fn verify_policy_signature(
    policy_json: &Value,
    trusted_public_keys: Option<&BTreeSet<String>>,
) -> Result<(), PolicyError> {
    let Some(obj) = policy_json.as_object() else {
        return Err(PolicyError::Signature(
            "Policy payload must be a JSON object.".into(),
        ));
    };
    let Some(sig_block) = obj.get("policy_signature").and_then(|v| v.as_object()) else {
        return Err(PolicyError::Signature(
            "Missing 'policy_signature' block.".into(),
        ));
    };
    let pub_key = sig_block
        .get("public_key")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let sig_alg = sig_block
        .get("sig_alg")
        .and_then(|v| v.as_str())
        .unwrap_or(DEFAULT_SIG_ALG)
        .trim();
    let signature = sig_block
        .get("signature")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();

    if pub_key.is_empty() || signature.is_empty() {
        return Err(PolicyError::Signature(
            "Empty public_key or signature.".into(),
        ));
    }
    if let Some(trusted) = trusted_public_keys {
        if !trusted.contains(pub_key) {
            return Err(PolicyError::Signature(
                "Signer public key is not trusted.".into(),
            ));
        }
    }

    let mut body = obj.clone();
    body.remove("policy_signature");
    let ok = verify_payload(&Value::Object(body), signature, pub_key, sig_alg)
        .map_err(|e| PolicyError::Signature(e.to_string()))?;
    if !ok {
        return Err(PolicyError::Signature(
            "Cryptographic signature mismatch.".into(),
        ));
    }
    Ok(())
}

/// Names of every embedded built-in rulepack.
pub fn list_builtin_policies() -> &'static [&'static str] {
    BUILTIN_POLICY_NAMES
}

/// Parse an embedded built-in rulepack by name.
pub fn load_builtin_policy(name: &str) -> Result<PolicyRulepack, PolicyError> {
    let raw = match name {
        "trace-act-hr11301" => BUILTIN_TRACE_ACT,
        "eu-ai-act-gpai" => BUILTIN_EU_AI_ACT,
        "open-local-only" => BUILTIN_OPEN_LOCAL,
        "strict-zero-trust" => BUILTIN_STRICT_ZERO_TRUST,
        other => {
            return Err(PolicyError::Invalid(format!(
                "Unknown builtin policy '{other}'. Known policies: {}.",
                BUILTIN_POLICY_NAMES.join(", ")
            )))
        }
    };
    serde_json::from_str(raw)
        .map_err(|e| PolicyError::Invalid(format!("Failed to parse builtin policy '{name}': {e}")))
}

/// Load a rulepack from a built-in name, falling back to a JSON file path.
pub fn load_policy_from_path_or_builtin(name_or_path: &str) -> Result<PolicyRulepack, PolicyError> {
    if BUILTIN_POLICY_NAMES.contains(&name_or_path) {
        return load_builtin_policy(name_or_path);
    }
    let raw = std::fs::read_to_string(name_or_path).map_err(|e| {
        PolicyError::Invalid(format!(
            "Cannot read policy file '{name_or_path}' (not a builtin name): {e}"
        ))
    })?;
    serde_json::from_str(&raw).map_err(|e| {
        PolicyError::Invalid(format!("Failed to parse policy file '{name_or_path}': {e}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use isidore_crypto::sign::{sign_payload, KeyPair, DEFAULT_SIG_ALG};
    use serde_json::json;

    fn open_metadata() -> ModelMetadata {
        ModelMetadata {
            model_id: "local/tiny".into(),
            version: "1.0.0".into(),
            license: "Apache-2.0".into(),
            origin_country: "US".into(),
            parameters_billions: Some(7.0),
            training_flops_exponent: Some(22.0),
            categories: vec![],
            description: String::new(),
            publisher_fingerprint: String::new(),
        }
    }

    fn conformance() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../spec/conformance_v1.json"
        );
        let raw = std::fs::read_to_string(path).expect("read conformance_v1.json");
        serde_json::from_str(&raw).expect("parse conformance_v1.json")
    }

    #[test]
    fn default_policy_name_is_trace_act() {
        assert_eq!(DEFAULT_POLICY_NAME, "trace-act-hr11301");
    }

    #[test]
    fn all_bundled_policies_parse() {
        let expected = [
            ("trace-act-hr11301", "trace-act-hr11301-2026-12"),
            ("eu-ai-act-gpai", "eu-ai-act-gpai-2025"),
            ("open-local-only", "open-local-only-2026"),
            ("strict-zero-trust", "strict-zero-trust-2026"),
        ];
        for (name, id) in expected {
            let policy = load_builtin_policy(name).expect("parse builtin policy");
            assert_eq!(policy.policy_id, id, "unexpected policy_id for {name}");
            assert!(policy.block_unsafe_weight_formats);
            assert!(policy.fail_closed_on_missing_metadata);
        }
    }

    #[test]
    fn list_builtin_policies_covers_all() {
        let names = list_builtin_policies();
        assert_eq!(names.len(), 4);
        for name in &[
            "trace-act-hr11301",
            "eu-ai-act-gpai",
            "open-local-only",
            "strict-zero-trust",
        ] {
            assert!(names.contains(name));
        }
    }

    #[test]
    fn unknown_builtin_is_an_error() {
        assert!(load_builtin_policy("does-not-exist").is_err());
        assert!(load_policy_from_path_or_builtin("/no/such/file.json").is_err());
    }

    #[test]
    fn composition_picks_strictest_and_is_commutative() {
        let eu = load_builtin_policy("eu-ai-act-gpai").unwrap();
        let trace = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();

        let forward = compose_policies(&[eu.clone(), trace.clone()]).unwrap();
        let reverse = compose_policies(&[trace, eu]).unwrap();

        // Strictest thresholds: EU's 25.0 FLOPs and shared 100B parameter floor.
        assert_eq!(forward.frontier_thresholds.min_parameters_billions, 100.0);
        assert_eq!(
            forward.frontier_thresholds.min_training_flops_exponent,
            25.0
        );
        assert_eq!(forward.minimum_assurance_level, AssuranceLevel::KycL1);
        assert_eq!(forward.max_attestation_ttl_seconds, 86400);

        // US-origin country set comes from the TRACE pack.
        let countries: Vec<String> = forward.covered_origin_countries.iter().cloned().collect();
        assert_eq!(countries, vec!["CN", "IR", "KP", "RU"]);

        // Commutative lattice: order does not change the result.
        assert_eq!(
            serde_json::to_value(&forward).unwrap(),
            serde_json::to_value(&reverse).unwrap()
        );
    }

    #[test]
    fn composition_matches_conformance_vector() {
        let doc = conformance();
        let expected = &doc["signed_composed_policy"]["policy"];
        let eu = load_builtin_policy("eu-ai-act-gpai").unwrap();
        let trace = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();
        let composed = compose_policies(&[eu, trace]).unwrap();

        assert_eq!(composed.policy_id, expected["policy_id"].as_str().unwrap());
        assert_eq!(
            composed.frontier_thresholds.min_parameters_billions,
            expected["frontier_thresholds"]["min_parameters_billions"]
                .as_f64()
                .unwrap()
        );
        assert_eq!(
            composed.frontier_thresholds.min_training_flops_exponent,
            expected["frontier_thresholds"]["min_training_flops_exponent"]
                .as_f64()
                .unwrap()
        );
        let expected_countries: BTreeSet<String> =
            serde_json::from_value(expected["covered_origin_countries"].clone()).unwrap();
        assert_eq!(composed.covered_origin_countries, expected_countries);
        let expected_cats: BTreeSet<String> =
            serde_json::from_value(expected["covered_categories"].clone()).unwrap();
        assert_eq!(composed.covered_categories, expected_cats);
    }

    #[test]
    fn single_policy_composition_is_identity() {
        let trace = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();
        let composed = compose_policies(std::slice::from_ref(&trace)).unwrap();
        assert_eq!(
            serde_json::to_value(&composed).unwrap(),
            serde_json::to_value(&trace).unwrap()
        );
    }

    #[test]
    fn empty_composition_is_rejected() {
        assert!(compose_policies(&[]).is_err());
    }

    #[test]
    fn missing_metadata_fails_closed() {
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();
        let meta = ModelMetadata {
            origin_country: "UNKNOWN".into(),
            parameters_billions: None,
            training_flops_exponent: None,
            ..open_metadata()
        };
        let decision = evaluate_metadata(&meta, &policy, TransferAction::Upload, &[]);
        assert_eq!(decision.tier, ComplianceTier::Covered);
        assert!(decision.allowed);
        assert!(decision.attestation_required);
        assert_eq!(decision.minimum_assurance, AssuranceLevel::KycL1);
    }

    #[test]
    fn non_finite_metadata_fails_closed() {
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();

        // NaN parameter count must be treated as fail-closed covered.
        let nan_params = ModelMetadata {
            parameters_billions: Some(f64::NAN),
            ..open_metadata()
        };
        let decision = evaluate_metadata(&nan_params, &policy, TransferAction::Download, &[]);
        assert_eq!(decision.tier, ComplianceTier::Covered);
        assert!(decision.allowed);
        assert!(decision.attestation_required);

        // Infinite parameter count (would falsely satisfy `>= threshold`) is
        // still fail-closed.
        let inf_params = ModelMetadata {
            parameters_billions: Some(f64::INFINITY),
            training_flops_exponent: Some(22.0),
            ..open_metadata()
        };
        let decision = evaluate_metadata(&inf_params, &policy, TransferAction::Download, &[]);
        assert_eq!(decision.tier, ComplianceTier::Covered);

        // NaN training-compute exponent must be treated as fail-closed covered.
        let nan_flops = ModelMetadata {
            parameters_billions: Some(7.0),
            training_flops_exponent: Some(f64::NAN),
            ..open_metadata()
        };
        let decision = evaluate_metadata(&nan_flops, &policy, TransferAction::Download, &[]);
        assert_eq!(decision.tier, ComplianceTier::Covered);
        assert!(decision.attestation_required);

        // When fail-closed is disabled, non-finite values do not trigger coverage.
        let mut lenient = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();
        lenient.fail_closed_on_missing_metadata = false;
        let decision = evaluate_metadata(&nan_params, &lenient, TransferAction::Download, &[]);
        assert_eq!(decision.tier, ComplianceTier::Open);
    }

    #[test]
    fn covered_origin_country_is_covered() {
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();
        let meta = ModelMetadata {
            origin_country: "cn".into(),
            ..open_metadata()
        };
        let decision = evaluate_metadata(&meta, &policy, TransferAction::Download, &[]);
        assert_eq!(decision.tier, ComplianceTier::Covered);
        assert!(decision.attestation_required);
    }

    #[test]
    fn malformed_origin_country_fails_closed() {
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();
        for origin in [
            "China",
            "N/A",
            "\u{0131}R",
            "UNSPEC\u{0131}F\u{0131}ED",
            "USA",
        ] {
            let meta = ModelMetadata {
                origin_country: origin.into(),
                ..open_metadata()
            };
            let decision = evaluate_metadata(&meta, &policy, TransferAction::Download, &[]);
            assert_eq!(
                decision.tier,
                ComplianceTier::Covered,
                "origin {origin:?} must fail closed"
            );
            assert!(decision.attestation_required);
        }

        // With fail-closed disabled, a malformed code cannot match a covered
        // country and does not manufacture a trigger.
        let mut lenient = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();
        lenient.fail_closed_on_missing_metadata = false;
        let meta = ModelMetadata {
            origin_country: "\u{0131}R".into(),
            ..open_metadata()
        };
        let decision = evaluate_metadata(&meta, &lenient, TransferAction::Download, &[]);
        assert_eq!(decision.tier, ComplianceTier::Open);
    }

    #[test]
    fn missing_training_flops_fails_closed() {
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();
        let meta = ModelMetadata {
            training_flops_exponent: None,
            ..open_metadata()
        };
        let decision = evaluate_metadata(&meta, &policy, TransferAction::Upload, &[]);
        assert_eq!(decision.tier, ComplianceTier::Covered);
        assert!(decision.attestation_required);
        assert!(decision
            .reasons
            .iter()
            .any(|r| r.contains("Missing training_flops_exponent")));

        // Disabling fail-closed keeps an otherwise-open model open.
        let mut lenient = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();
        lenient.fail_closed_on_missing_metadata = false;
        let decision = evaluate_metadata(&meta, &lenient, TransferAction::Upload, &[]);
        assert_eq!(decision.tier, ComplianceTier::Open);
    }

    #[test]
    fn non_positive_training_flops_fails_closed() {
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();
        for flops in [0.0, -5.0] {
            let meta = ModelMetadata {
                training_flops_exponent: Some(flops),
                ..open_metadata()
            };
            let decision = evaluate_metadata(&meta, &policy, TransferAction::Download, &[]);
            assert_eq!(
                decision.tier,
                ComplianceTier::Covered,
                "training_flops_exponent {flops} must fail closed"
            );
            assert!(decision.attestation_required);
        }
    }

    #[test]
    fn non_positive_parameters_billions_fails_closed() {
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();
        for params in [0.0, -1.0] {
            let meta = ModelMetadata {
                parameters_billions: Some(params),
                ..open_metadata()
            };
            let decision = evaluate_metadata(&meta, &policy, TransferAction::Download, &[]);
            assert_eq!(
                decision.tier,
                ComplianceTier::Covered,
                "parameters_billions {params} must fail closed"
            );
        }
    }

    #[test]
    fn covered_categories_match_case_insensitively() {
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();
        let meta = ModelMetadata {
            categories: vec!["Offensive_Cyber".into()],
            ..open_metadata()
        };
        let decision = evaluate_metadata(&meta, &policy, TransferAction::Download, &[]);
        assert_eq!(decision.tier, ComplianceTier::Covered);
        assert!(decision
            .reasons
            .iter()
            .any(|r| r.contains("offensive_cyber")));
    }

    #[test]
    fn disjoint_allowlists_are_rejected() {
        let mut first = load_builtin_policy("open-local-only").unwrap();
        first.policy_id = "policy-a".into();
        first.allowed_weight_extensions = [".gguf".to_string()].into_iter().collect();
        let mut second = load_builtin_policy("open-local-only").unwrap();
        second.policy_id = "policy-b".into();
        second.allowed_weight_extensions = [".safetensors".to_string()].into_iter().collect();

        let result = compose_policies(&[first, second]);
        assert!(
            matches!(result, Err(PolicyError::Invalid(_))),
            "disjoint allowlists must be rejected, got {result:?}"
        );
    }

    #[test]
    fn open_model_below_thresholds_is_open() {
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();
        let decision = evaluate_metadata(&open_metadata(), &policy, TransferAction::Upload, &[]);
        assert_eq!(decision.tier, ComplianceTier::Open);
        assert!(decision.allowed);
        assert!(!decision.attestation_required);
        assert_eq!(decision.minimum_assurance, AssuranceLevel::None);
    }

    #[test]
    fn blocked_unsafe_files_are_refused() {
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();
        let unsafe_files = vec!["model.pkl".to_string(), "weights.pt".to_string()];
        let decision = evaluate_metadata(
            &open_metadata(),
            &policy,
            TransferAction::Download,
            &unsafe_files,
        );
        assert_eq!(decision.tier, ComplianceTier::Blocked);
        assert!(!decision.allowed);
        assert_eq!(decision.reasons.len(), 2);
    }

    #[test]
    fn refuse_all_policy_blocks_covered_models() {
        let policy = load_builtin_policy("open-local-only").unwrap();
        let meta = ModelMetadata {
            origin_country: "US".into(),
            parameters_billions: Some(500.0),
            training_flops_exponent: Some(26.5),
            ..open_metadata()
        };
        let decision = evaluate_metadata(&meta, &policy, TransferAction::Download, &[]);
        assert_eq!(decision.tier, ComplianceTier::Blocked);
        assert!(!decision.allowed);
        assert!(decision.attestation_required);
    }

    #[test]
    fn conformance_signed_policy_verifies() {
        let doc = conformance();
        let signed = &doc["signed_composed_policy"];
        let policy = &signed["policy"];
        let signer = signed["signer_public_key_b64"].as_str().unwrap();

        let mut trusted = BTreeSet::new();
        trusted.insert(signer.to_string());
        verify_policy_signature(policy, Some(&trusted)).expect("trusted signature verifies");
        verify_policy_signature(policy, None).expect("no trust set still verifies crypto");

        // Tampering with the body invalidates the signature.
        let mut tampered = policy.clone();
        tampered["title"] = json!("Tampered Policy");
        assert!(verify_policy_signature(&tampered, None).is_err());

        // An untrusted key set is rejected before crypto.
        let mut other = BTreeSet::new();
        other.insert("not-the-signer".to_string());
        assert!(verify_policy_signature(policy, Some(&other)).is_err());
    }

    #[test]
    fn generated_signed_policy_roundtrips() {
        let keypair = KeyPair::generate(DEFAULT_SIG_ALG).expect("keypair");
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();
        let body = serde_json::to_value(&policy).unwrap();
        let signature = sign_payload(&body, keypair.private_key_b64(), DEFAULT_SIG_ALG)
            .expect("sign policy body");

        let mut document = body.clone();
        document["policy_signature"] = json!({
            "public_key": keypair.public_key_b64,
            "sig_alg": DEFAULT_SIG_ALG,
            "signature": signature,
        });

        let mut trusted = BTreeSet::new();
        trusted.insert(keypair.public_key_b64.clone());
        verify_policy_signature(&document, Some(&trusted)).expect("verify generated signature");
    }

    #[test]
    fn missing_signature_block_is_rejected() {
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).unwrap();
        let body = serde_json::to_value(&policy).unwrap();
        assert!(verify_policy_signature(&body, None).is_err());
    }

    #[test]
    fn load_from_path_reads_json_file() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../policy/trace-act-hr11301.json"
        );
        let policy = load_policy_from_path_or_builtin(path).expect("load policy file");
        assert_eq!(policy.policy_id, "trace-act-hr11301-2026-12");
    }
}
