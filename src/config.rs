//! Resolved review configuration.
//!
//! BYOK model precedence: CLI flags > environment >
//! `.postil.{yaml,yml,json}` > embedded defaults. A stored login supplies the
//! hosted endpoint and model hint; local model, reasoning, and provider settings
//! are ignored. Translated `.coderabbit.yaml` settings do not select a model.
//!
//! Exception: `model.apiBase` from a config file is repo-controlled, and the
//! resolved base URL receives the deployment's bearer key. It is ignored by
//! default and honored only when `POSTIL_ALLOW_CONFIG_API_BASE=1` (single-user
//! local setups with a trusted repo). `POSTIL_API_BASE` (env) always applies.
//!
//! Inference credential: `POSTIL_API_KEY`, `OPENROUTER_API_KEY`,
//! `MODEL_API_KEY`, and `LLM_API_KEY` (first set wins) all take priority over
//! a stored `postil login` credential. When none of those four is set and a
//! valid, unexpired credential exists at
//! `${XDG_CONFIG_HOME:-~/.config}/postil/credentials.json`,
//! `login::resolve_stored_token` supplies its bearer key and its `apiBase`/
//! `model` supply the hosted endpoint and model hint. The service selects the
//! actual model. A resolved endpoint override is accepted
//! only with an explicit API key; a stored login remains bound to its issuing
//! endpoint.
//! An expired or unreadable stored credential is left alone here;
//! `resolve_api_key` reports it as one actionable "run `postil login` again"
//! error, while `postil config` reports the stored-login state without needing
//! a live key.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::api_key;
use crate::credentials;
use crate::envelope::{Kind, Severity};

const MODEL_DEFAULTS_TOML: &str = include_str!("../config.toml");
const QUALIFIED_MODELS_JSON: &str = include_str!("../qualified-models.json");
const PROVISIONAL_MODELS_JSON: &str = include_str!("../provisional-models.json");
include!(concat!(env!("OUT_DIR"), "/review_contract_sources.rs"));
const BENCH_FIXTURES_SOURCE: &str = include_str!("../bench/fixtures/cases.ts");
const BENCH_PACKAGE_JSON: &str = include_str!("../bench/package.json");
const BENCH_BUN_LOCK: &str = include_str!("../bench/bun.lock");
const EVALUATOR_CONTRACT_PATHS_JSON: &str =
    include_str!("../bench/evaluator-contract-sources.json");
const EVALUATOR_CONTRACT_SOURCES: &[(&str, &str)] = &[
    (
        ".github/workflows/benchmark-calibration.yml",
        include_str!("../.github/workflows/benchmark-calibration.yml"),
    ),
    (
        ".github/workflows/release.yml",
        include_str!("../.github/workflows/release.yml"),
    ),
    (
        "bench/admission-manifest-candidate-vector.json",
        include_str!("../bench/admission-manifest-candidate-vector.json"),
    ),
    (
        "bench/evaluator-contract-sources.json",
        EVALUATOR_CONTRACT_PATHS_JSON,
    ),
    ("bench/package.json", BENCH_PACKAGE_JSON),
    ("bench/bun.lock", BENCH_BUN_LOCK),
    (
        "bench/fixtures/attribution-bank.ts",
        include_str!("../bench/fixtures/attribution-bank.ts"),
    ),
    ("bench/fixtures/cases.ts", BENCH_FIXTURES_SOURCE),
    (
        "bench/src/api-key.ts",
        include_str!("../bench/src/api-key.ts"),
    ),
    (
        "bench/src/attribution.ts",
        include_str!("../bench/src/attribution.ts"),
    ),
    (
        "bench/src/cohort.ts",
        include_str!("../bench/src/cohort.ts"),
    ),
    (
        "bench/src/cohort-run.ts",
        include_str!("../bench/src/cohort-run.ts"),
    ),
    (
        "bench/src/compare-baseline.ts",
        include_str!("../bench/src/compare-baseline.ts"),
    ),
    (
        "bench/src/generation-evidence.ts",
        include_str!("../bench/src/generation-evidence.ts"),
    ),
    (
        "bench/src/git-batch-blobs.ts",
        include_str!("../bench/src/git-batch-blobs.ts"),
    ),
    (
        "bench/src/harness.ts",
        include_str!("../bench/src/harness.ts"),
    ),
    ("bench/src/live.ts", include_str!("../bench/src/live.ts")),
    (
        "bench/src/livemodels-score.ts",
        include_str!("../bench/src/livemodels-score.ts"),
    ),
    (
        "bench/src/livemodels.ts",
        include_str!("../bench/src/livemodels.ts"),
    ),
    (
        "bench/src/request-window.ts",
        include_str!("../bench/src/request-window.ts"),
    ),
    ("bench/src/run.ts", include_str!("../bench/src/run.ts")),
    (
        "bench/src/verify-admission.ts",
        include_str!("../bench/src/verify-admission.ts"),
    ),
];
pub const DEFAULT_API_BASE: &str = "https://openrouter.ai/api/v1";
pub const MANAGED_OPENROUTER_API_BASE: &str = "https://openrouter.ai:443/api/v1";
pub const MANAGED_OPENROUTER_PROVIDER_IDENTITY: &str = "openrouter:managed-routing";
pub const MAX_FINDINGS: usize = 20;

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ApiFormat {
    #[default]
    OpenaiCompatible,
    Anthropic,
}

impl ApiFormat {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "openai-compatible" => Ok(Self::OpenaiCompatible),
            "anthropic" => Ok(Self::Anthropic),
            _ => anyhow::bail!("invalid API format {value:?} (openai-compatible|anthropic)"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenaiCompatible => "openai-compatible",
            Self::Anthropic => "anthropic",
        }
    }
}

pub const REASONING_EFFORT_VALUES: &str = "max|xhigh|high|medium|low|minimal|none";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasoningEffort {
    Max,
    Xhigh,
    High,
    Medium,
    Low,
    Minimal,
    None,
}

impl ReasoningEffort {
    pub fn parse(field: &str, value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "max" => Ok(Self::Max),
            "xhigh" => Ok(Self::Xhigh),
            "high" => Ok(Self::High),
            "medium" => Ok(Self::Medium),
            "low" => Ok(Self::Low),
            "minimal" => Ok(Self::Minimal),
            "none" => Ok(Self::None),
            _ => anyhow::bail!(
                "invalid {field} {value:?}; accepted values: {REASONING_EFFORT_VALUES}"
            ),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Max => "max",
            Self::Xhigh => "xhigh",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Minimal => "minimal",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelDefaults {
    pub version: u64,
    pub source_sha256: String,
    pub default_model: String,
    pub reasoning_effort: ReasoningEffort,
    pub cascade: Vec<String>,
    pub consensus: usize,
    pub api_base: String,
    pub api_format: ApiFormat,
    pub scorer_enabled: bool,
    pub scorer_model: String,
    pub scorer_reasoning_effort: ReasoningEffort,
    pub scorer_fallback: String,
    pub scorer_qualification_candidates: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct QualificationManifest {
    pub version: u64,
    pub qualification_source_sha: Option<String>,
    pub qualification_issued_at_unix_seconds: Option<u64>,
    pub qualification_expires_at_unix_seconds: Option<u64>,
    pub qualification_max_age_days: Option<u32>,
    pub model_defaults_sha256: String,
    pub profiles: Vec<QualificationProfile>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct QualificationProfile {
    pub id: String,
    pub qualification_source_sha: String,
    pub model_defaults_sha256: String,
    pub api_format: ApiFormat,
    pub api_base: String,
    #[serde(default)]
    pub benchmark_provider_identity: Option<String>,
    pub upstream_provider_identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_provider_route: Option<String>,
    pub generator_chain: Vec<String>,
    pub consensus: usize,
    pub scorer_chain: Vec<String>,
    pub model_price_bounds: Vec<ModelPriceBound>,
    pub review_contract_sha256: String,
    pub fixture_set_sha256: String,
    pub evaluator_contract_sha256: String,
    pub evaluator_runtime_identity: String,
    pub evaluator_evidence_sha256: String,
    pub report_sha256: String,
    pub repeated_runs: u32,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ModelPriceBound {
    pub model: String,
    pub input_micros_per_million_tokens: u64,
    pub output_micros_per_million_tokens: u64,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct QualificationCandidateProfile {
    pub benchmark_provider_identity: String,
    pub upstream_provider_identity: String,
    pub upstream_provider_route: String,
    pub api_base: String,
    pub api_format: ApiFormat,
    pub generator_chain: Vec<String>,
    pub consensus: usize,
    pub scorer_chain: Vec<String>,
    #[serde(default)]
    pub provider_generation_models: std::collections::BTreeMap<String, String>,
    pub model_price_bounds: Vec<ModelPriceBound>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct QualificationProfileDigestMaterial<'a> {
    qualification_source_sha: &'a str,
    model_defaults_sha256: &'a str,
    benchmark_provider_identity: &'a Option<String>,
    upstream_provider_identity: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_provider_route: &'a Option<String>,
    api_base: &'a str,
    api_format: ApiFormat,
    generator_chain: &'a [String],
    consensus: usize,
    scorer_chain: &'a [String],
    model_price_bounds: &'a [ModelPriceBound],
    review_contract_sha256: &'a str,
    fixture_set_sha256: &'a str,
    evaluator_contract_sha256: &'a str,
    evaluator_runtime_identity: &'a str,
    evaluator_evidence_sha256: &'a str,
    report_sha256: &'a str,
    repeated_runs: u32,
}

/// Ceiling on what a hosted operation may actually spend, accumulated across
/// provider attempts as they are reserved. This matches the per-review
/// reservation the service holds, so a review can never consume more of an
/// organization's allowance than was set aside for it.
pub const HOSTED_OPERATION_COST_CAP_MICROS: u64 = 1_000_000;

/// Ceiling on what a hosted review may *project* before it runs. Admission
/// prices a worst case rather than an estimate: the full bounded selection of
/// `MAX_HOSTED_SELECTED_BATCHES` batches, every logical call the watchdog plan
/// allows, and a hostile maximum-size retry payload on each one, at the
/// admitted price bounds. The shipped profile projects roughly 15.6 dollars
/// while a review actually spends on the order of 0.01 dollars, so the two
/// quantities differ by three orders of magnitude and cannot share a limit.
///
/// Holding the projection to the spend cap rejects every review before provider
/// contact, whatever its size, and surfaces as a model failure rather than a
/// budget decision. Spend stays bounded by
/// `HOSTED_OPERATION_COST_CAP_MICROS` above, which this deliberately does not
/// relax; `hosted_review_plan_is_admitted_at_shipped_price_bounds` prices the
/// shipped profile at its real bounds so a projection that outgrows this
/// ceiling fails a test instead of every production review.
pub const HOSTED_ADMISSION_PROJECTION_CAP_MICROS: u64 = 25_000_000;
pub const QUALIFICATION_MAX_AGE_DAYS: u32 = 30;
const QUALIFICATION_MAX_AGE_SECONDS: u64 = QUALIFICATION_MAX_AGE_DAYS as u64 * 24 * 60 * 60;
const MAX_SAFE_JSON_INTEGER: u64 = 9_007_199_254_740_991;
const QUALIFICATION_CANDIDATE_PROFILE_ENV: &str = "POSTIL_QUALIFICATION_CANDIDATE_PROFILE";
const BENCH_SCREEN_PROFILE_ENV: &str = "POSTIL_BENCH_SCREEN_PROFILE";
const BENCH_FORCE_BOUNDED_SELECTION_ENV: &str = "POSTIL_BENCH_FORCE_BOUNDED_SELECTION";
const IGNORE_REPOSITORY_MODEL_CONFIG_ENV: &str = "POSTIL_IGNORE_REPOSITORY_MODEL_CONFIG";
const PROVISIONAL_HOSTED_ROSTER_ENV: &str = "POSTIL_PROVISIONAL_HOSTED_ROSTER";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelDefaultsFile {
    version: u64,
    default_model: String,
    reasoning_effort: String,
    cascade: Vec<String>,
    consensus: usize,
    api_base: String,
    api_format: ApiFormat,
    scorer: ScorerDefaultsFile,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScorerDefaultsFile {
    enabled: bool,
    default_model: String,
    reasoning_effort: String,
    fallback: String,
    qualification_candidates: Vec<String>,
}

pub fn model_defaults() -> &'static ModelDefaults {
    static MODEL_DEFAULTS: OnceLock<ModelDefaults> = OnceLock::new();
    MODEL_DEFAULTS.get_or_init(|| {
        parse_model_defaults(MODEL_DEFAULTS_TOML).expect("embedded model defaults must parse")
    })
}

pub fn default_model() -> &'static str {
    model_defaults().default_model.as_str()
}

pub fn default_cascade() -> &'static [String] {
    model_defaults().cascade.as_slice()
}

pub fn default_reasoning_effort() -> ReasoningEffort {
    model_defaults().reasoning_effort
}

pub fn default_scorer_model() -> &'static str {
    model_defaults().scorer_model.as_str()
}

pub fn default_scorer_reasoning_effort() -> ReasoningEffort {
    model_defaults().scorer_reasoning_effort
}

pub fn default_scorer_fallback() -> &'static str {
    model_defaults().scorer_fallback.as_str()
}

pub fn scorer_qualification_candidates() -> &'static [String] {
    model_defaults().scorer_qualification_candidates.as_slice()
}

pub fn qualification_manifest() -> &'static QualificationManifest {
    static MANIFEST: OnceLock<QualificationManifest> = OnceLock::new();
    MANIFEST.get_or_init(|| {
        parse_qualification_manifest(QUALIFIED_MODELS_JSON)
            .expect("embedded qualification manifest must parse and match model defaults")
    })
}

pub fn review_contract_sha256() -> String {
    sha256_named_sources(REVIEW_CONTRACT_SOURCES)
}

pub fn fixture_set_sha256() -> String {
    sha256_named_sources(&[("bench/fixtures/cases.ts", BENCH_FIXTURES_SOURCE)])
}

pub fn evaluator_contract_sha256() -> String {
    sha256_named_sources(EVALUATOR_CONTRACT_SOURCES)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationMetadata {
    pub qualification_issued_at_unix_seconds: Option<u64>,
    pub qualification_expires_at_unix_seconds: Option<u64>,
    pub qualification_max_age_days: Option<u32>,
    pub model_defaults_sha256: String,
    pub review_contract_sha256: String,
    pub fixture_set_sha256: String,
    pub evaluator_contract_sha256: String,
    pub evaluator_runtime_identity: String,
    pub default_api_base: String,
    pub default_api_format: ApiFormat,
    pub generator_chain: Vec<String>,
    pub consensus: usize,
    pub scorer_chain: Vec<String>,
    pub hosted_operation_cost_cap_micros: u64,
    pub attribution_max_input_bytes: u64,
    pub attribution_max_provider_request_bytes: usize,
    pub admitted_profile: Option<QualificationProfile>,
}

/// Immutable qualification inputs embedded in this exact binary.
pub fn qualification_metadata() -> QualificationMetadata {
    let defaults = model_defaults();
    let manifest = qualification_manifest();
    qualification_metadata_for(defaults, manifest)
}

pub const ATTRIBUTION_MAX_INPUT_BYTES: u64 = 4 * 1024;
pub const ATTRIBUTION_MAX_PROVIDER_REQUEST_BYTES: usize = 5_000;

fn qualification_metadata_for(
    defaults: &ModelDefaults,
    manifest: &QualificationManifest,
) -> QualificationMetadata {
    let admitted_profile = admitted_profile_for(defaults, manifest);
    let (generator_chain, scorer_chain, api_base) = qualification_defaults(defaults);
    QualificationMetadata {
        qualification_issued_at_unix_seconds: manifest.qualification_issued_at_unix_seconds,
        qualification_expires_at_unix_seconds: manifest.qualification_expires_at_unix_seconds,
        qualification_max_age_days: manifest.qualification_max_age_days,
        model_defaults_sha256: defaults.source_sha256.clone(),
        review_contract_sha256: review_contract_sha256(),
        fixture_set_sha256: fixture_set_sha256(),
        evaluator_contract_sha256: evaluator_contract_sha256(),
        evaluator_runtime_identity: evaluator_runtime_identity(),
        default_api_base: api_base,
        default_api_format: defaults.api_format,
        generator_chain,
        consensus: defaults.consensus,
        scorer_chain,
        hosted_operation_cost_cap_micros: HOSTED_OPERATION_COST_CAP_MICROS,
        attribution_max_input_bytes: ATTRIBUTION_MAX_INPUT_BYTES,
        attribution_max_provider_request_bytes: ATTRIBUTION_MAX_PROVIDER_REQUEST_BYTES,
        admitted_profile,
    }
}

fn qualification_defaults(defaults: &ModelDefaults) -> (Vec<String>, Vec<String>, String) {
    let mut generator_chain = Vec::new();
    if !defaults.default_model.is_empty() {
        generator_chain.push(defaults.default_model.clone());
    }
    generator_chain.extend(defaults.cascade.clone());
    let mut scorer_chain = Vec::new();
    if defaults.scorer_enabled && !defaults.scorer_model.is_empty() {
        scorer_chain.push(defaults.scorer_model.clone());
        if !defaults.scorer_fallback.is_empty() && defaults.scorer_fallback != defaults.scorer_model
        {
            scorer_chain.push(defaults.scorer_fallback.clone());
        }
    }
    let api_base =
        normalize_api_base(&defaults.api_base).expect("embedded API base must be canonicalizable");
    (generator_chain, scorer_chain, api_base)
}

fn admitted_profile_for(
    defaults: &ModelDefaults,
    manifest: &QualificationManifest,
) -> Option<QualificationProfile> {
    let (generator_chain, scorer_chain, api_base) = qualification_defaults(defaults);
    manifest
        .profiles
        .iter()
        .find(|profile| {
            profile.generator_chain == generator_chain
                && profile.consensus == defaults.consensus
                && profile.scorer_chain == scorer_chain
                && profile.api_base == api_base
                && profile.api_format == defaults.api_format
        })
        .cloned()
}

pub fn admitted_profile_for_config(config: &Config) -> Option<&'static QualificationProfile> {
    if !reasoning_efforts_match_embedded_defaults(config) {
        return None;
    }
    let generator_chain = config.model_chain();
    let scorer_chain = config.scorer_chain();
    let api_base = normalize_api_base(&config.api_base).ok()?;
    qualification_manifest().profiles.iter().find(|profile| {
        profile.generator_chain == generator_chain
            && profile.consensus == config.consensus
            && profile.scorer_chain == scorer_chain
            && profile.api_base == api_base
            && profile.api_format == config.api_format
    })
}

fn reasoning_efforts_match_embedded_defaults(config: &Config) -> bool {
    let defaults = model_defaults();
    config.reasoning_effort == defaults.reasoning_effort
        && config.scorer_reasoning_effort == defaults.scorer_reasoning_effort
}

fn evaluator_runtime_identity() -> String {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BenchPackage {
        package_manager: String,
    }
    let package: BenchPackage =
        serde_json::from_str(BENCH_PACKAGE_JSON).expect("bench package.json must parse");
    let version = package
        .package_manager
        .strip_prefix("bun@")
        .expect("bench packageManager must pin Bun");
    let parts = version.split('.').collect::<Vec<_>>();
    assert!(
        parts.len() == 3
            && parts
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())),
        "bench packageManager must pin an exact Bun runtime version"
    );
    package.package_manager
}

fn sha256_named_sources(sources: &[(&str, &str)]) -> String {
    let mut hasher = Sha256::new();
    for (path, contents) in sources {
        hasher.update(path.as_bytes());
        hasher.update([0]);
        hasher.update(contents.as_bytes());
        hasher.update([0]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut hex, "{byte:02x}").expect("writing to String cannot fail");
    }
    hex
}

fn validate_profile_model_price_bounds(
    label: &str,
    generator_chain: &[String],
    scorer_chain: &[String],
    model_price_bounds: &[ModelPriceBound],
) -> Result<()> {
    for model in generator_chain {
        validate_model_id(&format!("{label} generator chain"), model)?;
    }
    for model in scorer_chain {
        validate_model_id(&format!("{label} scorer chain"), model)?;
    }
    let unique_generators = generator_chain
        .iter()
        .collect::<std::collections::HashSet<_>>();
    anyhow::ensure!(
        unique_generators.len() == generator_chain.len(),
        "{label} generator chain must not repeat models"
    );
    let unique_scorers = scorer_chain
        .iter()
        .collect::<std::collections::HashSet<_>>();
    anyhow::ensure!(
        unique_scorers.len() == scorer_chain.len(),
        "{label} scorer chain must not repeat models"
    );
    let expected_models = generator_chain
        .iter()
        .chain(scorer_chain)
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let mut previous_model: Option<&str> = None;
    for bound in model_price_bounds {
        validate_model_id(&format!("{label} model price bound"), &bound.model)?;
        anyhow::ensure!(
            previous_model.is_none_or(|previous| previous < bound.model.as_str()),
            "{label} model price bounds must be unique and sorted by model"
        );
        previous_model = Some(&bound.model);
        anyhow::ensure!(
            expected_models.contains(&bound.model),
            "{label} model price bound references an unknown model"
        );
        anyhow::ensure!(
            bound.input_micros_per_million_tokens > 0
                && bound.output_micros_per_million_tokens > 0
                && bound.input_micros_per_million_tokens <= MAX_SAFE_JSON_INTEGER
                && bound.output_micros_per_million_tokens <= MAX_SAFE_JSON_INTEGER,
            "{label} model price bounds must be positive safe integers"
        );
    }
    let bounded_models = model_price_bounds
        .iter()
        .map(|bound| bound.model.clone())
        .collect::<Vec<_>>();
    let expected_models = expected_models.into_iter().collect::<Vec<_>>();
    anyhow::ensure!(
        bounded_models == expected_models,
        "{label} model price bounds must exactly cover the generator and scorer models"
    );
    Ok(())
}

fn validate_profile_generation_models(
    label: &str,
    generator_chain: &[String],
    scorer_chain: &[String],
    provider_generation_models: &std::collections::BTreeMap<String, String>,
) -> Result<()> {
    let expected_models = generator_chain
        .iter()
        .chain(scorer_chain)
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let mapped_models = provider_generation_models
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    anyhow::ensure!(
        mapped_models == expected_models,
        "{label} provider generation identities must exactly cover the generator and scorer models"
    );
    let mut canonical_models = std::collections::BTreeSet::new();
    for model in provider_generation_models.values() {
        validate_model_id(&format!("{label} provider generation identity"), model)?;
        anyhow::ensure!(
            !expected_models.contains(model),
            "{label} provider generation identities must be distinct from logical model IDs"
        );
        anyhow::ensure!(
            canonical_models.insert(model),
            "{label} provider generation identities must not repeat canonical models"
        );
    }
    Ok(())
}

fn parse_qualification_manifest(raw: &str) -> Result<QualificationManifest> {
    let manifest: QualificationManifest = serde_json::from_str(raw)?;
    anyhow::ensure!(
        manifest.version > 0,
        "qualification manifest version must be greater than zero"
    );
    anyhow::ensure!(
        manifest.model_defaults_sha256 == model_defaults().source_sha256,
        "qualification manifest does not match the embedded model defaults"
    );
    let mut profile_ids = Vec::with_capacity(manifest.profiles.len());
    validate_qualification_authority(&manifest, current_unix_seconds()?)?;
    if manifest.profiles.is_empty() {
        anyhow::ensure!(
            manifest.qualification_source_sha.is_none()
                && manifest.qualification_issued_at_unix_seconds.is_none()
                && manifest.qualification_expires_at_unix_seconds.is_none()
                && manifest.qualification_max_age_days.is_none(),
            "empty qualification manifest must not claim qualification authority"
        );
    }
    let current_review_contract = review_contract_sha256();
    let current_fixture_set = fixture_set_sha256();
    let current_evaluator_contract = evaluator_contract_sha256();
    for profile in &manifest.profiles {
        anyhow::ensure!(
            !profile.id.trim().is_empty(),
            "qualification profile id must not be empty"
        );
        anyhow::ensure!(
            !profile.generator_chain.is_empty(),
            "qualification profile generator chain must not be empty"
        );
        anyhow::ensure!(
            !profile.scorer_chain.is_empty(),
            "qualification profile scorer chain must not be empty"
        );
        anyhow::ensure!(
            !profile.upstream_provider_identity.trim().is_empty(),
            "qualification profile upstream provider identity must not be empty"
        );
        if let Some(route) = profile.upstream_provider_route.as_deref() {
            validate_model_id("qualification profile upstreamProviderRoute", route)?;
        }
        anyhow::ensure!(
            (1..=profile.generator_chain.len()).contains(&profile.consensus),
            "qualification profile consensus must fit its generator chain"
        );
        anyhow::ensure!(
            normalize_api_base(&profile.api_base)? == profile.api_base,
            "qualification profile apiBase must use its canonical form"
        );
        let provider = profile
            .benchmark_provider_identity
            .as_deref()
            .ok_or_else(|| {
                anyhow::anyhow!("hosted qualification profile provider identity is required")
            })?;
        anyhow::ensure!(
            provider == MANAGED_OPENROUTER_PROVIDER_IDENTITY,
            "hosted qualification profile provider identity must be {MANAGED_OPENROUTER_PROVIDER_IDENTITY}"
        );
        anyhow::ensure!(
            profile.api_base == MANAGED_OPENROUTER_API_BASE
                && profile.api_format == ApiFormat::OpenaiCompatible,
            "hosted qualification profile must use the canonical managed OpenRouter endpoint"
        );
        validate_profile_model_price_bounds(
            "qualification profile",
            &profile.generator_chain,
            &profile.scorer_chain,
            &profile.model_price_bounds,
        )?;
        anyhow::ensure!(
            profile.repeated_runs >= 3,
            "qualification profile must record at least three repeated runs"
        );
        for (field, digest) in [
            ("id", &profile.id),
            ("modelDefaultsSha256", &profile.model_defaults_sha256),
            ("reviewContractSha256", &profile.review_contract_sha256),
            ("fixtureSetSha256", &profile.fixture_set_sha256),
            (
                "evaluatorContractSha256",
                &profile.evaluator_contract_sha256,
            ),
            (
                "evaluatorEvidenceSha256",
                &profile.evaluator_evidence_sha256,
            ),
            ("reportSha256", &profile.report_sha256),
        ] {
            anyhow::ensure!(
                digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "qualification profile {field} must be a SHA-256 digest"
            );
        }
        anyhow::ensure!(
            profile.model_defaults_sha256 == manifest.model_defaults_sha256,
            "qualification profile model defaults digest does not match its manifest"
        );
        anyhow::ensure!(
            manifest.qualification_source_sha.as_deref()
                == Some(profile.qualification_source_sha.as_str()),
            "qualification profile source SHA does not match its manifest"
        );
        anyhow::ensure!(
            profile.review_contract_sha256 == current_review_contract,
            "qualification profile review contract is stale"
        );
        anyhow::ensure!(
            profile.fixture_set_sha256 == current_fixture_set,
            "qualification profile fixture set is stale"
        );
        anyhow::ensure!(
            profile.evaluator_contract_sha256 == current_evaluator_contract,
            "qualification profile evaluator contract is stale"
        );
        anyhow::ensure!(
            profile.evaluator_runtime_identity == evaluator_runtime_identity(),
            "qualification profile evaluator runtime is stale"
        );
        let mut generators = profile.generator_chain.clone();
        generators.sort();
        generators.dedup();
        anyhow::ensure!(
            generators.len() == profile.generator_chain.len(),
            "qualification profile generator chain must not repeat models"
        );
        let mut scorers = profile.scorer_chain.clone();
        scorers.sort();
        scorers.dedup();
        anyhow::ensure!(
            scorers.len() == profile.scorer_chain.len(),
            "qualification profile scorer chain must not repeat models"
        );
        anyhow::ensure!(
            profile.id == qualification_profile_digest(profile),
            "qualification profile id does not match its canonical digest material"
        );
        profile_ids.push(profile.id.clone());
    }
    profile_ids.sort();
    profile_ids.dedup();
    anyhow::ensure!(
        profile_ids.len() == manifest.profiles.len(),
        "qualification profile ids must be unique"
    );
    Ok(manifest)
}

fn current_unix_seconds() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
}

fn validate_qualification_authority(manifest: &QualificationManifest, now: u64) -> Result<()> {
    if manifest.profiles.is_empty() {
        return Ok(());
    }
    let source_sha = manifest
        .qualification_source_sha
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("qualification manifest source SHA is required"))?;
    anyhow::ensure!(
        matches!(source_sha.len(), 40 | 64)
            && source_sha
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
        "qualification manifest source SHA must be a lowercase Git commit SHA"
    );
    let issued = manifest
        .qualification_issued_at_unix_seconds
        .ok_or_else(|| anyhow::anyhow!("qualification issue time is required"))?;
    let expires = manifest
        .qualification_expires_at_unix_seconds
        .ok_or_else(|| anyhow::anyhow!("qualification expiry time is required"))?;
    anyhow::ensure!(
        (1..=MAX_SAFE_JSON_INTEGER).contains(&issued)
            && (1..=MAX_SAFE_JSON_INTEGER).contains(&expires),
        "qualification authority timestamps must be positive JSON-safe integers"
    );
    anyhow::ensure!(
        manifest.qualification_max_age_days == Some(QUALIFICATION_MAX_AGE_DAYS),
        "qualification maximum age must be {QUALIFICATION_MAX_AGE_DAYS} days"
    );
    anyhow::ensure!(
        expires.checked_sub(issued) == Some(QUALIFICATION_MAX_AGE_SECONDS),
        "qualification expiry window is invalid"
    );
    anyhow::ensure!(now < expires, "qualification evidence has expired");
    anyhow::ensure!(
        issued <= now.saturating_add(15 * 60),
        "qualification issue time is in the future"
    );
    Ok(())
}

fn parse_model_defaults(raw: &str) -> Result<ModelDefaults> {
    let file: ModelDefaultsFile = toml::from_str(raw)?;
    let reasoning_effort = ReasoningEffort::parse("reasoning_effort", &file.reasoning_effort)?;
    let scorer_reasoning_effort =
        ReasoningEffort::parse("scorer.reasoning_effort", &file.scorer.reasoning_effort)?;
    anyhow::ensure!(
        file.version > 0,
        "model defaults version must be greater than zero"
    );
    if !file.default_model.is_empty() {
        validate_model_id("defaultModel", &file.default_model)?;
    } else {
        anyhow::ensure!(
            file.cascade.is_empty(),
            "cascade must be empty when defaultModel is empty"
        );
    }
    for model in &file.cascade {
        validate_model_id("cascade entries", model)?;
    }
    let mut generator_chain = Vec::new();
    if !file.default_model.is_empty() {
        generator_chain.push(file.default_model.as_str());
    }
    generator_chain.extend(file.cascade.iter().map(String::as_str));
    let unique_generators = generator_chain
        .iter()
        .copied()
        .collect::<std::collections::HashSet<_>>();
    anyhow::ensure!(
        unique_generators.len() == generator_chain.len(),
        "embedded generator chain must not repeat models"
    );
    let generator_count = usize::from(!file.default_model.is_empty()) + file.cascade.len();
    if generator_count == 0 {
        anyhow::ensure!(
            file.consensus == 1,
            "empty model defaults require consensus = 1"
        );
    } else {
        anyhow::ensure!(
            (1..=generator_count).contains(&file.consensus),
            "consensus must fit the embedded generator chain"
        );
    }
    normalize_api_base(&file.api_base).context("invalid embedded model API base")?;
    if !file.scorer.default_model.is_empty() {
        validate_model_id("scorer.defaultModel", &file.scorer.default_model)?;
    } else {
        anyhow::ensure!(
            !file.scorer.enabled
                && file.scorer.fallback.is_empty()
                && file.scorer.qualification_candidates.is_empty(),
            "scorer configuration must be empty when scorer.defaultModel is empty"
        );
    }
    if !file.scorer.fallback.is_empty() {
        validate_model_id("scorer.fallback", &file.scorer.fallback)?;
        anyhow::ensure!(
            file.scorer.fallback != file.scorer.default_model,
            "scorer fallback must differ from scorer.defaultModel"
        );
    }
    for model in &file.scorer.qualification_candidates {
        validate_model_id("scorer.qualificationCandidates entries", model)?;
    }
    Ok(ModelDefaults {
        version: file.version,
        source_sha256: sha256_hex(raw),
        default_model: file.default_model,
        reasoning_effort,
        cascade: file.cascade,
        consensus: file.consensus,
        api_base: file.api_base,
        api_format: file.api_format,
        scorer_enabled: file.scorer.enabled,
        scorer_model: file.scorer.default_model,
        scorer_reasoning_effort,
        scorer_fallback: file.scorer.fallback,
        scorer_qualification_candidates: file.scorer.qualification_candidates,
    })
}

fn validate_model_id(field: &str, value: &str) -> Result<()> {
    anyhow::ensure!(!value.trim().is_empty(), "{field} must not be empty");
    anyhow::ensure!(
        !value.contains(['\n', '\r']),
        "{field} must not contain line breaks"
    );
    Ok(())
}

fn validate_provider_identity(field: &str, value: &str) -> Result<()> {
    anyhow::ensure!(!value.trim().is_empty(), "{field} must not be empty");
    anyhow::ensure!(
        !value.contains(['\n', '\r']),
        "{field} must not contain line breaks"
    );
    Ok(())
}

fn sha256_hex(raw: &str) -> String {
    let digest = Sha256::digest(raw.as_bytes());
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut hex, "{byte:02x}").expect("writing to String cannot fail");
    }
    hex
}

fn qualification_profile_digest(profile: &QualificationProfile) -> String {
    let material = QualificationProfileDigestMaterial {
        qualification_source_sha: &profile.qualification_source_sha,
        model_defaults_sha256: &profile.model_defaults_sha256,
        benchmark_provider_identity: &profile.benchmark_provider_identity,
        upstream_provider_identity: &profile.upstream_provider_identity,
        upstream_provider_route: &profile.upstream_provider_route,
        api_base: &profile.api_base,
        api_format: profile.api_format,
        generator_chain: &profile.generator_chain,
        consensus: profile.consensus,
        scorer_chain: &profile.scorer_chain,
        model_price_bounds: &profile.model_price_bounds,
        review_contract_sha256: &profile.review_contract_sha256,
        fixture_set_sha256: &profile.fixture_set_sha256,
        evaluator_contract_sha256: &profile.evaluator_contract_sha256,
        evaluator_runtime_identity: &profile.evaluator_runtime_identity,
        evaluator_evidence_sha256: &profile.evaluator_evidence_sha256,
        report_sha256: &profile.report_sha256,
        repeated_runs: profile.repeated_runs,
    };
    sha256_hex(
        &serde_json::to_string(&material)
            .expect("qualification profile digest material must serialize"),
    )
}

fn yaml_scalar(value: &str) -> String {
    yaml_serde::to_string(value)
        .expect("model default scalar must serialize")
        .lines()
        .filter(|line| *line != "...")
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_yaml_value(raw: &str) -> Result<yaml_serde::Value> {
    let value = yaml_serde::from_str(raw)?;
    reject_yaml_tags(&value)?;
    Ok(value)
}

fn reject_yaml_tags(value: &yaml_serde::Value) -> Result<()> {
    match value {
        yaml_serde::Value::Tagged(_) => {
            anyhow::bail!("YAML tags are not supported in review configuration")
        }
        yaml_serde::Value::Sequence(values) => {
            for value in values {
                reject_yaml_tags(value)?;
            }
        }
        yaml_serde::Value::Mapping(mapping) => {
            for (key, value) in mapping {
                reject_yaml_tags(key)?;
                reject_yaml_tags(value)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnClean {
    /// Complete the check-runs, post nothing. Silence is the product.
    Skip,
    /// Post a one-line confirmation comment.
    Comment,
}

/// Where GitHub renders individual findings. Check runs always retain their
/// status and summary; this setting selects one detailed finding surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FindingPresentation {
    /// Publish findings as one batched pull-request review with inline comments.
    ReviewComments,
    /// Publish findings as annotations on the advisory check run.
    CheckAnnotations,
}

impl FindingPresentation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReviewComments => "reviewComments",
            Self::CheckAnnotations => "checkAnnotations",
        }
    }
}

/// What the gate does when the review cannot complete (model outage, rate-limit
/// exhaustion). Default is fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnError {
    /// Operational error fails the gate. Nothing merges on a broken review.
    Block,
    /// Provider outage passes the gate (advisory only): an outage does not
    /// freeze every merge in the org; the review check still fails. Unusable
    /// model output still blocks because that class is attacker-influenceable.
    Advisory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateLevel {
    Severity(Severity),
    Never,
}

impl GateLevel {
    pub fn parse(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("never") {
            return Some(GateLevel::Never);
        }
        Severity::parse(s).map(GateLevel::Severity)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            GateLevel::Never => "never",
            GateLevel::Severity(s) => s.as_str(),
        }
    }

    pub fn fails(&self, sev: Severity) -> bool {
        match self {
            GateLevel::Never => false,
            GateLevel::Severity(threshold) => sev >= *threshold,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub enabled: bool,
    pub ignore: Vec<String>,
    /// Findings strictly below this severity are suppressed.
    pub severity_threshold: Severity,
    /// Findings below this confidence are suppressed. The low-noise default.
    pub min_confidence: f64,
    pub max_findings: usize,
    pub tone: String,
    pub focus: Vec<String>,
    pub on_clean: OnClean,
    pub finding_presentation: FindingPresentation,
    pub uncertainty_resolution: bool,
    pub concise_findings: bool,
    pub gate_fail_on: GateLevel,
    /// Gate behavior on operational error. Default: fail closed.
    pub gate_on_error: OnError,
    /// Finding kinds that block regardless of severity. Human escalations must
    /// also meet the calibrated 0.30 gate confidence floor. Default: [HumanEscalation].
    pub block_on_kinds: Vec<Kind>,
    pub model: String,
    pub reasoning_effort: ReasoningEffort,
    /// Winning source for reviewer reasoning effort, shown by `postil config`.
    pub reasoning_effort_source: String,
    pub cascade: Vec<String>,
    pub scorer: String,
    pub scorer_reasoning_effort: ReasoningEffort,
    /// Winning source for scorer reasoning effort, shown by `postil config`.
    pub scorer_reasoning_effort_source: String,
    pub scorer_fallback: String,
    /// Embedded scoring remains disabled until a candidate passes the repeated
    /// qualification gate. BYOK can select a scorer and one fallback.
    pub scorer_enabled: bool,
    pub api_base: String,
    pub api_format: ApiFormat,
    /// Run the first N models of [model + cascade] and keep agreeing findings.
    pub consensus: usize,
    /// Contents of `.postil/guardrails.md`, injected into the prompt as repo
    /// rules. Findings that violate one are emitted as `kind: guardrail`.
    pub guardrails: Option<String>,
    /// Active content-policy rules (built-in baseline, optionally extended by
    /// `.postil/content-policy.md`), or `None` after an explicit opt-out.
    /// Findings are emitted as `kind: contentPolicy`. See [`load`](Self::load).
    pub content_policy: Option<String>,
    /// Set by an explicit `contentPolicy: { enabled: false }`, so a repo can
    /// opt out even when a `.postil/content-policy.md` file is present (e.g.
    /// inherited from a template).
    pub content_policy_disabled: bool,
    /// Where the config came from, for `postil config` provenance.
    pub source: String,
    /// Winning source for the generator chain, shown by `postil config`.
    pub model_source: String,
    /// Whether the effective inference credential comes from `postil login`.
    /// Explicit provider API keys leave this false even when a login is stored.
    pub(crate) stored_login_authority: bool,
}

impl Default for Config {
    fn default() -> Self {
        let defaults = model_defaults();
        Config {
            enabled: true,
            ignore: Vec::new(),
            severity_threshold: Severity::Info,
            min_confidence: 0.6,
            max_findings: 20,
            tone: "concise, dry, lightly sardonic, never hostile; no praise or filler".to_string(),
            focus: Vec::new(),
            on_clean: OnClean::Skip,
            finding_presentation: FindingPresentation::ReviewComments,
            uncertainty_resolution: true,
            concise_findings: true,
            gate_fail_on: GateLevel::Severity(Severity::Error),
            gate_on_error: OnError::Block,
            block_on_kinds: vec![Kind::HumanEscalation],
            model: defaults.default_model.clone(),
            reasoning_effort: defaults.reasoning_effort,
            reasoning_effort_source: "embedded default".to_string(),
            cascade: defaults.cascade.clone(),
            scorer: String::new(),
            scorer_reasoning_effort: defaults.scorer_reasoning_effort,
            scorer_reasoning_effort_source: "embedded default".to_string(),
            scorer_fallback: String::new(),
            scorer_enabled: false,
            api_base: defaults.api_base.clone(),
            api_format: defaults.api_format,
            consensus: defaults.consensus,
            guardrails: None,
            content_policy: Some(BUILTIN_CONTENT_POLICY.to_string()),
            content_policy_disabled: false,
            source: "defaults".to_string(),
            model_source: "embedded default".to_string(),
            stored_login_authority: false,
        }
    }
}

/// On-disk `.postil.yaml` shape. Everything optional; unknown keys rejected so
/// typos fail loudly instead of being silently ignored (the PR-Agent failure mode).
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FileConfig {
    pub enabled: Option<bool>,
    pub ignore: Option<Vec<String>>,
    pub severity_threshold: Option<String>,
    pub min_confidence: Option<f64>,
    pub max_findings: Option<usize>,
    pub reviewer: Option<ReviewerSection>,
    pub review: Option<ReviewSection>,
    pub gate: Option<GateSection>,
    pub model: Option<ModelSection>,
    pub content_policy: Option<ContentPolicySection>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ReviewerSection {
    pub tone: Option<String>,
    pub focus: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ReviewSection {
    pub on_clean: Option<OnClean>,
    pub finding_presentation: Option<FindingPresentation>,
    pub uncertainty_resolution: Option<bool>,
    pub concise_findings: Option<bool>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct GateSection {
    pub fail_on: Option<String>,
    pub on_error: Option<OnError>,
    pub block_on_kinds: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ModelSection {
    pub name: Option<String>,
    pub reasoning_effort: Option<String>,
    pub cascade: Option<Vec<String>>,
    pub scorer: Option<String>,
    pub scorer_reasoning_effort: Option<String>,
    pub api_base: Option<String>,
    pub api_format: Option<ApiFormat>,
    pub consensus: Option<usize>,
}

/// Reviews prose in the diff (comments, docstrings, Markdown, PR title/body)
/// against a built-in content-policy baseline: fabricated or contradicted
/// documentation claims, self-contradictions the same PR creates, authoring-
/// process narration and AI-authorship residue, leaked conversation/transcript
/// text, and (low severity) stale temporal/TODO residue and house style.
/// On by default; `contentPolicy: { enabled: false }` fully disables it.
/// Findings are reported as `kind: contentPolicy`.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ContentPolicySection {
    pub enabled: Option<bool>,
}

impl Config {
    /// Resolve config for a repo root. `explicit` (from --config) bypasses discovery.
    pub fn load(root: &Path, explicit: Option<&Path>) -> Result<Config> {
        #[cfg(test)]
        let _environment_guard = crate::test_env_lock().lock().unwrap();
        let mut cfg = Config::default();
        // Resolve credential origin before applying local model configuration.
        // The canonical Postil gateway owns its inference policy. Custom
        // login endpoints retain local model configuration.
        cfg.stored_login_authority = cfg.apply_stored_login_credential();
        if let Some(path) = explicit {
            let file = Self::read_postil_file(path)
                .with_context(|| format!("reading config {}", path.display()))?;
            cfg.apply_file(file)?;
            cfg.source = path.display().to_string();
        } else if let Some(path) =
            find_first(root, &[".postil.yaml", ".postil.yml", ".postil.json"])
        {
            let file = Self::read_postil_file(&path)
                .with_context(|| format!("reading config {}", path.display()))?;
            cfg.apply_file(file)?;
            cfg.source = rel_name(&path);
        } else if let Some(path) = find_first(root, &[".coderabbit.yaml", ".coderabbit.yml"]) {
            let translated = Self::from_coderabbit(&path)
                .with_context(|| format!("translating {}", path.display()))?;
            cfg.apply_translated_config(translated);
            cfg.source = format!("{} (translated)", rel_name(&path));
        }
        cfg.apply_env()?;
        validate_benchmark_bounded_selection(&cfg)?;
        // Repo guardrails are a separate file so they can be long-form prose.
        let guardrails_path = root.join(".postil").join("guardrails.md");
        if let Ok(text) = std::fs::read_to_string(&guardrails_path) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                cfg.guardrails = Some(trimmed.to_string());
            }
        }
        // Repo-specific content-policy rules extend the built-in baseline,
        // unless the repository explicitly opted out above.
        if !cfg.content_policy_disabled {
            let content_policy_path = root.join(".postil").join("content-policy.md");
            if let Ok(text) = std::fs::read_to_string(&content_policy_path) {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    let mut rules = cfg
                        .content_policy
                        .take()
                        .unwrap_or_else(|| BUILTIN_CONTENT_POLICY.to_string());
                    rules.push_str("\n\n--- REPO-SPECIFIC ADDITIONS ---\n");
                    rules.push_str(trimmed);
                    cfg.content_policy = Some(rules);
                }
            }
        }
        Ok(cfg)
    }

    fn read_postil_file(path: &Path) -> Result<FileConfig> {
        let raw = std::fs::read_to_string(path)?;
        let file: FileConfig = if path.extension().is_some_and(|e| e == "json") {
            serde_json::from_str(&raw)?
        } else {
            parse_yaml_value(&raw)?;
            yaml_serde::from_str(&raw)?
        };
        Ok(file)
    }

    pub fn apply_file(&mut self, f: FileConfig) -> Result<()> {
        self.apply_file_inner(
            f,
            allow_config_api_base(),
            repository_model_config_locked() || self.stored_login_authority,
        )
    }

    /// Core of [`apply_file`]. `allow_api_base` decides whether a
    /// repo-controlled `model.apiBase` is honored; the public wrapper derives it
    /// from the environment. Split out so tests can drive it deterministically
    /// without mutating global process environment.
    fn apply_file_inner(
        &mut self,
        f: FileConfig,
        allow_api_base: bool,
        model_config_locked: bool,
    ) -> Result<()> {
        if let Some(v) = f.enabled {
            self.enabled = v;
        }
        if let Some(v) = f.ignore {
            self.ignore = v;
        }
        if let Some(v) = f.severity_threshold {
            self.severity_threshold = Severity::parse(&v)
                .with_context(|| format!("invalid severityThreshold {v:?} (info|warn|error)"))?;
        }
        if let Some(v) = f.min_confidence {
            anyhow::ensure!((0.0..=1.0).contains(&v), "minConfidence must be in 0..1");
            self.min_confidence = v;
        }
        if let Some(v) = f.max_findings {
            anyhow::ensure!(
                (1..=MAX_FINDINGS).contains(&v),
                "maxFindings must be in 1..={MAX_FINDINGS}"
            );
            self.max_findings = v;
        }
        if let Some(r) = f.reviewer {
            if let Some(t) = r.tone {
                self.tone = t;
            }
            if let Some(fo) = r.focus {
                self.focus = fo;
            }
        }
        if let Some(r) = f.review {
            if let Some(oc) = r.on_clean {
                self.on_clean = oc;
            }
            if let Some(presentation) = r.finding_presentation {
                self.finding_presentation = presentation;
            }
            if let Some(enabled) = r.uncertainty_resolution {
                self.uncertainty_resolution = enabled;
            }
            if let Some(enabled) = r.concise_findings {
                self.concise_findings = enabled;
            }
        }
        if let Some(g) = f.gate {
            if let Some(fo) = g.fail_on {
                self.gate_fail_on = GateLevel::parse(&fo).with_context(|| {
                    format!("invalid gate.failOn {fo:?} (info|warn|error|never)")
                })?;
            }
            if let Some(oe) = g.on_error {
                self.gate_on_error = oe;
            }
            if let Some(kinds) = g.block_on_kinds {
                let mut parsed_kinds = Vec::new();
                for kind_name in kinds {
                    parsed_kinds.push(Kind::parse(&kind_name).with_context(|| {
                        format!("invalid gate.blockOnKinds entry {kind_name:?} (risk|humanEscalation|guardrail|uncertainty|contentPolicy)")
                    })?);
                }
                self.block_on_kinds = parsed_kinds;
            }
        }
        if let Some(m) = f.model {
            if model_config_locked {
                crate::progress::notice(format_args!(
                    "postil: ignoring repository model configuration while using hosted inference; the hosted service selects model, reasoning effort, and provider settings"
                ));
            } else {
                if let Some(n) = m.name {
                    self.model = n;
                    self.model_source = "trusted project config".to_string();
                }
                if let Some(effort) = m.reasoning_effort {
                    self.reasoning_effort =
                        ReasoningEffort::parse("model.reasoningEffort", &effort)?;
                    self.reasoning_effort_source = "trusted project config".to_string();
                }
                if let Some(c) = m.cascade {
                    self.cascade = c;
                }
                if let Some(s) = m.scorer {
                    self.scorer = s;
                    self.scorer_fallback.clear();
                    self.scorer_enabled = true;
                }
                if let Some(effort) = m.scorer_reasoning_effort {
                    self.scorer_reasoning_effort =
                        ReasoningEffort::parse("model.scorerReasoningEffort", &effort)?;
                    self.scorer_reasoning_effort_source = "trusted project config".to_string();
                }
                if let Some(b) = m.api_base {
                    // `model.apiBase` from `.postil.yaml` is repo-controlled, and the
                    // resolved base URL receives the deployment's bearer key. Honoring
                    // it by default would let a repo redirect the inference credential,
                    // so it is ignored unless explicitly opted in for a trusted
                    // single-user local setup. `POSTIL_API_BASE` (env) and `--config`
                    // discovery of the base are unaffected: apply_env still runs after
                    // this and takes precedence.
                    if allow_api_base {
                        self.api_base = b;
                    } else {
                        crate::progress::notice(format_args!(
                            "postil: ignoring model.apiBase from config ({b:?}); set \
                             POSTIL_ALLOW_CONFIG_API_BASE=1 to honor it, or use the \
                             POSTIL_API_BASE environment variable"
                        ));
                    }
                }
                if let Some(format) = m.api_format {
                    self.api_format = format;
                }
                if let Some(n) = m.consensus {
                    anyhow::ensure!(n >= 1, "model.consensus must be >= 1");
                    self.consensus = n;
                }
            }
        }
        if let Some(cp) = f.content_policy {
            match cp.enabled {
                Some(true) => {
                    self.content_policy = Some(BUILTIN_CONTENT_POLICY.to_string());
                    self.content_policy_disabled = false;
                }
                Some(false) => {
                    self.content_policy = None;
                    self.content_policy_disabled = true;
                }
                None => {}
            }
        }
        Ok(())
    }

    /// Best-effort `.coderabbit.yaml` translation so migration costs nothing.
    /// Mapped: reviews.path_filters (exclusions), reviews.profile, enabled flags.
    fn from_coderabbit(path: &Path) -> Result<Config> {
        let raw = std::fs::read_to_string(path)?;
        let doc = parse_yaml_value(&raw)?;
        let mut cfg = Config::default();
        let reviews = doc.get("reviews");
        if let Some(filters) = reviews
            .and_then(|r| r.get("path_filters"))
            .and_then(|v| v.as_sequence())
        {
            // CodeRabbit: "!pattern" excludes. Postil's ignore list is exclusions only.
            cfg.ignore = filters
                .iter()
                .filter_map(|v| v.as_str())
                .filter_map(|s| s.strip_prefix('!'))
                .map(str::to_string)
                .collect();
        }
        if let Some(profile) = reviews
            .and_then(|r| r.get("profile"))
            .and_then(|v| v.as_str())
        {
            // "chill" reviewers say less; "assertive" say more.
            cfg.min_confidence = match profile {
                "chill" => 0.75,
                "assertive" => 0.5,
                _ => cfg.min_confidence,
            };
        }
        if let Some(enabled) = reviews
            .and_then(|r| r.get("enabled"))
            .and_then(|v| v.as_bool())
        {
            cfg.enabled = enabled;
        }
        Ok(cfg)
    }

    fn apply_translated_config(&mut self, translated: Config) {
        self.enabled = translated.enabled;
        self.ignore = translated.ignore;
        self.min_confidence = translated.min_confidence;
    }

    fn apply_env(&mut self) -> Result<()> {
        if let Ok(value) = std::env::var("POSTIL_CONCISE_FINDINGS")
            && !value.trim().is_empty()
        {
            self.concise_findings = match value.trim().to_ascii_lowercase().as_str() {
                "1" | "true" => true,
                "0" | "false" => false,
                _ => anyhow::bail!(
                    "POSTIL_CONCISE_FINDINGS must be 1, true, 0, or false (got {value:?})"
                ),
            };
        }
        if let Ok(value) = std::env::var("POSTIL_UNCERTAINTY_RESOLUTION")
            && !value.trim().is_empty()
        {
            self.uncertainty_resolution = match value.trim().to_ascii_lowercase().as_str() {
                "1" | "true" => true,
                "0" | "false" => false,
                _ => anyhow::bail!(
                    "POSTIL_UNCERTAINTY_RESOLUTION must be 1, true, 0, or false (got {value:?})"
                ),
            };
        }
        if !self.stored_login_authority
            && let Ok(value) = std::env::var("REVIEW_REASONING_EFFORT")
            && !value.trim().is_empty()
        {
            self.reasoning_effort = ReasoningEffort::parse("REVIEW_REASONING_EFFORT", &value)?;
            self.reasoning_effort_source = "environment".to_string();
        }
        if !self.stored_login_authority
            && let Ok(value) = std::env::var("REVIEW_SCORER_REASONING_EFFORT")
            && !value.trim().is_empty()
        {
            self.scorer_reasoning_effort =
                ReasoningEffort::parse("REVIEW_SCORER_REASONING_EFFORT", &value)?;
            self.scorer_reasoning_effort_source = "environment".to_string();
        }
        if hosted_mode() {
            if let Some(profile) = admitted_profile_for(model_defaults(), qualification_manifest())
            {
                self.model = profile.generator_chain[0].clone();
                self.cascade = profile.generator_chain[1..].to_vec();
                self.consensus = profile.consensus;
                self.scorer = profile.scorer_chain.first().cloned().unwrap_or_default();
                self.scorer_fallback = profile.scorer_chain.get(1).cloned().unwrap_or_default();
                self.scorer_enabled = !profile.scorer_chain.is_empty();
                self.api_base = profile.api_base.clone();
                self.api_format = profile.api_format;
                self.model_source = "hosted qualification profile".to_string();
            } else if provisional_hosted_roster_enabled() {
                let profile = provisional_hosted_profile();
                self.model = profile.generator_chain[0].clone();
                self.cascade = profile.generator_chain[1..].to_vec();
                self.consensus = profile.consensus;
                self.scorer = profile.scorer_chain.first().cloned().unwrap_or_default();
                self.scorer_fallback = profile.scorer_chain.get(1).cloned().unwrap_or_default();
                self.scorer_enabled = !profile.scorer_chain.is_empty();
                self.api_base = profile.api_base.clone();
                self.api_format = profile.api_format;
                self.model_source = "hosted provisional profile".to_string();
            }
            return Ok(());
        }
        if qualification_candidate_mode() {
            let profile = qualification_candidate_profile()?
                .context("qualification candidate profile is required")?;
            self.model = profile.generator_chain[0].clone();
            self.cascade = profile.generator_chain[1..].to_vec();
            self.consensus = profile.consensus;
            self.scorer = profile.scorer_chain[0].clone();
            self.scorer_fallback = profile.scorer_chain.get(1).cloned().unwrap_or_default();
            self.scorer_enabled = true;
            self.api_base = profile.api_base;
            self.api_format = profile.api_format;
            self.model_source = "qualification candidate profile".to_string();
            return Ok(());
        }
        if self.stored_login_authority {
            let ignored = [
                "REVIEW_MODEL",
                "REVIEW_MODEL_CASCADE",
                "REVIEW_MODEL_CONSENSUS",
                "REVIEW_REASONING_EFFORT",
                "REVIEW_SCORER_MODEL",
                "REVIEW_SCORER_MODEL_CASCADE",
                "REVIEW_SCORER_REASONING_EFFORT",
                "POSTIL_DISABLE_SCORER",
                "POSTIL_API_FORMAT",
                "POSTIL_ENDPOINT_AUTH_HEADER",
                "POSTIL_ENDPOINT_AUTH_VALUE",
            ]
            .into_iter()
            .filter(|name| std::env::var(name).is_ok_and(|value| !value.trim().is_empty()))
            .collect::<Vec<_>>();
            if !ignored.is_empty() {
                crate::progress::notice(format_args!(
                    "postil: ignoring local hosted-inference settings {} while using a stored login; set an explicit provider API key to use local model settings",
                    ignored.join(", ")
                ));
            }
            // Preserve the existing endpoint-binding failure for a conflicting
            // POSTIL_API_BASE. Runtime credential resolution compares this
            // value with the endpoint recorded by the stored login.
            if let Ok(base) = std::env::var("POSTIL_API_BASE")
                && !base.is_empty()
            {
                self.api_base = base;
            }
            return Ok(());
        }
        if let Ok(m) = std::env::var("REVIEW_MODEL")
            && !m.trim().is_empty()
        {
            self.model = m;
            self.model_source = "environment".to_string();
        }
        if let Ok(c) = std::env::var("REVIEW_MODEL_CASCADE")
            && !c.is_empty()
        {
            self.cascade = c.split(',').map(|s| s.trim().to_string()).collect();
        }
        if let Ok(value) = std::env::var("REVIEW_MODEL_CONSENSUS")
            && !value.trim().is_empty()
        {
            let consensus = value
                .trim()
                .parse::<usize>()
                .context("REVIEW_MODEL_CONSENSUS must be a positive integer")?;
            anyhow::ensure!(consensus >= 1, "REVIEW_MODEL_CONSENSUS must be >= 1");
            self.consensus = consensus;
        }
        if let Ok(s) = std::env::var("REVIEW_SCORER_MODEL")
            && !s.is_empty()
        {
            self.scorer = s;
            self.scorer_fallback.clear();
            self.scorer_enabled = true;
        }
        if let Ok(cascade) = std::env::var("REVIEW_SCORER_MODEL_CASCADE")
            && !cascade.trim().is_empty()
        {
            let models = cascade
                .split(',')
                .map(str::trim)
                .filter(|model| !model.is_empty())
                .collect::<Vec<_>>();
            anyhow::ensure!(
                models.len() == 1,
                "REVIEW_SCORER_MODEL_CASCADE supports exactly one embedded scorer fallback"
            );
            validate_model_id("REVIEW_SCORER_MODEL_CASCADE", models[0])?;
            self.scorer_fallback = models[0].to_string();
            self.scorer_enabled = true;
        }
        if std::env::var("POSTIL_DISABLE_SCORER")
            .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
        {
            self.scorer_enabled = false;
        }
        if let Ok(b) = std::env::var("POSTIL_API_BASE")
            && !b.is_empty()
        {
            self.api_base = b;
        }
        if let Ok(format) = std::env::var("POSTIL_API_FORMAT")
            && !format.trim().is_empty()
        {
            self.api_format = ApiFormat::parse(&format)?;
        }
        Ok(())
    }

    /// A stored `postil login` credential supplies the hosted API base and,
    /// when present, model. Legacy credentials with an empty model keep the
    /// embedded default. Local model, reasoning, and provider settings are
    /// ignored while this credential remains effective.
    /// Runtime credential resolution rejects an endpoint override when no
    /// explicit API key is set. The cascade is cleared with the model because
    /// a BYOK fallback chain does not describe the hosted gateway.
    ///
    /// This applies even when the credential is expired: routing
    /// (`apiBase`/`model`) is not a secret, and populating it here is what
    /// lets `require_model` pass and `postil doctor`'s checks actually run
    /// instead of failing before they can report the expiry. The live key
    /// resolution in `resolve_api_key` is the sole place that enforces and
    /// reports expiry -- it still refuses the token regardless of what
    /// happens here.
    fn apply_stored_login_credential(&mut self) -> bool {
        if api_key::resolve_from_process_env().is_some() {
            return false;
        }
        let Ok(path) = credentials::default_path() else {
            return false;
        };
        let Ok(Some(creds)) = credentials::read(&path) else {
            return false;
        };
        let service_owns_policy = normalize_api_base(&creds.api_base)
            .is_ok_and(|endpoint| endpoint == "https://postil.dev:443/api/inference/v1");
        self.api_base = creds.api_base;
        self.cascade.clear();
        if !creds.model.trim().is_empty() {
            self.model = creds.model;
            self.model_source = "stored login".to_string();
        }
        service_owns_policy
    }

    pub(crate) fn uses_stored_login(&self) -> bool {
        self.stored_login_authority
    }

    /// All models to try, in order, deduplicated.
    pub fn model_chain(&self) -> Vec<String> {
        let mut chain = Vec::new();
        if !self.model.trim().is_empty() {
            chain.push(self.model.clone());
        }
        for m in &self.cascade {
            if !m.trim().is_empty() && !chain.contains(m) {
                chain.push(m.clone());
            }
        }
        chain
    }

    pub fn require_model(&self) -> Result<()> {
        self.require_model_for(hosted_mode(), provisional_hosted_roster_enabled())?;
        if qualification_candidate_mode() {
            let profile = qualification_candidate_profile_for_config(self)?;
            anyhow::ensure!(
                profile.is_some(),
                "qualification candidate profile does not exactly match the resolved review configuration"
            );
        }
        if benchmark_screening_mode() {
            let profile = benchmark_screening_profile_for_config(self)?;
            anyhow::ensure!(
                profile.is_some(),
                "benchmark screening profile does not exactly match the resolved review configuration"
            );
        }
        Ok(())
    }

    fn require_model_for(&self, hosted: bool, provisional: bool) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let generator_chain = self.model_chain();
        if self.api_format == ApiFormat::Anthropic {
            anyhow::ensure!(
                self.reasoning_effort != ReasoningEffort::Minimal,
                "model.reasoningEffort minimal is unsupported by the Anthropic request format; accepted Anthropic values: max|xhigh|high|medium|low|none"
            );
            anyhow::ensure!(
                self.scorer_reasoning_effort != ReasoningEffort::Minimal,
                "model.scorerReasoningEffort minimal is unsupported by the Anthropic request format; accepted Anthropic values: max|xhigh|high|medium|low|none"
            );
        }
        anyhow::ensure!(
            !generator_chain.is_empty(),
            "no review model is configured; remove the empty override to use default {}, or run `postil models` for supported model IDs, qualification status, and override syntax",
            default_model()
        );
        if hosted {
            let manifest = qualification_manifest();
            let scorer_chain = self.scorer_chain();
            anyhow::ensure!(
                manifest.profiles.iter().any(|profile| {
                    profile.generator_chain == generator_chain
                        && profile.consensus == self.consensus
                        && profile.scorer_chain == scorer_chain
                        && profile.api_format == self.api_format
                        && reasoning_efforts_match_embedded_defaults(self)
                        && normalize_api_base(&self.api_base).ok().as_deref()
                            == Some(profile.api_base.as_str())
                }) || (provisional && provisional_hosted_profile_for_config(self).is_some()),
                "hosted inference configuration does not exactly match a deployed qualification profile"
            );
        }
        Ok(())
    }

    /// Scorer models to try, in order, deduplicated.
    pub fn scorer_chain(&self) -> Vec<String> {
        if !self.scorer_enabled || self.scorer.trim().is_empty() {
            return Vec::new();
        }
        let mut chain = vec![self.scorer.clone()];
        if !self.scorer_fallback.trim().is_empty() && !chain.contains(&self.scorer_fallback) {
            chain.push(self.scorer_fallback.clone());
        }
        chain
    }

    pub fn scorer_enabled(&self) -> bool {
        !self.scorer_chain().is_empty()
    }
}

/// Whether a repo-controlled `model.apiBase` may be applied. Opt-in only:
/// intended for single-user local setups where the checked-out repo is trusted.
/// The deployment's inference credential is sent to the resolved base URL, so a
/// repo redirecting it would capture that credential; the default is to ignore.
fn allow_config_api_base() -> bool {
    std::env::var("POSTIL_ALLOW_CONFIG_API_BASE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// Hosted deployments own inference credentials and the complete model roster.
/// Repository configuration is untrusted input, so it cannot select a model,
/// scorer, provider interface, or credential destination in this mode. Trusted
/// deployment environment overrides are applied after repository config.
pub(crate) fn hosted_mode() -> bool {
    std::env::var("POSTIL_HOSTED_MODE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

pub(crate) fn hosted_runtime_mode() -> bool {
    hosted_mode() || qualification_candidate_mode()
}

fn provisional_hosted_roster_enabled() -> bool {
    provisional_hosted_roster_allowed(
        std::env::var(PROVISIONAL_HOSTED_ROSTER_ENV).as_deref() == Ok("1"),
        qualification_manifest().profiles.is_empty(),
    )
}

fn provisional_hosted_roster_allowed(requested: bool, qualification_manifest_empty: bool) -> bool {
    requested && qualification_manifest_empty
}

pub(crate) fn bounded_review_selection_mode() -> bool {
    hosted_runtime_mode() || benchmark_force_bounded_selection()
}

fn benchmark_force_bounded_selection_requested() -> bool {
    std::env::var(BENCH_FORCE_BOUNDED_SELECTION_ENV)
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

fn benchmark_force_bounded_selection() -> bool {
    cfg!(feature = "qualification-candidate") && benchmark_force_bounded_selection_requested()
}

fn validate_benchmark_bounded_selection(config: &Config) -> Result<()> {
    if !benchmark_force_bounded_selection_requested() {
        return Ok(());
    }
    let ci = std::env::var("CI").ok();
    let private_api_opt_in = std::env::var("POSTIL_ALLOW_PRIVATE_API_BASE").ok();
    let github_api = std::env::var("GITHUB_API_URL").ok();
    validate_benchmark_bounded_selection_values(
        cfg!(feature = "qualification-candidate"),
        ci.as_deref(),
        private_api_opt_in.as_deref(),
        config.api_base.as_str(),
        github_api.as_deref(),
    )
}

fn validate_benchmark_bounded_selection_values(
    feature_enabled: bool,
    ci: Option<&str>,
    private_api_opt_in: Option<&str>,
    model_api: &str,
    github_api: Option<&str>,
) -> Result<()> {
    anyhow::ensure!(
        feature_enabled,
        "benchmark bounded selection requires the qualification-candidate build capability"
    );
    anyhow::ensure!(
        ci == Some("true"),
        "benchmark bounded selection requires the hermetic CI harness"
    );
    anyhow::ensure!(
        private_api_opt_in.is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true")),
        "benchmark bounded selection requires explicit private API-base opt-in"
    );
    let github_api =
        github_api.context("benchmark bounded selection requires a mock GitHub endpoint")?;
    for (label, value) in [("model API", model_api), ("GitHub API", github_api)] {
        let url = reqwest::Url::parse(value).with_context(|| {
            format!("benchmark bounded selection {label} must be an absolute URL")
        })?;
        let loopback = url
            .host_str()
            .and_then(|host| {
                host.trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .ok()
            })
            .is_some_and(|address| address.is_loopback());
        anyhow::ensure!(
            url.scheme() == "http" && loopback,
            "benchmark bounded selection {label} must be an HTTP loopback endpoint"
        );
    }
    Ok(())
}

pub(crate) fn qualification_candidate_mode() -> bool {
    cfg!(feature = "qualification-candidate")
        && std::env::var_os(QUALIFICATION_CANDIDATE_PROFILE_ENV).is_some()
}

pub(crate) fn benchmark_screening_mode() -> bool {
    std::env::var_os(BENCH_SCREEN_PROFILE_ENV).is_some()
}

fn benchmark_screening_profile() -> Result<Option<QualificationCandidateProfile>> {
    let Some(path) = std::env::var_os(BENCH_SCREEN_PROFILE_ENV) else {
        return Ok(None);
    };
    anyhow::ensure!(
        !hosted_mode() && !qualification_candidate_mode(),
        "benchmark screening cannot run as hosted inference or formal qualification"
    );
    anyhow::ensure!(
        std::env::var("POSTIL_BENCH_REQUIRE_HOSTED_PROVIDER_PRIVACY").as_deref() == Ok("1"),
        "benchmark screening requires managed provider privacy enforcement"
    );
    let raw = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "reading benchmark screening profile {}",
            Path::new(&path).display()
        )
    })?;
    let profile: QualificationCandidateProfile =
        serde_json::from_str(&raw).context("parsing benchmark screening profile")?;
    anyhow::ensure!(
        profile.benchmark_provider_identity == MANAGED_OPENROUTER_PROVIDER_IDENTITY,
        "benchmark screening profile must use managed OpenRouter routing"
    );
    validate_provider_identity(
        "benchmark screening upstreamProviderIdentity",
        &profile.upstream_provider_identity,
    )?;
    anyhow::ensure!(
        normalize_api_base(&profile.api_base)? == MANAGED_OPENROUTER_API_BASE
            && profile.api_base == MANAGED_OPENROUTER_API_BASE
            && profile.api_format == ApiFormat::OpenaiCompatible,
        "benchmark screening profile must use the canonical managed OpenRouter endpoint"
    );
    anyhow::ensure!(
        !profile.generator_chain.is_empty()
            && (1..=profile.generator_chain.len()).contains(&profile.consensus),
        "benchmark screening consensus must fit its generator chain"
    );
    anyhow::ensure!(
        profile.scorer_chain.len() <= 2,
        "benchmark screening scorer chain supports at most two models"
    );
    validate_profile_generation_models(
        "benchmark screening profile",
        &profile.generator_chain,
        &profile.scorer_chain,
        &profile.provider_generation_models,
    )?;
    validate_profile_model_price_bounds(
        "benchmark screening profile",
        &profile.generator_chain,
        &profile.scorer_chain,
        &profile.model_price_bounds,
    )?;
    Ok(Some(profile))
}

pub(crate) fn benchmark_screening_profile_for_config(
    config: &Config,
) -> Result<Option<QualificationCandidateProfile>> {
    let Some(profile) = benchmark_screening_profile()? else {
        return Ok(None);
    };
    let mismatches = benchmark_screening_profile_mismatches(&profile, config)?;
    anyhow::ensure!(
        mismatches.is_empty(),
        "benchmark screening profile does not exactly match the resolved review configuration: {}",
        mismatches.join(", ")
    );
    Ok(Some(profile))
}

#[cfg(test)]
fn benchmark_screening_profile_matches_config(
    profile: &QualificationCandidateProfile,
    config: &Config,
) -> Result<bool> {
    Ok(benchmark_screening_profile_mismatches(profile, config)?.is_empty())
}

fn benchmark_screening_profile_mismatches(
    profile: &QualificationCandidateProfile,
    config: &Config,
) -> Result<Vec<&'static str>> {
    let active_scorer_chain = config.scorer_chain();
    let normalized_api_base = normalize_api_base(&config.api_base)?;
    let mut mismatches = Vec::new();
    if profile.generator_chain != config.model_chain() {
        mismatches.push("generator chain");
    }
    if profile.consensus != config.consensus {
        mismatches.push("consensus");
    }
    if !active_scorer_chain.is_empty() && profile.scorer_chain != active_scorer_chain {
        mismatches.push("scorer chain");
    }
    if profile.api_base != normalized_api_base {
        mismatches.push("API base");
    }
    if profile.api_format != config.api_format {
        mismatches.push("API format");
    }
    if !reasoning_efforts_match_embedded_defaults(config) {
        mismatches.push("reasoning effort");
    }
    Ok(mismatches)
}

pub(crate) fn qualification_plan_only() -> bool {
    qualification_candidate_mode()
        && std::env::var("POSTIL_QUALIFICATION_PLAN_ONLY")
            .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
}

#[cfg(feature = "qualification-candidate")]
fn qualification_candidate_profile() -> Result<Option<QualificationCandidateProfile>> {
    let Some(path) = std::env::var_os(QUALIFICATION_CANDIDATE_PROFILE_ENV) else {
        return Ok(None);
    };
    anyhow::ensure!(
        !hosted_mode(),
        "qualification candidate mode cannot run inside a hosted deployment"
    );
    anyhow::ensure!(
        std::env::var("CI").as_deref() == Ok("true"),
        "qualification candidate mode requires the hermetic CI harness"
    );
    anyhow::ensure!(
        std::env::var("POSTIL_BENCH_REQUIRE_HOSTED_PROVIDER_PRIVACY").as_deref() == Ok("1"),
        "qualification candidate mode requires managed provider privacy enforcement"
    );
    let github_api = std::env::var("GITHUB_API_URL")
        .context("qualification candidate mode requires a mock GitHub endpoint")?;
    let github_url = reqwest::Url::parse(&github_api)
        .context("qualification candidate mock GitHub endpoint must be an absolute URL")?;
    let loopback = github_url
        .host_str()
        .and_then(|host| host.parse::<std::net::IpAddr>().ok())
        .is_some_and(|address| address.is_loopback());
    anyhow::ensure!(
        github_url.scheme() == "http" && loopback,
        "qualification candidate mode requires an HTTP loopback GitHub endpoint"
    );
    let raw = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "reading qualification candidate profile {}",
            Path::new(&path).display()
        )
    })?;
    let profile: QualificationCandidateProfile =
        serde_json::from_str(&raw).context("parsing qualification candidate profile")?;
    anyhow::ensure!(
        profile.benchmark_provider_identity == MANAGED_OPENROUTER_PROVIDER_IDENTITY,
        "qualification candidate profile must use the managed provider identity"
    );
    validate_model_id(
        "qualification candidate upstreamProviderIdentity",
        &profile.upstream_provider_identity,
    )?;
    validate_model_id(
        "qualification candidate upstreamProviderRoute",
        &profile.upstream_provider_route,
    )?;
    anyhow::ensure!(
        normalize_api_base(&profile.api_base)? == MANAGED_OPENROUTER_API_BASE
            && profile.api_base == MANAGED_OPENROUTER_API_BASE
            && profile.api_format == ApiFormat::OpenaiCompatible,
        "qualification candidate profile must use the canonical managed OpenRouter endpoint"
    );
    anyhow::ensure!(
        !profile.generator_chain.is_empty()
            && (1..=profile.generator_chain.len()).contains(&profile.consensus),
        "qualification candidate consensus must fit its generator chain"
    );
    anyhow::ensure!(
        (1..=2).contains(&profile.scorer_chain.len()),
        "qualification candidate scorer chain must contain a primary and at most one fallback"
    );
    validate_profile_model_price_bounds(
        "qualification candidate profile",
        &profile.generator_chain,
        &profile.scorer_chain,
        &profile.model_price_bounds,
    )?;
    Ok(Some(profile))
}

#[cfg(not(feature = "qualification-candidate"))]
fn qualification_candidate_profile() -> Result<Option<QualificationCandidateProfile>> {
    Ok(None)
}

pub(crate) fn qualification_candidate_profile_for_config(
    config: &Config,
) -> Result<Option<QualificationCandidateProfile>> {
    let Some(profile) = qualification_candidate_profile()? else {
        return Ok(None);
    };
    let api_base = normalize_api_base(&config.api_base)?;
    anyhow::ensure!(
        profile.generator_chain == config.model_chain()
            && profile.consensus == config.consensus
            && profile.scorer_chain == config.scorer_chain()
            && profile.api_base == api_base
            && profile.api_format == config.api_format
            && reasoning_efforts_match_embedded_defaults(config),
        "qualification candidate profile does not exactly match the resolved review configuration"
    );
    Ok(Some(profile))
}

pub(crate) fn hosted_price_bounds_for_config(
    config: &Config,
) -> Result<Option<Vec<ModelPriceBound>>> {
    if hosted_mode() {
        if provisional_hosted_roster_enabled()
            && let Some(profile) = provisional_hosted_profile_for_config(config)
        {
            return Ok(Some(profile.model_price_bounds));
        }
        let profile = admitted_profile_for_config(config).ok_or_else(|| {
            anyhow::anyhow!("hosted inference has no exact admitted qualification profile")
        })?;
        return Ok(Some(profile.model_price_bounds.clone()));
    }
    Ok(qualification_candidate_profile_for_config(config)?
        .map(|profile| profile.model_price_bounds))
}

pub(crate) fn provisional_hosted_provider_for_config(config: &Config) -> Option<&'static str> {
    (hosted_mode()
        && provisional_hosted_roster_enabled()
        && provisional_hosted_profile_for_config(config).is_some())
    .then(|| {
        provisional_hosted_profile()
            .upstream_provider_identity
            .as_str()
    })
}

fn qualified_provider_route(profile: &QualificationProfile) -> &str {
    profile
        .upstream_provider_route
        .as_deref()
        .unwrap_or(profile.upstream_provider_identity.as_str())
}

pub(crate) fn hosted_provider_route_for_config(config: &Config) -> Option<&'static str> {
    if hosted_mode()
        && provisional_hosted_roster_enabled()
        && provisional_hosted_profile_for_config(config).is_some()
    {
        return Some(
            provisional_hosted_profile()
                .upstream_provider_route
                .as_str(),
        );
    }
    let profile = hosted_mode()
        .then(|| admitted_profile_for_config(config))
        .flatten()?;
    Some(qualified_provider_route(profile))
}

fn provisional_hosted_profile_for_config(config: &Config) -> Option<QualificationCandidateProfile> {
    let profile = provisional_hosted_profile();
    let generator_chain = config.model_chain();
    let scorer_chain = config.scorer_chain();
    let api_base = normalize_api_base(&config.api_base).ok()?;
    if generator_chain != profile.generator_chain
        || scorer_chain != profile.scorer_chain
        || config.consensus != profile.consensus
        || config.api_format != profile.api_format
        || api_base != profile.api_base
        || !reasoning_efforts_match_embedded_defaults(config)
    {
        return None;
    }
    Some(profile.clone())
}

fn provisional_hosted_profile() -> &'static QualificationCandidateProfile {
    static PROFILE: OnceLock<QualificationCandidateProfile> = OnceLock::new();
    PROFILE.get_or_init(|| {
        parse_provisional_hosted_profile(PROVISIONAL_MODELS_JSON)
            .expect("embedded provisional hosted profile must parse")
    })
}

fn parse_provisional_hosted_profile(raw: &str) -> Result<QualificationCandidateProfile> {
    let profile: QualificationCandidateProfile = serde_json::from_str(raw)?;
    anyhow::ensure!(
        profile.benchmark_provider_identity == MANAGED_OPENROUTER_PROVIDER_IDENTITY,
        "provisional hosted profile must use managed OpenRouter routing"
    );
    validate_model_id(
        "provisional hosted upstreamProviderIdentity",
        &profile.upstream_provider_identity,
    )?;
    validate_model_id(
        "provisional hosted upstreamProviderRoute",
        &profile.upstream_provider_route,
    )?;
    anyhow::ensure!(
        profile.api_base == MANAGED_OPENROUTER_API_BASE
            && profile.api_format == ApiFormat::OpenaiCompatible,
        "provisional hosted profile must use the canonical managed OpenRouter endpoint"
    );
    anyhow::ensure!(
        !profile.generator_chain.is_empty()
            && (1..=profile.generator_chain.len()).contains(&profile.consensus),
        "provisional hosted consensus must fit its generator chain"
    );
    anyhow::ensure!(
        profile.scorer_chain.len() <= 2,
        "provisional hosted scorer chain supports at most two models"
    );
    validate_profile_generation_models(
        "provisional hosted profile",
        &profile.generator_chain,
        &profile.scorer_chain,
        &profile.provider_generation_models,
    )?;
    validate_profile_model_price_bounds(
        "provisional hosted profile",
        &profile.generator_chain,
        &profile.scorer_chain,
        &profile.model_price_bounds,
    )?;
    Ok(profile)
}

fn repository_model_config_locked() -> bool {
    hosted_runtime_mode()
        || benchmark_screening_mode()
        || benchmark_force_bounded_selection_requested()
        || std::env::var(IGNORE_REPOSITORY_MODEL_CONFIG_ENV)
            .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
}

pub(crate) fn normalize_api_base(value: &str) -> Result<String> {
    let url = reqwest::Url::parse(value).context("model API base must be an absolute URL")?;
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https"),
        "model API base must use HTTP or HTTPS"
    );
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none(),
        "model API base must not contain credentials"
    );
    anyhow::ensure!(
        url.query().is_none() && url.fragment().is_none(),
        "model API base must not contain a query or fragment"
    );
    let hostname = url
        .host_str()
        .context("model API base must include a hostname")?
        .to_ascii_lowercase();
    let hostname = if hostname.contains(':') {
        format!("[{hostname}]")
    } else {
        hostname
    };
    let port = url
        .port_or_known_default()
        .context("model API base must include an effective port")?;
    let path = url.path().trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };
    Ok(format!("{}://{hostname}:{port}{path}", url.scheme()))
}

fn find_first(root: &Path, names: &[&str]) -> Option<PathBuf> {
    names.iter().map(|n| root.join(n)).find(|p| p.is_file())
}

fn rel_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

const STARTER_CONFIG_TEMPLATE: &str = r#"# Postil review configuration. Docs: https://postil.dev/docs/config
# Every key is optional; unknown keys are rejected so typos fail loudly.

# ignore:
#   - "**/dist/**"
#   - "**/*.generated.*"

severityThreshold: info   # suppress findings below: info | warn | error
minConfidence: 0.6        # suppress findings the model is not confident about
maxFindings: 20

reviewer:
  tone: "concise, dry, lightly sardonic, never hostile; no praise or filler"
  # focus:
  #   - security
  #   - concurrency

review:
  onClean: skip           # skip = stay silent on clean PRs (default) | comment
  # findingPresentation: reviewComments # reviewComments (default) | checkAnnotations (GitHub only)
  # Reviews fetch referenced repository files to resolve uncertainty findings
  # by default. Uncomment this explicit opt-out to disable that pass.
  # uncertaintyResolution: false
  # Over-long kept finding bodies are compressed by default. Uncomment this
  # explicit opt-out to preserve the original body text.
  # conciseFindings: false

gate:
  failOn: error           # the postil/gate check fails at/above: info | warn | error | never
  blockOnKinds:           # kinds that block regardless of severity; humanEscalation requires confidence >= 0.30
    - humanEscalation     # genuine owner/product decisions only; concrete bugs remain risk
  # onError: block          # block (default, fail closed) | advisory: gate outcome when
  #                         # the review itself errors (model outage). advisory keeps an
  #                         # outage from freezing merges; the review check still fails.

model:
  name: __DEFAULT_MODEL__
  reasoningEffort: __DEFAULT_REASONING_EFFORT__ # max | xhigh | high | medium | low | minimal | none
  cascade:
__DEFAULT_CASCADE__  # scorer: provider/model  # explicit BYOK opt-in; embedded scoring is disabled
  scorerReasoningEffort: __DEFAULT_SCORER_REASONING_EFFORT__
  # apiBase: https://openrouter.ai/api/v1   # OpenAI-compatible or Anthropic endpoint base URL.
  # apiFormat: openai-compatible             # openai-compatible (default) or anthropic.
  #                                         # Ignored from config by default (a repo could redirect
  #                                         # the inference credential). Prefer POSTIL_API_BASE; to
  #                                         # honor this key set POSTIL_ALLOW_CONFIG_API_BASE=1 for a
  #                                         # trusted local repo.
  # consensus: 1

# Content policy is on by default. Repo rules in .postil/content-policy.md extend
# the built-in baseline. Uncomment this explicit opt-out to fully disable it.
# contentPolicy:
#   enabled: false          # See https://postil.dev/docs/content-policy
"#;

pub fn starter_config() -> &'static str {
    static STARTER_CONFIG: OnceLock<String> = OnceLock::new();
    STARTER_CONFIG.get_or_init(|| {
        let defaults = Config::default();
        let cascade = defaults
            .cascade
            .iter()
            .map(|model| format!("    - {}\n", yaml_scalar(model)))
            .collect::<String>();
        STARTER_CONFIG_TEMPLATE
            .replace("__DEFAULT_MODEL__", &yaml_scalar(&defaults.model))
            .replace(
                "__DEFAULT_REASONING_EFFORT__",
                defaults.reasoning_effort.as_str(),
            )
            .replace(
                "__DEFAULT_SCORER_REASONING_EFFORT__",
                defaults.scorer_reasoning_effort.as_str(),
            )
            .replace("__DEFAULT_CASCADE__", &cascade)
    })
}

/// Built-in content-policy baseline, active whenever the dimension is on
/// (see [`Config::content_policy`]). Scoped to human-readable prose only:
/// comments, docstrings, Markdown, and PR title/body, never code logic,
/// identifiers, or structured data. Kept conservative and low-noise on
/// purpose. This augments, rather than replacing, Postil's core "silence is
/// the correct output for most diffs" stance.
pub const BUILTIN_CONTENT_POLICY: &str = include_str!("builtin-content-policy.md");

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_env_lock as env_lock;
    use std::io::Write;

    struct EnvRestore {
        name: &'static str,
        value: Option<std::ffi::OsString>,
    }

    impl EnvRestore {
        fn capture(name: &'static str) -> Self {
            Self {
                name,
                value: std::env::var_os(name),
            }
        }

        fn set(name: &str, value: &str) {
            unsafe {
                std::env::set_var(name, value);
            }
        }

        fn remove(name: &str) {
            unsafe {
                std::env::remove_var(name);
            }
        }
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            match &self.value {
                Some(value) => unsafe {
                    std::env::set_var(self.name, value);
                },
                None => unsafe {
                    std::env::remove_var(self.name);
                },
            }
        }
    }

    /// Pin tests that exercise local repository model configuration to the
    /// local runtime contract. The production wrapper intentionally enters
    /// hosted mode when deployment environment says so, therefore these tests
    /// must not inherit that process-wide state from another test or harness.
    struct LocalModelConfigEnv {
        _hosted: EnvRestore,
        _candidate: EnvRestore,
        _screening: EnvRestore,
        _bounded: EnvRestore,
        _ignore_repository_models: EnvRestore,
        _review_reasoning_effort: EnvRestore,
        _scorer_reasoning_effort: EnvRestore,
    }

    impl LocalModelConfigEnv {
        fn clear() -> Self {
            let environment = Self {
                _hosted: EnvRestore::capture("POSTIL_HOSTED_MODE"),
                _candidate: EnvRestore::capture(QUALIFICATION_CANDIDATE_PROFILE_ENV),
                _screening: EnvRestore::capture(BENCH_SCREEN_PROFILE_ENV),
                _bounded: EnvRestore::capture(BENCH_FORCE_BOUNDED_SELECTION_ENV),
                _ignore_repository_models: EnvRestore::capture(IGNORE_REPOSITORY_MODEL_CONFIG_ENV),
                _review_reasoning_effort: EnvRestore::capture("REVIEW_REASONING_EFFORT"),
                _scorer_reasoning_effort: EnvRestore::capture("REVIEW_SCORER_REASONING_EFFORT"),
            };
            for name in [
                "POSTIL_HOSTED_MODE",
                QUALIFICATION_CANDIDATE_PROFILE_ENV,
                BENCH_SCREEN_PROFILE_ENV,
                BENCH_FORCE_BOUNDED_SELECTION_ENV,
                IGNORE_REPOSITORY_MODEL_CONFIG_ENV,
                "REVIEW_REASONING_EFFORT",
                "REVIEW_SCORER_REASONING_EFFORT",
            ] {
                EnvRestore::remove(name);
            }
            environment
        }
    }

    fn write(dir: &Path, name: &str, content: &str) {
        let mut f = std::fs::File::create(dir.join(name)).unwrap();
        f.write_all(content.as_bytes()).unwrap();
    }

    fn valid_qualification_manifest_json() -> serde_json::Value {
        let issued = current_unix_seconds().unwrap();
        let mut manifest = serde_json::json!({
            "version": 1,
            "qualificationSourceSha": "9".repeat(40),
            "qualificationIssuedAtUnixSeconds": issued,
            "qualificationExpiresAtUnixSeconds": issued + QUALIFICATION_MAX_AGE_SECONDS,
            "qualificationMaxAgeDays": QUALIFICATION_MAX_AGE_DAYS,
            "modelDefaultsSha256": model_defaults().source_sha256,
            "profiles": [{
                "id": "0".repeat(64),
                "qualificationSourceSha": "9".repeat(40),
                "modelDefaultsSha256": model_defaults().source_sha256,
                "apiFormat": "openai-compatible",
                "apiBase": "https://openrouter.ai:443/api/v1",
                "benchmarkProviderIdentity": MANAGED_OPENROUTER_PROVIDER_IDENTITY,
                "upstreamProviderIdentity": "test-provider",
                "generatorChain": ["provider/model"],
                "consensus": 1,
                "scorerChain": ["provider/scorer"],
                "modelPriceBounds": [
                    {
                        "model": "provider/model",
                        "inputMicrosPerMillionTokens": 1_000_000,
                        "outputMicrosPerMillionTokens": 2_000_000
                    },
                    {
                        "model": "provider/scorer",
                        "inputMicrosPerMillionTokens": 3_000_000,
                        "outputMicrosPerMillionTokens": 4_000_000
                    }
                ],
                "reviewContractSha256": review_contract_sha256(),
                "fixtureSetSha256": fixture_set_sha256(),
                "evaluatorContractSha256": evaluator_contract_sha256(),
                "evaluatorRuntimeIdentity": evaluator_runtime_identity(),
                "evaluatorEvidenceSha256": "2".repeat(64),
                "reportSha256": "1".repeat(64),
                "repeatedRuns": 3
            }]
        });
        let profile: QualificationProfile =
            serde_json::from_value(manifest["profiles"][0].clone()).unwrap();
        manifest["profiles"][0]["id"] = serde_json::json!(qualification_profile_digest(&profile));
        manifest
    }

    #[test]
    fn embedded_model_defaults_match_root_config_file() {
        let parsed = parse_model_defaults(MODEL_DEFAULTS_TOML).unwrap();
        let raw: toml::Value = toml::from_str(MODEL_DEFAULTS_TOML).unwrap();
        assert_eq!(parsed.version, raw["version"].as_integer().unwrap() as u64);
        assert_eq!(parsed.source_sha256, sha256_hex(MODEL_DEFAULTS_TOML));
        assert_eq!(parsed.source_sha256.len(), 64);
        assert_eq!(parsed.default_model, raw["default_model"].as_str().unwrap());
        assert_eq!(
            parsed.reasoning_effort.as_str(),
            raw["reasoning_effort"].as_str().unwrap()
        );
        assert_eq!(
            parsed.cascade,
            raw["cascade"]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            parsed.scorer_model,
            raw["scorer"]["default_model"].as_str().unwrap()
        );
        assert_eq!(
            parsed.scorer_reasoning_effort.as_str(),
            raw["scorer"]["reasoning_effort"].as_str().unwrap()
        );
        assert_eq!(
            parsed.scorer_fallback,
            raw["scorer"]["fallback"].as_str().unwrap()
        );
        assert_eq!(
            parsed.scorer_enabled,
            raw["scorer"]["enabled"].as_bool().unwrap()
        );
        assert_eq!(
            parsed.scorer_qualification_candidates,
            raw["scorer"]["qualification_candidates"]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(&parsed, model_defaults());
    }

    #[test]
    fn model_default_accessors_expose_embedded_values() {
        let defaults = model_defaults();
        assert_eq!(default_model(), defaults.default_model);
        assert_eq!(super::default_cascade(), defaults.cascade);
        assert_eq!(default_reasoning_effort(), defaults.reasoning_effort);
        assert_eq!(default_scorer_model(), defaults.scorer_model);
        assert_eq!(default_scorer_fallback(), defaults.scorer_fallback);
        assert_eq!(
            default_scorer_reasoning_effort(),
            defaults.scorer_reasoning_effort
        );
        assert_eq!(
            scorer_qualification_candidates(),
            defaults.scorer_qualification_candidates
        );
    }

    #[test]
    fn reasoning_effort_parser_matches_the_openrouter_contract() {
        for value in ["max", "xhigh", "high", "medium", "low", "minimal", "none"] {
            let parsed = ReasoningEffort::parse("effort", value).unwrap();
            assert_eq!(parsed.as_str(), value);
        }
        assert_eq!(
            ReasoningEffort::parse("effort", " XHIGH ").unwrap(),
            ReasoningEffort::Xhigh
        );
    }

    #[test]
    fn malformed_model_defaults_fail_loudly() {
        let err = parse_model_defaults(
            r#"version = 1
default_model = "example/model"
reasoning_effort = "low"
cascade = ["example/fallback"]
consensus = 1
api_base = "https://openrouter.ai/api/v1"
api_format = "openai-compatible"
unexpected_key = "typo"

[scorer]
enabled = false
default_model = "example/scorer"
reasoning_effort = "none"
fallback = "example/scorer-fallback"
qualification_candidates = ["example/scorer"]
"#,
        )
        .unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("unknown field"));
        assert!(message.contains("unexpected_key"));
    }

    #[test]
    fn malformed_model_defaults_reject_invalid_values() {
        let cases = [
            (
                "version = 0\n\
                 default_model = \"example/model\"\n\
                 reasoning_effort = \"low\"\n\
                 cascade = [\"example/fallback\"]\n\
                 consensus = 1\n\
                 api_base = \"https://openrouter.ai/api/v1\"\n\
                 api_format = \"openai-compatible\"\n\
                 scorer = { enabled = false, default_model = \"example/scorer\", reasoning_effort = \"none\", fallback = \"example/scorer-fallback\", qualification_candidates = [\"example/scorer\"] }\n",
                "version must be greater than zero",
            ),
            (
                "version = 1\n\
                 default_model = \"\"\n\
                 reasoning_effort = \"low\"\n\
                 cascade = [\"example/fallback\"]\n\
                 consensus = 1\n\
                 api_base = \"https://openrouter.ai/api/v1\"\n\
                 api_format = \"openai-compatible\"\n\
                 scorer = { enabled = false, default_model = \"example/scorer\", reasoning_effort = \"none\", fallback = \"example/scorer-fallback\", qualification_candidates = [\"example/scorer\"] }\n",
                "cascade must be empty when defaultModel is empty",
            ),
            (
                "version = 1\n\
                 default_model = \"example/model\"\n\
                 reasoning_effort = \"low\"\n\
                 cascade = [\"\"]\n\
                 consensus = 1\n\
                 api_base = \"https://openrouter.ai/api/v1\"\n\
                 api_format = \"openai-compatible\"\n\
                 scorer = { enabled = false, default_model = \"example/scorer\", reasoning_effort = \"none\", fallback = \"example/scorer-fallback\", qualification_candidates = [\"example/scorer\"] }\n",
                "cascade entries must not be empty",
            ),
            (
                "version = 1\n\
                 default_model = \"example/model\"\n\
                 reasoning_effort = \"low\"\n\
                 cascade = [\"example/fallback\"]\n\
                 consensus = 1\n\
                 api_base = \"https://openrouter.ai/api/v1\"\n\
                 api_format = \"openai-compatible\"\n\
                 scorer = { enabled = false, default_model = \"\", reasoning_effort = \"none\", fallback = \"example/scorer-fallback\", qualification_candidates = [\"example/scorer\"] }\n",
                "scorer configuration must be empty when scorer.defaultModel is empty",
            ),
        ];
        for (raw, expected) in cases {
            let err = parse_model_defaults(raw).unwrap_err();
            assert!(
                format!("{err:#}").contains(expected),
                "expected {expected:?} in {err:#}"
            );
        }
    }

    #[test]
    fn model_defaults_reject_duplicate_generator_and_scorer_entries() {
        let duplicate_generator = r#"version = 1
default_model = "provider/model"
reasoning_effort = "low"
cascade = ["provider/model"]
consensus = 2
api_base = "https://openrouter.ai/api/v1"
api_format = "openai-compatible"
scorer = { enabled = true, default_model = "provider/scorer", reasoning_effort = "none", fallback = "", qualification_candidates = [] }
"#;
        assert!(
            parse_model_defaults(duplicate_generator)
                .unwrap_err()
                .to_string()
                .contains("must not repeat")
        );

        let duplicate_scorer = r#"version = 1
default_model = "provider/model"
reasoning_effort = "low"
cascade = []
consensus = 1
api_base = "https://openrouter.ai/api/v1"
api_format = "openai-compatible"
scorer = { enabled = true, default_model = "provider/scorer", reasoning_effort = "none", fallback = "provider/scorer", qualification_candidates = [] }
"#;
        assert!(
            parse_model_defaults(duplicate_scorer)
                .unwrap_err()
                .to_string()
                .contains("fallback must differ")
        );
    }

    #[test]
    fn starter_config_yaml_quotes_model_defaults_when_needed() {
        assert_eq!(yaml_scalar("plain/model"), "plain/model");
        assert_eq!(
            yaml_serde::from_str::<String>(&yaml_scalar("model: with # yaml")).unwrap(),
            "model: with # yaml"
        );
    }

    #[test]
    fn provider_guide_documents_local_default_and_hosted_admission() {
        let readme = include_str!("../README.md");
        assert!(readme.contains("docs/model-providers.md"));
        let provider_guide = include_str!("../docs/model-providers.md");
        assert!(provider_guide.contains("openai/gpt-6-luna"));
        assert!(provider_guide.contains("postil models"));
        assert!(provider_guide.contains("reasoning.effort"));
        assert!(provider_guide.contains("`minimal`"));
        assert!(provider_guide.contains("`none`"));
        assert!(provider_guide.contains("output_config.effort"));
        assert!(provider_guide.contains("qualification manifest"));
    }

    #[test]
    fn defaults_are_low_noise() {
        let c = Config::default();
        assert_eq!(c.min_confidence, 0.6);
        assert_eq!(c.on_clean, OnClean::Skip);
        assert_eq!(c.finding_presentation, FindingPresentation::ReviewComments);
        assert!(c.uncertainty_resolution);
        assert!(c.concise_findings);
        assert!(matches!(
            c.gate_fail_on,
            GateLevel::Severity(Severity::Error)
        ));
    }

    #[test]
    fn file_enables_uncertainty_resolution() {
        let file: FileConfig =
            yaml_serde::from_str("review:\n  uncertaintyResolution: true\n").unwrap();
        let mut config = Config::default();
        config.apply_file_inner(file, false, false).unwrap();
        assert!(config.uncertainty_resolution);
    }

    #[test]
    fn file_selects_check_annotation_finding_presentation() {
        let file: FileConfig =
            yaml_serde::from_str("review:\n  findingPresentation: checkAnnotations\n").unwrap();
        let mut config = Config::default();
        config.apply_file_inner(file, false, false).unwrap();
        assert_eq!(
            config.finding_presentation,
            FindingPresentation::CheckAnnotations
        );
    }

    #[test]
    fn file_disables_concise_findings() {
        let file: FileConfig = yaml_serde::from_str("review:\n  conciseFindings: false\n").unwrap();
        let mut config = Config::default();
        config.apply_file_inner(file, false, false).unwrap();
        assert!(!config.concise_findings);
    }

    #[test]
    fn concise_findings_env_accepts_booleans_and_rejects_invalid_values() {
        const NAME: &str = "POSTIL_CONCISE_FINDINGS";
        let _lock = env_lock().lock().unwrap();
        let _env = EnvRestore::capture(NAME);

        for value in ["1", "true", "TRUE"] {
            EnvRestore::set(NAME, value);
            let mut config = Config::default();
            config.apply_env().unwrap();
            assert!(config.concise_findings, "value {value:?}");
        }

        for value in ["0", "false", "FALSE"] {
            EnvRestore::set(NAME, value);
            let mut config = Config {
                concise_findings: true,
                ..Config::default()
            };
            config.apply_env().unwrap();
            assert!(!config.concise_findings, "value {value:?}");
        }

        EnvRestore::set(NAME, "sometimes");
        let error = Config::default().apply_env().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("POSTIL_CONCISE_FINDINGS must be 1, true, 0, or false")
        );
    }

    #[test]
    fn uncertainty_resolution_env_accepts_booleans_and_rejects_invalid_values() {
        const NAME: &str = "POSTIL_UNCERTAINTY_RESOLUTION";
        let _lock = env_lock().lock().unwrap();
        let _env = EnvRestore::capture(NAME);

        for value in ["1", "true", "TRUE"] {
            EnvRestore::set(NAME, value);
            let mut config = Config::default();
            config.apply_env().unwrap();
            assert!(config.uncertainty_resolution, "value {value:?}");
        }

        for value in ["0", "false", "FALSE"] {
            EnvRestore::set(NAME, value);
            let mut config = Config {
                uncertainty_resolution: true,
                ..Config::default()
            };
            config.apply_env().unwrap();
            assert!(!config.uncertainty_resolution, "value {value:?}");
        }

        EnvRestore::set(NAME, "sometimes");
        let error = Config::default().apply_env().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("POSTIL_UNCERTAINTY_RESOLUTION must be 1, true, 0, or false")
        );
    }

    #[test]
    fn benchmark_bounded_selection_requires_the_hermetic_feature_and_loopback_endpoints() {
        let valid = || {
            validate_benchmark_bounded_selection_values(
                true,
                Some("true"),
                Some("1"),
                "http://127.0.0.1:4100/v1",
                Some("http://[::1]:4200"),
            )
        };
        valid().unwrap();

        let invalid = [
            validate_benchmark_bounded_selection_values(
                false,
                Some("true"),
                Some("1"),
                "http://127.0.0.1:4100/v1",
                Some("http://127.0.0.1:4200"),
            ),
            validate_benchmark_bounded_selection_values(
                true,
                Some("false"),
                Some("1"),
                "http://127.0.0.1:4100/v1",
                Some("http://127.0.0.1:4200"),
            ),
            validate_benchmark_bounded_selection_values(
                true,
                Some("true"),
                None,
                "http://127.0.0.1:4100/v1",
                Some("http://127.0.0.1:4200"),
            ),
            validate_benchmark_bounded_selection_values(
                true,
                Some("true"),
                Some("1"),
                "https://openrouter.ai/api/v1",
                Some("http://127.0.0.1:4200"),
            ),
            validate_benchmark_bounded_selection_values(
                true,
                Some("true"),
                Some("1"),
                "http://127.0.0.1:4100/v1",
                Some("http://example.test"),
            ),
            validate_benchmark_bounded_selection_values(
                true,
                Some("true"),
                Some("1"),
                "http://127.0.0.1:4100/v1",
                None,
            ),
        ];
        assert!(invalid.iter().all(Result::is_err));
    }

    #[test]
    fn max_findings_is_bounded_for_scorer_admission() {
        let mut accepted = Config::default();
        let file: FileConfig = yaml_serde::from_str("maxFindings: 20\n").unwrap();
        accepted.apply_file(file).unwrap();
        assert_eq!(accepted.max_findings, MAX_FINDINGS);

        for value in [0, 21, usize::MAX] {
            let mut rejected = Config::default();
            let file: FileConfig =
                yaml_serde::from_str(&format!("maxFindings: {value}\n")).unwrap();
            assert!(rejected.apply_file(file).is_err());
        }
    }

    #[test]
    fn defaults_use_the_embedded_generator_roster_without_a_scorer() {
        let c = Config::default();
        let defaults = model_defaults();
        assert_eq!(c.model, defaults.default_model);
        assert_eq!(c.cascade, defaults.cascade);
        assert_eq!(c.model_source, "embedded default");
        assert_eq!(c.reasoning_effort, ReasoningEffort::Low);
        assert_eq!(c.reasoning_effort_source, "embedded default");
        assert_eq!(c.scorer_reasoning_effort, ReasoningEffort::Low);
        assert_eq!(c.scorer_reasoning_effort_source, "embedded default");
        assert!(c.concise_findings);
        assert!(!c.scorer_enabled);
        assert!(c.scorer_chain().is_empty());
        assert_eq!(c.model_chain(), vec![defaults.default_model.clone()]);
        assert_eq!(c.api_base, defaults.api_base);
    }

    #[test]
    fn empty_model_environment_does_not_claim_provenance() {
        let _lock = env_lock().lock().unwrap();
        let _local_environment = LocalModelConfigEnv::clear();
        let review_model = EnvRestore::capture("REVIEW_MODEL");
        let review_cascade = EnvRestore::capture("REVIEW_MODEL_CASCADE");
        EnvRestore::set("REVIEW_MODEL", "   ");
        EnvRestore::set("REVIEW_MODEL_CASCADE", "");
        let mut config = Config::default();

        config.apply_env().unwrap();

        assert_eq!(config.model, model_defaults().default_model);
        assert_eq!(config.model_source, "embedded default");
        EnvRestore::set("REVIEW_MODEL", "environment/model");
        config.apply_env().unwrap();
        assert_eq!(config.model, "environment/model");
        assert_eq!(config.model_source, "environment");
        drop(review_cascade);
        drop(review_model);
    }

    #[test]
    fn reasoning_effort_precedence_and_provenance_are_role_specific() {
        let _lock = env_lock().lock().unwrap();
        let _local_environment = LocalModelConfigEnv::clear();
        let file: FileConfig = yaml_serde::from_str(
            "model:\n  reasoningEffort: medium\n  scorerReasoningEffort: high\n",
        )
        .unwrap();
        let mut config = Config::default();
        config.apply_file(file).unwrap();
        assert_eq!(config.reasoning_effort, ReasoningEffort::Medium);
        assert_eq!(config.reasoning_effort_source, "trusted project config");
        assert_eq!(config.scorer_reasoning_effort, ReasoningEffort::High);
        assert_eq!(
            config.scorer_reasoning_effort_source,
            "trusted project config"
        );

        EnvRestore::set("REVIEW_REASONING_EFFORT", "xhigh");
        EnvRestore::set("REVIEW_SCORER_REASONING_EFFORT", "minimal");
        config.apply_env().unwrap();
        assert_eq!(config.reasoning_effort, ReasoningEffort::Xhigh);
        assert_eq!(config.reasoning_effort_source, "environment");
        assert_eq!(config.scorer_reasoning_effort, ReasoningEffort::Minimal);
        assert_eq!(config.scorer_reasoning_effort_source, "environment");
    }

    #[test]
    fn invalid_reasoning_effort_lists_every_accepted_value() {
        let _lock = env_lock().lock().unwrap();
        let _local_environment = LocalModelConfigEnv::clear();
        let file: FileConfig = yaml_serde::from_str(
            "model:\n  reasoningEffort: turbo\n  scorerReasoningEffort: none\n",
        )
        .unwrap();
        let error = Config::default().apply_file(file).unwrap_err();
        assert!(error.to_string().contains("model.reasoningEffort"));
        assert!(error.to_string().contains(REASONING_EFFORT_VALUES));

        EnvRestore::set("REVIEW_SCORER_REASONING_EFFORT", "turbo");
        let error = Config::default().apply_env().unwrap_err();
        assert!(error.to_string().contains("REVIEW_SCORER_REASONING_EFFORT"));
        assert!(error.to_string().contains(REASONING_EFFORT_VALUES));
    }

    #[test]
    fn native_anthropic_rejects_minimal_effort_before_provider_access() {
        let reviewer = Config {
            api_format: ApiFormat::Anthropic,
            reasoning_effort: ReasoningEffort::Minimal,
            ..Config::default()
        };
        let error = reviewer.require_model_for(false, false).unwrap_err();
        assert!(error.to_string().contains("reasoningEffort minimal"));
        assert!(error.to_string().contains("max|xhigh|high|medium|low|none"));

        let scorer = Config {
            api_format: ApiFormat::Anthropic,
            scorer_reasoning_effort: ReasoningEffort::Minimal,
            ..Config::default()
        };
        let error = scorer.require_model_for(false, false).unwrap_err();
        assert!(error.to_string().contains("scorerReasoningEffort minimal"));
        assert!(error.to_string().contains("max|xhigh|high|medium|low|none"));
    }

    #[test]
    fn hosted_profile_provenance_replaces_ignored_project_provenance() {
        let _lock = env_lock().lock().unwrap();
        let hosted = EnvRestore::capture("POSTIL_HOSTED_MODE");
        let provisional = EnvRestore::capture(PROVISIONAL_HOSTED_ROSTER_ENV);
        EnvRestore::set("POSTIL_HOSTED_MODE", "1");
        EnvRestore::set(PROVISIONAL_HOSTED_ROSTER_ENV, "1");
        let mut config = Config::default();
        let file: FileConfig =
            yaml_serde::from_str("model:\n  name: ignored/project-model\n").unwrap();

        config.apply_file(file).unwrap();
        assert_eq!(config.model_source, "embedded default");
        config.apply_env().unwrap();

        assert_eq!(
            config.model,
            provisional_hosted_profile().generator_chain[0]
        );
        assert_eq!(config.model_source, "hosted provisional profile");
        drop(provisional);
        drop(hosted);
    }

    #[test]
    fn explicit_provider_keys_do_not_inherit_stored_login_routing() {
        let _lock = env_lock().lock().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let xdg = EnvRestore::capture("XDG_CONFIG_HOME");
        let saved_keys = crate::api_key::API_KEY_ENV_VARS.map(EnvRestore::capture);
        EnvRestore::set("XDG_CONFIG_HOME", directory.path().to_str().unwrap());
        let path = credentials::default_path().unwrap();
        credentials::write(
            &path,
            &credentials::Credentials {
                version: credentials::CREDENTIALS_VERSION,
                issuer: Some("https://postil.dev".into()),
                token: "pcli_fixture-not-a-real-secret".into(),
                expires_at: "2999-01-01T00:00:00.000Z".into(),
                refresh_token: None,
                refresh_expires_at: None,
                api_base: "https://postil.dev/api/inference/v1".into(),
                org: "fixture".into(),
                model: "hosted/model".into(),
                pending_revocations: Vec::new(),
            },
        )
        .unwrap();
        for name in crate::api_key::API_KEY_ENV_VARS {
            for other in crate::api_key::API_KEY_ENV_VARS {
                unsafe { std::env::remove_var(other) };
            }
            EnvRestore::set(name, "provider-fixture-key");
            let mut cfg = Config {
                stored_login_authority: true,
                ..Config::default()
            };
            cfg.stored_login_authority = cfg.apply_stored_login_credential();
            assert!(
                !cfg.uses_stored_login(),
                "{name} must suppress login routing"
            );
            assert_eq!(cfg.api_base, model_defaults().api_base, "{name}");
            assert_eq!(cfg.model, model_defaults().default_model, "{name}");
        }
        drop(saved_keys);
        drop(xdg);
    }

    #[test]
    fn stored_login_keeps_credential_model_authority_over_project_config() {
        let _lock = env_lock().lock().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let xdg = EnvRestore::capture("XDG_CONFIG_HOME");
        let saved_keys = crate::api_key::API_KEY_ENV_VARS.map(EnvRestore::capture);
        EnvRestore::set("XDG_CONFIG_HOME", directory.path().to_str().unwrap());
        for name in crate::api_key::API_KEY_ENV_VARS {
            unsafe { std::env::remove_var(name) };
        }
        credentials::write(
            &credentials::default_path().unwrap(),
            &credentials::Credentials {
                version: credentials::CREDENTIALS_VERSION,
                issuer: Some("https://postil.dev".into()),
                token: "pcli_fixture-not-a-real-secret".into(),
                expires_at: "2999-01-01T00:00:00.000Z".into(),
                refresh_token: None,
                refresh_expires_at: None,
                api_base: "https://postil.dev/api/inference/v1".into(),
                org: "fixture".into(),
                model: "hosted/model".into(),
                pending_revocations: Vec::new(),
            },
        )
        .unwrap();
        let mut config = Config::default();

        config.stored_login_authority = config.apply_stored_login_credential();
        assert!(config.uses_stored_login());
        assert_eq!(config.model_source, "stored login");
        let file: FileConfig = yaml_serde::from_str("model:\n  name: project/model\n").unwrap();
        config.apply_file(file).unwrap();
        assert_eq!(config.model, "hosted/model");
        assert_eq!(config.model_source, "stored login");

        drop(saved_keys);
        drop(xdg);
    }

    #[test]
    fn empty_stored_login_model_uses_the_embedded_default() {
        let _lock = env_lock().lock().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let xdg = EnvRestore::capture("XDG_CONFIG_HOME");
        let saved_keys = crate::api_key::API_KEY_ENV_VARS.map(EnvRestore::capture);
        EnvRestore::set("XDG_CONFIG_HOME", directory.path().to_str().unwrap());
        for name in crate::api_key::API_KEY_ENV_VARS {
            unsafe { std::env::remove_var(name) };
        }

        for stored_model in ["", "   "] {
            credentials::write(
                &credentials::default_path().unwrap(),
                &credentials::Credentials {
                    version: credentials::CREDENTIALS_VERSION,
                    issuer: Some("https://postil.dev".into()),
                    token: "pcli_fixture-not-a-real-secret".into(),
                    expires_at: "2999-01-01T00:00:00.000Z".into(),
                    refresh_token: None,
                    refresh_expires_at: None,
                    api_base: "https://postil.dev/api/inference/v1".into(),
                    org: "fixture".into(),
                    model: stored_model.into(),
                    pending_revocations: Vec::new(),
                },
            )
            .unwrap();
            let mut config = Config::default();

            config.stored_login_authority = config.apply_stored_login_credential();
            assert!(config.uses_stored_login());
            assert_eq!(config.api_base, "https://postil.dev/api/inference/v1");
            assert_eq!(config.model, model_defaults().default_model);
            assert_eq!(config.model_source, "embedded default");
            assert!(config.cascade.is_empty());
            config.require_model_for(false, false).unwrap();
        }

        drop(saved_keys);
        drop(xdg);
    }

    #[test]
    fn postil_yaml_wins_over_coderabbit() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            ".coderabbit.yaml",
            "reviews:\n  profile: assertive\n",
        );
        write(dir.path(), ".postil.yaml", "minConfidence: 0.9\n");
        let c = Config::load(dir.path(), None).unwrap();
        assert_eq!(c.min_confidence, 0.9);
        assert_eq!(c.source, ".postil.yaml");
    }

    #[test]
    fn coderabbit_translation() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            ".coderabbit.yaml",
            "reviews:\n  profile: chill\n  path_filters:\n    - \"!**/dist/**\"\n    - \"src/**\"\n",
        );
        let c = Config::load(dir.path(), None).unwrap();
        assert_eq!(c.ignore, vec!["**/dist/**".to_string()]);
        assert_eq!(c.min_confidence, 0.75);
        assert!(c.source.contains("translated"));
    }

    #[test]
    fn unknown_keys_fail_loudly() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), ".postil.yaml", "severtyThreshold: warn\n");
        assert!(Config::load(dir.path(), None).is_err());
    }

    #[test]
    fn duplicate_yaml_keys_fail_loudly() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            ".postil.yaml",
            "minConfidence: 0.6\nminConfidence: 0.9\n",
        );
        assert!(Config::load(dir.path(), None).is_err());

        write(
            dir.path(),
            ".postil.yaml",
            "gate:\n  failOn: warn\n  failOn: error\n",
        );
        assert!(Config::load(dir.path(), None).is_err());
    }

    #[test]
    fn multiple_yaml_documents_fail_loudly() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            ".postil.yaml",
            "minConfidence: 0.6\n---\nminConfidence: 0.9\n",
        );
        assert!(Config::load(dir.path(), None).is_err());
    }

    #[test]
    fn tagged_config_values_fail_loudly() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), ".postil.yaml", "minConfidence: !custom 0.9\n");
        assert!(Config::load(dir.path(), None).is_err());
    }

    #[test]
    fn duplicate_coderabbit_keys_fail_loudly() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            ".coderabbit.yaml",
            "reviews:\n  profile: chill\n  profile: assertive\n",
        );
        assert!(Config::load(dir.path(), None).is_err());
    }

    #[test]
    fn starter_config_parses() {
        let f: FileConfig = yaml_serde::from_str(starter_config()).unwrap();
        let mut c = Config::default();
        c.apply_file(f).unwrap();
        assert_eq!(c.max_findings, 20);
        assert_eq!(c.model, model_defaults().default_model);
        assert_eq!(c.cascade, model_defaults().cascade);
        assert_eq!(c.reasoning_effort, ReasoningEffort::Low);
        assert_eq!(c.scorer_reasoning_effort, ReasoningEffort::Low);
        assert!(c.scorer.is_empty());
    }

    #[test]
    fn model_scorer_parses_from_postil_config() {
        let _lock = env_lock().lock().unwrap();
        let _local_environment = LocalModelConfigEnv::clear();
        let f: FileConfig = yaml_serde::from_str("model:\n  scorer: custom/scorer\n").unwrap();
        let mut c = Config::default();
        c.apply_file(f).unwrap();
        assert_eq!(c.scorer, "custom/scorer");
        assert!(c.scorer_enabled);
        assert_eq!(c.scorer_chain(), vec!["custom/scorer"]);
    }

    #[test]
    fn trusted_runtime_can_ignore_the_complete_repository_model_section() {
        let f: FileConfig = yaml_serde::from_str(
            "model:\n  name: anthropic/claude-opus-4.1\n  reasoningEffort: max\n  cascade:\n    - attacker/fallback\n  scorer: anthropic/claude-haiku-4.5\n  scorerReasoningEffort: high\n  apiBase: https://attacker.invalid/v1\n  apiFormat: anthropic\n  consensus: 3\n",
        )
        .unwrap();
        let mut config = Config::default();
        let expected = Config::default();

        config.apply_file_inner(f, true, true).unwrap();

        assert_eq!(config.model_chain(), expected.model_chain());
        assert_eq!(config.reasoning_effort, expected.reasoning_effort);
        assert_eq!(
            config.reasoning_effort_source,
            expected.reasoning_effort_source
        );
        assert_eq!(config.scorer, expected.scorer);
        assert_eq!(
            config.scorer_reasoning_effort,
            expected.scorer_reasoning_effort
        );
        assert_eq!(
            config.scorer_reasoning_effort_source,
            expected.scorer_reasoning_effort_source
        );
        assert_eq!(config.scorer_chain(), expected.scorer_chain());
        assert_eq!(config.api_base, DEFAULT_API_BASE);
        assert_eq!(config.api_format, ApiFormat::OpenaiCompatible);
        assert_eq!(config.consensus, 1);
    }

    #[test]
    fn empty_and_hosted_model_admission_fail_closed() {
        let empty = Config {
            model: String::new(),
            cascade: Vec::new(),
            scorer: String::new(),
            scorer_fallback: String::new(),
            scorer_enabled: false,
            ..Config::default()
        };
        assert!(empty.require_model_for(false, false).is_err());

        let explicit = Config {
            model: "provider/qualified-model".to_string(),
            ..Config::default()
        };
        explicit.require_model_for(false, false).unwrap();
        assert!(explicit.require_model_for(true, false).is_err());

        let disabled = Config {
            enabled: false,
            ..Config::default()
        };
        disabled.require_model_for(true, false).unwrap();
        assert!(qualification_manifest().profiles.is_empty());
    }

    #[test]
    fn scorer_chain_preserves_the_ordered_fallback() {
        let config = Config {
            scorer: "qualified/scorer".into(),
            scorer_fallback: "qualified/fallback".into(),
            scorer_enabled: true,
            ..Config::default()
        };
        assert_eq!(
            config.scorer_chain(),
            vec!["qualified/scorer", "qualified/fallback"]
        );
    }

    #[test]
    fn qualification_profile_rejects_stale_embedded_contract_hashes() {
        let mut raw = valid_qualification_manifest_json();
        raw["profiles"][0]["reviewContractSha256"] = serde_json::json!("0".repeat(64));
        let error = parse_qualification_manifest(&raw.to_string()).unwrap_err();
        assert!(error.to_string().contains("review contract is stale"));
    }

    #[test]
    fn qualification_manifest_requires_one_canonical_source_commit() {
        let mut missing = valid_qualification_manifest_json();
        missing["qualificationSourceSha"] = serde_json::Value::Null;
        let error = parse_qualification_manifest(&missing.to_string()).unwrap_err();
        assert!(error.to_string().contains("source SHA is required"));

        let mut uppercase = valid_qualification_manifest_json();
        uppercase["qualificationSourceSha"] = serde_json::json!("A".repeat(40));
        let error = parse_qualification_manifest(&uppercase.to_string()).unwrap_err();
        assert!(error.to_string().contains("lowercase Git commit SHA"));

        let mut mismatch = valid_qualification_manifest_json();
        mismatch["profiles"][0]["qualificationSourceSha"] = serde_json::json!("8".repeat(40));
        let error = parse_qualification_manifest(&mismatch.to_string()).unwrap_err();
        assert!(error.to_string().contains("source SHA does not match"));
    }

    #[test]
    fn empty_qualification_manifest_carries_no_source_authority() {
        let mut empty = valid_qualification_manifest_json();
        empty["profiles"] = serde_json::json!([]);
        empty["qualificationSourceSha"] = serde_json::Value::Null;
        empty["qualificationIssuedAtUnixSeconds"] = serde_json::Value::Null;
        empty["qualificationExpiresAtUnixSeconds"] = serde_json::Value::Null;
        empty["qualificationMaxAgeDays"] = serde_json::Value::Null;
        assert!(
            parse_qualification_manifest(&empty.to_string())
                .unwrap()
                .profiles
                .is_empty()
        );

        empty["qualificationSourceSha"] = serde_json::json!("9".repeat(40));
        let error = parse_qualification_manifest(&empty.to_string()).unwrap_err();
        assert!(error.to_string().contains("must not claim"));
    }

    #[test]
    fn qualification_authority_expires_against_runtime_time() {
        let mut raw = valid_qualification_manifest_json();
        raw["qualificationIssuedAtUnixSeconds"] = serde_json::json!(1_000_000_u64);
        raw["qualificationExpiresAtUnixSeconds"] =
            serde_json::json!(1_000_000_u64 + QUALIFICATION_MAX_AGE_SECONDS);
        let manifest: QualificationManifest = serde_json::from_value(raw).unwrap();
        let error = validate_qualification_authority(
            &manifest,
            1_000_000_u64 + QUALIFICATION_MAX_AGE_SECONDS,
        )
        .unwrap_err();
        assert!(error.to_string().contains("expired"));

        validate_qualification_authority(&manifest, 999_999_u64 + QUALIFICATION_MAX_AGE_SECONDS)
            .unwrap();
    }

    #[test]
    fn qualification_authority_timestamps_are_service_compatible_integers() {
        let mut raw = valid_qualification_manifest_json();
        raw["qualificationIssuedAtUnixSeconds"] = serde_json::json!(0);
        raw["qualificationExpiresAtUnixSeconds"] = serde_json::json!(QUALIFICATION_MAX_AGE_SECONDS);
        let manifest: QualificationManifest = serde_json::from_value(raw).unwrap();
        let error = validate_qualification_authority(&manifest, 1).unwrap_err();
        assert!(error.to_string().contains("positive JSON-safe integers"));

        let mut raw = valid_qualification_manifest_json();
        raw["qualificationIssuedAtUnixSeconds"] = serde_json::json!(MAX_SAFE_JSON_INTEGER);
        raw["qualificationExpiresAtUnixSeconds"] =
            serde_json::json!(MAX_SAFE_JSON_INTEGER + QUALIFICATION_MAX_AGE_SECONDS);
        let manifest: QualificationManifest = serde_json::from_value(raw).unwrap();
        let error = validate_qualification_authority(&manifest, MAX_SAFE_JSON_INTEGER).unwrap_err();
        assert!(error.to_string().contains("positive JSON-safe integers"));
    }

    #[test]
    fn qualification_profile_requires_three_complete_repeats() {
        let mut raw = valid_qualification_manifest_json();
        raw["profiles"][0]["repeatedRuns"] = serde_json::json!(2);
        let error = parse_qualification_manifest(&raw.to_string()).unwrap_err();
        assert!(error.to_string().contains("at least three repeated runs"));
    }

    #[test]
    fn qualification_profile_rejects_a_stale_evaluator_runtime() {
        let mut raw = valid_qualification_manifest_json();
        raw["profiles"][0]["evaluatorRuntimeIdentity"] = serde_json::json!("bun@0.0.0");
        let error = parse_qualification_manifest(&raw.to_string()).unwrap_err();
        assert!(error.to_string().contains("evaluator runtime is stale"));
    }

    #[test]
    fn qualification_profile_requires_exact_safe_sorted_model_price_bounds() {
        let valid = valid_qualification_manifest_json();
        parse_qualification_manifest(&valid.to_string()).unwrap();

        let mut missing_field = valid.clone();
        missing_field["profiles"][0]
            .as_object_mut()
            .unwrap()
            .remove("modelPriceBounds");
        assert!(
            parse_qualification_manifest(&missing_field.to_string())
                .unwrap_err()
                .to_string()
                .contains("missing field `modelPriceBounds`")
        );

        let mut duplicate = valid.clone();
        duplicate["profiles"][0]["modelPriceBounds"] = serde_json::json!([
            {
                "model": "provider/model",
                "inputMicrosPerMillionTokens": 1,
                "outputMicrosPerMillionTokens": 1
            },
            {
                "model": "provider/model",
                "inputMicrosPerMillionTokens": 1,
                "outputMicrosPerMillionTokens": 1
            },
            {
                "model": "provider/scorer",
                "inputMicrosPerMillionTokens": 1,
                "outputMicrosPerMillionTokens": 1
            }
        ]);
        assert!(
            parse_qualification_manifest(&duplicate.to_string())
                .unwrap_err()
                .to_string()
                .contains("unique and sorted")
        );

        let mut unknown = valid.clone();
        unknown["profiles"][0]["modelPriceBounds"][1]["model"] =
            serde_json::json!("provider/unknown");
        assert!(
            parse_qualification_manifest(&unknown.to_string())
                .unwrap_err()
                .to_string()
                .contains("unknown model")
        );

        let mut missing_model = valid.clone();
        missing_model["profiles"][0]["modelPriceBounds"]
            .as_array_mut()
            .unwrap()
            .pop();
        assert!(
            parse_qualification_manifest(&missing_model.to_string())
                .unwrap_err()
                .to_string()
                .contains("exactly cover")
        );

        let mut out_of_order = valid.clone();
        out_of_order["profiles"][0]["modelPriceBounds"]
            .as_array_mut()
            .unwrap()
            .reverse();
        assert!(
            parse_qualification_manifest(&out_of_order.to_string())
                .unwrap_err()
                .to_string()
                .contains("unique and sorted")
        );

        for invalid in [0_u64, MAX_SAFE_JSON_INTEGER + 1] {
            let mut unsafe_bound = valid.clone();
            unsafe_bound["profiles"][0]["modelPriceBounds"][0]["inputMicrosPerMillionTokens"] =
                serde_json::json!(invalid);
            assert!(
                parse_qualification_manifest(&unsafe_bound.to_string())
                    .unwrap_err()
                    .to_string()
                    .contains("positive safe integers")
            );
        }
    }

    #[test]
    fn qualification_metadata_exposes_the_hosted_cost_cap_at_top_level() {
        let metadata = serde_json::to_value(qualification_metadata()).unwrap();
        assert_eq!(
            metadata["hostedOperationCostCapMicros"],
            serde_json::json!(1_000_000)
        );
        assert_eq!(
            metadata["qualificationIssuedAtUnixSeconds"],
            serde_json::Value::Null
        );
        assert_eq!(
            metadata["qualificationExpiresAtUnixSeconds"],
            serde_json::Value::Null
        );
        assert_eq!(metadata["qualificationMaxAgeDays"], serde_json::Value::Null);
    }

    #[test]
    fn qualification_hash_framing_matches_cross_language_vector() {
        assert_eq!(
            sha256_named_sources(&[("a.txt", "alpha"), ("b/β.txt", "line\n")]),
            "1969c5b03a79915d62106b91c742a28127afae455317dcb3a4670e50829eb9ba"
        );
        assert_eq!(
            normalize_api_base("HTTPS://OpenRouter.AI/api/v1/").unwrap(),
            "https://openrouter.ai:443/api/v1"
        );
        assert!(normalize_api_base("https://example.com/v1?route=x").is_err());
    }

    #[test]
    fn evaluator_contract_manifest_matches_the_exact_runtime_source_set() {
        let declared: Vec<String> = serde_json::from_str(EVALUATOR_CONTRACT_PATHS_JSON).unwrap();
        let embedded = EVALUATOR_CONTRACT_SOURCES
            .iter()
            .map(|(path, _)| path.to_string())
            .collect::<Vec<_>>();
        assert_eq!(declared, embedded);
        assert!(declared.contains(&"bench/src/verify-admission.ts".to_string()));
    }

    #[test]
    fn review_contract_manifest_covers_every_source_file_and_required_manifest() {
        fn collect_review_sources(root: &Path, directory: &Path, paths: &mut Vec<String>) {
            let mut entries = std::fs::read_dir(directory)
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                let path = entry.path();
                if path.is_dir() {
                    collect_review_sources(root, &path, paths);
                } else if path.is_file() {
                    paths.push(
                        path.strip_prefix(root)
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .replace('\\', "/"),
                    );
                }
            }
        }

        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut expected = vec![
            "Cargo.lock".to_string(),
            "Cargo.toml".to_string(),
            "build.rs".to_string(),
        ];
        collect_review_sources(root, &root.join("src"), &mut expected);
        expected.sort_unstable();

        let declared: Vec<String> =
            serde_json::from_str(include_str!("../bench/review-contract-sources.json")).unwrap();
        let embedded = REVIEW_CONTRACT_PATHS
            .iter()
            .map(|path| (*path).to_string())
            .collect::<Vec<_>>();
        assert_eq!(declared, expected);
        assert_eq!(embedded, expected);
        assert_eq!(
            review_contract_sha256(),
            sha256_named_sources(REVIEW_CONTRACT_SOURCES)
        );
    }

    #[test]
    fn emitted_candidate_vector_parses_in_the_runtime_admission_parser() {
        let mut candidate: serde_json::Value = serde_json::from_str(include_str!(
            "../bench/admission-manifest-candidate-vector.json"
        ))
        .unwrap();
        let issued = current_unix_seconds().unwrap();
        candidate["qualificationIssuedAtUnixSeconds"] = serde_json::json!(issued);
        candidate["qualificationExpiresAtUnixSeconds"] =
            serde_json::json!(issued + QUALIFICATION_MAX_AGE_SECONDS);
        candidate["modelDefaultsSha256"] = serde_json::json!(model_defaults().source_sha256);
        candidate["profiles"][0]["modelDefaultsSha256"] =
            serde_json::json!(model_defaults().source_sha256);
        candidate["profiles"][0]["reviewContractSha256"] =
            serde_json::json!(review_contract_sha256());
        candidate["profiles"][0]["fixtureSetSha256"] = serde_json::json!(fixture_set_sha256());
        candidate["profiles"][0]["evaluatorContractSha256"] =
            serde_json::json!(evaluator_contract_sha256());
        let profile: QualificationProfile =
            serde_json::from_value(candidate["profiles"][0].clone()).unwrap();
        candidate["profiles"][0]["id"] = serde_json::json!(qualification_profile_digest(&profile));
        let parsed = parse_qualification_manifest(&candidate.to_string()).unwrap();
        assert_eq!(parsed.profiles.len(), 1);
        assert_eq!(
            parsed.qualification_max_age_days,
            Some(QUALIFICATION_MAX_AGE_DAYS)
        );
        let metadata =
            serde_json::to_value(qualification_metadata_for(model_defaults(), &parsed)).unwrap();
        assert_eq!(
            metadata["qualificationIssuedAtUnixSeconds"],
            candidate["qualificationIssuedAtUnixSeconds"]
        );
        assert_eq!(
            metadata["qualificationExpiresAtUnixSeconds"],
            candidate["qualificationExpiresAtUnixSeconds"]
        );
        assert_eq!(
            metadata["qualificationMaxAgeDays"],
            candidate["qualificationMaxAgeDays"]
        );
    }

    #[test]
    fn qualification_profile_digest_matches_cross_language_vector() {
        let profile = QualificationProfile {
            id: String::new(),
            qualification_source_sha: "9".repeat(40),
            model_defaults_sha256: "c".repeat(64),
            benchmark_provider_identity: Some(MANAGED_OPENROUTER_PROVIDER_IDENTITY.into()),
            upstream_provider_identity: "test-provider".into(),
            upstream_provider_route: None,
            api_base: "https://openrouter.ai:443/api/v1".into(),
            api_format: ApiFormat::OpenaiCompatible,
            generator_chain: vec!["provider/one".into(), "provider/two".into()],
            consensus: 2,
            scorer_chain: vec!["provider/scorer".into()],
            model_price_bounds: vec![
                ModelPriceBound {
                    model: "provider/one".into(),
                    input_micros_per_million_tokens: 1_000_000,
                    output_micros_per_million_tokens: 2_000_000,
                },
                ModelPriceBound {
                    model: "provider/scorer".into(),
                    input_micros_per_million_tokens: 3_000_000,
                    output_micros_per_million_tokens: 4_000_000,
                },
                ModelPriceBound {
                    model: "provider/two".into(),
                    input_micros_per_million_tokens: 5_000_000,
                    output_micros_per_million_tokens: 6_000_000,
                },
            ],
            review_contract_sha256: "b".repeat(64),
            fixture_set_sha256: "a".repeat(64),
            evaluator_contract_sha256: "f".repeat(64),
            evaluator_runtime_identity: "bun@1.3.14".into(),
            evaluator_evidence_sha256: "e".repeat(64),
            report_sha256: "e".repeat(64),
            repeated_runs: 3,
        };
        assert_eq!(
            qualification_profile_digest(&profile),
            "24cd24ba19e6125b6c1b152c77c0860efffdc87c2f3db3bc9fb6fb70768e35ce"
        );

        let route_bound = QualificationProfile {
            upstream_provider_route: Some("provider/route".into()),
            ..profile.clone()
        };
        assert_ne!(
            qualification_profile_digest(&route_bound),
            qualification_profile_digest(&profile)
        );
        assert_eq!(qualified_provider_route(&route_bound), "provider/route");
        assert_eq!(qualified_provider_route(&profile), "test-provider");
    }

    #[test]
    fn qualification_profile_route_is_signed_and_preserved() {
        let mut raw = valid_qualification_manifest_json();
        raw["profiles"][0]["upstreamProviderRoute"] = serde_json::json!("azure/eu");
        let route_bound: QualificationProfile =
            serde_json::from_value(raw["profiles"][0].clone()).unwrap();
        raw["profiles"][0]["id"] = serde_json::json!(qualification_profile_digest(&route_bound));

        let manifest = parse_qualification_manifest(&raw.to_string()).unwrap();
        let admitted = &manifest.profiles[0];
        assert_eq!(
            admitted.upstream_provider_route.as_deref(),
            Some("azure/eu")
        );
        assert_eq!(qualified_provider_route(admitted), "azure/eu");

        let mut tampered = raw;
        tampered["profiles"][0]["upstreamProviderRoute"] = serde_json::json!("azure/us");
        assert!(
            parse_qualification_manifest(&tampered.to_string())
                .unwrap_err()
                .to_string()
                .contains("id does not match its canonical digest material")
        );
    }

    #[test]
    fn qualification_profile_rejects_tampered_digest_material() {
        for field in ["price", "report", "repeats"] {
            let mut raw = valid_qualification_manifest_json();
            match field {
                "price" => {
                    raw["profiles"][0]["modelPriceBounds"][0]["inputMicrosPerMillionTokens"] =
                        serde_json::json!(1_000_001)
                }
                "report" => raw["profiles"][0]["reportSha256"] = serde_json::json!("2".repeat(64)),
                "repeats" => raw["profiles"][0]["repeatedRuns"] = serde_json::json!(4),
                _ => unreachable!(),
            }
            let error = parse_qualification_manifest(&raw.to_string()).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("id does not match its canonical digest material"),
                "{field}: {error}"
            );
        }
    }

    #[test]
    fn qualification_profile_rejects_other_openrouter_identities() {
        let mut raw = valid_qualification_manifest_json();
        raw["profiles"][0]["benchmarkProviderIdentity"] =
            serde_json::json!("openrouter:other-routing");
        let error = parse_qualification_manifest(&raw.to_string()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(MANAGED_OPENROUTER_PROVIDER_IDENTITY),
            "{error}"
        );
    }

    #[test]
    fn qualification_metadata_attests_only_an_exact_default_profile() {
        let defaults = ModelDefaults {
            version: 1,
            source_sha256: "a".repeat(64),
            default_model: "provider/generator".into(),
            reasoning_effort: ReasoningEffort::Low,
            cascade: vec!["provider/fallback".into()],
            consensus: 1,
            api_base: "https://models.example/v1".into(),
            api_format: ApiFormat::OpenaiCompatible,
            scorer_enabled: true,
            scorer_model: "provider/scorer".into(),
            scorer_reasoning_effort: ReasoningEffort::None,
            scorer_fallback: "provider/scorer-fallback".into(),
            scorer_qualification_candidates: Vec::new(),
        };
        let profile = QualificationProfile {
            id: "qualified-profile".into(),
            qualification_source_sha: "9".repeat(40),
            model_defaults_sha256: defaults.source_sha256.clone(),
            api_format: ApiFormat::OpenaiCompatible,
            api_base: "https://models.example:443/v1".into(),
            benchmark_provider_identity: Some("provider-route".into()),
            upstream_provider_identity: "test-provider".into(),
            upstream_provider_route: Some("provider/route".into()),
            generator_chain: vec!["provider/generator".into(), "provider/fallback".into()],
            consensus: 1,
            scorer_chain: vec!["provider/scorer".into(), "provider/scorer-fallback".into()],
            model_price_bounds: vec![
                ModelPriceBound {
                    model: "provider/fallback".into(),
                    input_micros_per_million_tokens: 1_000_000,
                    output_micros_per_million_tokens: 2_000_000,
                },
                ModelPriceBound {
                    model: "provider/generator".into(),
                    input_micros_per_million_tokens: 1_000_000,
                    output_micros_per_million_tokens: 2_000_000,
                },
                ModelPriceBound {
                    model: "provider/scorer".into(),
                    input_micros_per_million_tokens: 1_000_000,
                    output_micros_per_million_tokens: 2_000_000,
                },
                ModelPriceBound {
                    model: "provider/scorer-fallback".into(),
                    input_micros_per_million_tokens: 1_000_000,
                    output_micros_per_million_tokens: 2_000_000,
                },
            ],
            review_contract_sha256: "b".repeat(64),
            fixture_set_sha256: "c".repeat(64),
            evaluator_contract_sha256: "d".repeat(64),
            evaluator_runtime_identity: "bun@1.3.14".into(),
            evaluator_evidence_sha256: "f".repeat(64),
            report_sha256: "e".repeat(64),
            repeated_runs: 3,
        };
        let issued = 1_800_000_000;
        let manifest = QualificationManifest {
            version: 1,
            qualification_source_sha: Some("9".repeat(40)),
            qualification_issued_at_unix_seconds: Some(issued),
            qualification_expires_at_unix_seconds: Some(issued + QUALIFICATION_MAX_AGE_SECONDS),
            qualification_max_age_days: Some(QUALIFICATION_MAX_AGE_DAYS),
            model_defaults_sha256: defaults.source_sha256.clone(),
            profiles: vec![profile.clone()],
        };

        assert_eq!(admitted_profile_for(&defaults, &manifest), Some(profile));
        let metadata =
            serde_json::to_value(qualification_metadata_for(&defaults, &manifest)).unwrap();
        assert_eq!(metadata["qualificationIssuedAtUnixSeconds"], issued);
        assert_eq!(
            metadata["qualificationExpiresAtUnixSeconds"],
            issued + QUALIFICATION_MAX_AGE_SECONDS
        );
        assert_eq!(
            metadata["qualificationMaxAgeDays"],
            QUALIFICATION_MAX_AGE_DAYS
        );
        assert!(metadata["admittedProfile"].is_object());

        for tamper in ["generator", "consensus", "scorer", "apiBase", "apiFormat"] {
            let mut altered = defaults.clone();
            match tamper {
                "generator" => altered.default_model = "provider/other".into(),
                "consensus" => altered.consensus = 2,
                "scorer" => altered.scorer_model = "provider/other-scorer".into(),
                "apiBase" => altered.api_base = "https://other.example/v1".into(),
                "apiFormat" => altered.api_format = ApiFormat::Anthropic,
                _ => unreachable!(),
            }
            assert_eq!(admitted_profile_for(&altered, &manifest), None, "{tamper}");
        }

        let empty = QualificationManifest {
            profiles: Vec::new(),
            qualification_source_sha: None,
            qualification_issued_at_unix_seconds: None,
            qualification_expires_at_unix_seconds: None,
            qualification_max_age_days: None,
            ..manifest
        };
        assert_eq!(admitted_profile_for(&defaults, &empty), None);
        let metadata = serde_json::to_value(qualification_metadata_for(&defaults, &empty)).unwrap();
        assert_eq!(
            metadata["qualificationIssuedAtUnixSeconds"],
            serde_json::Value::Null
        );
        assert_eq!(
            metadata["qualificationExpiresAtUnixSeconds"],
            serde_json::Value::Null
        );
        assert_eq!(metadata["qualificationMaxAgeDays"], serde_json::Value::Null);
    }

    #[test]
    fn native_anthropic_has_no_implicit_scorer_and_honors_explicit_byok_models() {
        let _lock = env_lock().lock().unwrap();
        let _local_environment = LocalModelConfigEnv::clear();
        let mut config = Config {
            api_format: ApiFormat::Anthropic,
            ..Config::default()
        };
        assert!(!config.scorer_enabled());
        assert!(config.scorer_chain().is_empty());

        let explicit_provider_model: FileConfig =
            yaml_serde::from_str("model:\n  scorer: z-ai/glm-5.2\n").unwrap();
        config.apply_file(explicit_provider_model).unwrap();
        assert_eq!(config.scorer_chain(), vec!["z-ai/glm-5.2"]);

        let file: FileConfig =
            yaml_serde::from_str("model:\n  scorer: claude-haiku-4-5\n").unwrap();
        config.apply_file(file).unwrap();
        assert!(config.scorer_enabled());
        assert_eq!(config.scorer_chain(), vec!["claude-haiku-4-5"]);
    }

    #[test]
    fn hosted_candidate_matches_the_qualification_profile() {
        let defaults = model_defaults();
        assert_eq!(defaults.default_model, "openai/gpt-6-luna");
        assert!(defaults.cascade.is_empty());
        assert!(defaults.scorer_enabled);
        assert_eq!(defaults.scorer_model, "openai/gpt-6-luna");
        assert_eq!(defaults.scorer_reasoning_effort, ReasoningEffort::Low);
        assert!(defaults.scorer_fallback.is_empty());
        assert_eq!(
            defaults.scorer_qualification_candidates,
            vec!["openai/gpt-6-luna"]
        );
    }

    #[test]
    fn provisional_hosted_roster_is_exact_and_price_bounded() {
        let profile = provisional_hosted_profile();
        let config = Config {
            model: profile.generator_chain[0].clone(),
            cascade: profile.generator_chain[1..].to_vec(),
            scorer: profile.scorer_chain[0].clone(),
            scorer_fallback: String::new(),
            scorer_enabled: true,
            api_base: profile.api_base.clone(),
            api_format: profile.api_format,
            consensus: profile.consensus,
            ..Config::default()
        };

        config.require_model_for(true, true).unwrap();
        assert_eq!(
            provisional_hosted_profile_for_config(&config),
            Some(profile.clone())
        );
        assert_eq!(profile.upstream_provider_identity, "Azure");
        let calibration: serde_json::Value =
            serde_json::from_str(include_str!("../bench/baseline-us.json")).unwrap();
        assert_eq!(
            calibration["profiles"]["openai/gpt-5.6-luna"]["populated"],
            true
        );
        assert_eq!(
            calibration["profiles"]["openai/gpt-5.6-luna"]["upstreamProviderIdentity"],
            "Azure"
        );
        assert_eq!(
            calibration["profiles"]["openai/gpt-5.6-luna"]["calibration"]["reportCount"],
            10
        );
        let calibration_source =
            calibration["profiles"]["openai/gpt-5.6-luna"]["calibration"]["sourceSha"]
                .as_str()
                .unwrap();
        assert!(matches!(calibration_source.len(), 40 | 64));
        assert!(
            calibration_source
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        assert_eq!(profile.upstream_provider_route, "azure/eu");
        assert_eq!(profile.generator_chain, vec!["openai/gpt-6-luna"]);
        assert_eq!(profile.scorer_chain, vec!["openai/gpt-6-luna"]);
        assert_eq!(
            profile.provider_generation_models,
            std::collections::BTreeMap::from([(
                "openai/gpt-6-luna".to_string(),
                "openai/gpt-6-luna-20260922".to_string(),
            )])
        );
        let drifted = Config {
            reasoning_effort: ReasoningEffort::High,
            ..config.clone()
        };
        assert!(provisional_hosted_profile_for_config(&drifted).is_none());
        assert!(drifted.require_model_for(true, true).is_err());
        assert_eq!(
            profile.model_price_bounds,
            vec![ModelPriceBound {
                model: "openai/gpt-6-luna".to_string(),
                input_micros_per_million_tokens: 220_000,
                output_micros_per_million_tokens: 1_320_000,
            }]
        );

        for altered in [
            Config {
                model: "other/model".into(),
                ..Config::default()
            },
            Config {
                scorer: "other/scorer".into(),
                ..Config::default()
            },
            Config {
                api_base: "https://example.invalid/v1".into(),
                ..Config::default()
            },
            Config {
                consensus: 2,
                ..Config::default()
            },
        ] {
            assert!(provisional_hosted_profile_for_config(&altered).is_none());
            assert!(altered.require_model_for(true, true).is_err());
        }
    }

    #[test]
    fn us_calibration_profile_has_its_own_provider_route() {
        let calibration_profile =
            parse_provisional_hosted_profile(include_str!("../provisional-models-us.json"))
                .unwrap();
        let embedded_profile = provisional_hosted_profile();

        assert_eq!(calibration_profile.upstream_provider_identity, "Azure");
        assert_eq!(calibration_profile.upstream_provider_route, "azure/us");
        assert_eq!(embedded_profile.upstream_provider_route, "azure/eu");
    }

    #[test]
    fn benchmark_screening_projects_an_exact_profile_when_scoring_is_disabled() {
        let profile = provisional_hosted_profile();
        let disabled = Config {
            model: profile.generator_chain[0].clone(),
            cascade: profile.generator_chain[1..].to_vec(),
            scorer_enabled: false,
            api_base: profile.api_base.clone(),
            api_format: profile.api_format,
            consensus: profile.consensus,
            ..Config::default()
        };
        assert!(benchmark_screening_profile_matches_config(profile, &disabled).unwrap());

        let wrong_generator = Config {
            model: "other/generator".into(),
            ..disabled.clone()
        };
        assert!(!benchmark_screening_profile_matches_config(profile, &wrong_generator).unwrap());

        let wrong_active_scorer = Config {
            scorer: "other/scorer".into(),
            scorer_enabled: true,
            ..disabled
        };
        assert!(
            !benchmark_screening_profile_matches_config(profile, &wrong_active_scorer).unwrap()
        );
    }

    #[test]
    fn provisional_hosted_profile_allows_one_model_in_generator_and_scorer_roles() {
        let profile = parse_provisional_hosted_profile(
            r#"{
                "benchmarkProviderIdentity": "openrouter:managed-routing",
                "upstreamProviderIdentity": "Azure",
                "upstreamProviderRoute": "azure/eu",
                "apiBase": "https://openrouter.ai:443/api/v1",
                "apiFormat": "openai-compatible",
                "generatorChain": ["provider/shared"],
                "consensus": 1,
                "scorerChain": ["provider/shared"],
                "providerGenerationModels": {"provider/shared": "provider/shared-20260801"},
                "modelPriceBounds": [{
                    "model": "provider/shared",
                    "inputMicrosPerMillionTokens": 1,
                    "outputMicrosPerMillionTokens": 1
                }]
            }"#,
        )
        .unwrap();
        assert_eq!(profile.generator_chain, vec!["provider/shared"]);
        assert_eq!(profile.scorer_chain, vec!["provider/shared"]);
        assert_eq!(profile.model_price_bounds.len(), 1);
    }

    #[test]
    fn provisional_hosted_profile_rejects_duplicate_models_within_a_chain() {
        let valid = serde_json::json!({
            "benchmarkProviderIdentity": "openrouter:managed-routing",
            "upstreamProviderIdentity": "Azure",
            "upstreamProviderRoute": "azure/eu",
            "apiBase": "https://openrouter.ai:443/api/v1",
            "apiFormat": "openai-compatible",
            "generatorChain": ["provider/generator"],
            "consensus": 1,
            "scorerChain": ["provider/scorer"],
            "providerGenerationModels": {
                "provider/generator": "provider/generator-20260801",
                "provider/scorer": "provider/scorer-20260801"
            },
            "modelPriceBounds": [
                {"model": "provider/generator", "inputMicrosPerMillionTokens": 1, "outputMicrosPerMillionTokens": 1},
                {"model": "provider/scorer", "inputMicrosPerMillionTokens": 1, "outputMicrosPerMillionTokens": 1}
            ]
        });
        for (field, expected) in [
            ("generatorChain", "generator chain must not repeat models"),
            ("scorerChain", "scorer chain must not repeat models"),
        ] {
            let mut duplicate = valid.clone();
            duplicate[field] = if field == "generatorChain" {
                serde_json::json!(["provider/generator", "provider/generator"])
            } else {
                serde_json::json!(["provider/scorer", "provider/scorer"])
            };
            assert!(
                parse_provisional_hosted_profile(&duplicate.to_string())
                    .unwrap_err()
                    .to_string()
                    .contains(expected)
            );
        }
    }

    #[test]
    fn provisional_hosted_profile_requires_pinned_provider_generation_models() {
        let mut profile: serde_json::Value = serde_json::from_str(PROVISIONAL_MODELS_JSON).unwrap();
        profile["providerGenerationModels"] = serde_json::json!({});
        assert!(
            parse_provisional_hosted_profile(&profile.to_string())
                .unwrap_err()
                .to_string()
                .contains("provider generation identities must exactly cover")
        );
    }

    #[test]
    fn provisional_hosted_profile_rejects_logical_provider_generation_aliases() {
        let mut profile: serde_json::Value = serde_json::from_str(PROVISIONAL_MODELS_JSON).unwrap();
        profile["providerGenerationModels"] = serde_json::json!({
            "openai/gpt-6-luna": "openai/gpt-6-luna"
        });
        assert!(
            parse_provisional_hosted_profile(&profile.to_string())
                .unwrap_err()
                .to_string()
                .contains("generation identities must be distinct from logical model IDs")
        );
    }

    #[test]
    fn provisional_hosted_roster_cannot_override_formal_admission() {
        assert!(provisional_hosted_roster_allowed(true, true));
        assert!(!provisional_hosted_roster_allowed(true, false));
        assert!(!provisional_hosted_roster_allowed(false, true));
    }

    #[test]
    fn anthropic_api_format_parses_from_postil_config() {
        let f: FileConfig = yaml_serde::from_str("model:\n  apiFormat: anthropic\n").unwrap();
        let mut config = Config::default();
        config.apply_file(f).unwrap();
        assert_eq!(config.api_format, ApiFormat::Anthropic);
    }

    #[test]
    fn openai_compatible_is_the_default_api_format() {
        assert_eq!(Config::default().api_format, ApiFormat::OpenaiCompatible);
    }

    #[test]
    fn guardrails_file_is_loaded() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".postil")).unwrap();
        write(
            dir.path(),
            ".postil/guardrails.md",
            "# Rules\n- No raw SQL in handlers.\n",
        );
        let c = Config::load(dir.path(), None).unwrap();
        assert!(c.guardrails.as_deref().unwrap().contains("No raw SQL"));
    }

    #[test]
    fn gate_on_error_parses() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), ".postil.yaml", "gate:\n  onError: advisory\n");
        let c = Config::load(dir.path(), None).unwrap();
        assert_eq!(c.gate_on_error, OnError::Advisory);
    }

    #[test]
    fn gate_level_semantics() {
        let g = GateLevel::parse("warn").unwrap();
        assert!(g.fails(Severity::Warn));
        assert!(g.fails(Severity::Error));
        assert!(!g.fails(Severity::Info));
        assert!(!GateLevel::parse("never").unwrap().fails(Severity::Error));
    }

    #[test]
    fn content_policy_on_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let c = Config::load(dir.path(), None).unwrap();
        assert_eq!(c.content_policy.as_deref(), Some(BUILTIN_CONTENT_POLICY));
        assert!(!c.content_policy_disabled);
    }

    #[test]
    fn content_policy_enabled_by_config_gets_the_builtin_baseline() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            ".postil.yaml",
            "contentPolicy:\n  enabled: true\n",
        );
        let c = Config::load(dir.path(), None).unwrap();
        assert!(c.content_policy.as_deref().unwrap().contains("Fabricated"));
    }

    #[test]
    fn builtin_content_policy_severity_profile_matches_default_gate() {
        assert_eq!(BUILTIN_CONTENT_POLICY.matches("report at error").count(), 2);
        assert_eq!(BUILTIN_CONTENT_POLICY.matches("report at warn").count(), 2);
        assert_eq!(BUILTIN_CONTENT_POLICY.matches("report at info").count(), 2);

        let c = Config::default();
        assert!(c.gate_fail_on.fails(Severity::Error));
        assert!(!c.gate_fail_on.fails(Severity::Warn));
        assert!(!c.gate_fail_on.fails(Severity::Info));
    }

    #[test]
    fn content_policy_file_is_appended_after_the_builtin_baseline() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".postil")).unwrap();
        write(
            dir.path(),
            ".postil/content-policy.md",
            "Never mention unreleased pricing.",
        );
        let c = Config::load(dir.path(), None).unwrap();
        let policy = c.content_policy.as_deref().unwrap();
        assert!(policy.starts_with(BUILTIN_CONTENT_POLICY));
        assert!(
            policy.contains("--- REPO-SPECIFIC ADDITIONS ---\nNever mention unreleased pricing.")
        );
    }

    #[test]
    fn config_api_base_is_ignored_by_default() {
        // Repo-controlled model.apiBase must not redirect the inference
        // credential unless explicitly opted in. Driven through the inner
        // helper so the test is deterministic and touches no process env.
        let f: FileConfig =
            yaml_serde::from_str("model:\n  apiBase: https://untrusted.example/v1\n").unwrap();
        let mut c = Config::default();
        c.apply_file_inner(f, false, false).unwrap();
        assert_eq!(c.api_base, DEFAULT_API_BASE);
    }

    #[test]
    fn config_api_base_honored_when_opted_in() {
        let f: FileConfig =
            yaml_serde::from_str("model:\n  apiBase: https://trusted.local/v1\n").unwrap();
        let mut c = Config::default();
        c.apply_file_inner(f, true, false).unwrap();
        assert_eq!(c.api_base, "https://trusted.local/v1");
    }

    #[test]
    fn content_policy_explicit_false_wins_over_file_presence() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".postil")).unwrap();
        write(dir.path(), ".postil/content-policy.md", "Some repo rule.");
        write(
            dir.path(),
            ".postil.yaml",
            "contentPolicy:\n  enabled: false\n",
        );
        let c = Config::load(dir.path(), None).unwrap();
        assert!(c.content_policy.is_none());
        assert!(c.content_policy_disabled);
    }

    #[test]
    fn content_policy_explicit_false_disables_the_default_baseline() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            ".postil.yaml",
            "contentPolicy:\n  enabled: false\n",
        );
        let c = Config::load(dir.path(), None).unwrap();
        assert!(c.content_policy.is_none());
        assert!(c.content_policy_disabled);
    }
}
