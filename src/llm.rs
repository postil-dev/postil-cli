//! OpenAI-compatible and native Anthropic chat client with model cascade, one JSON-repair retry,
//! optional multi-model consensus, and fail-closed semantics.
//!
//! OpenAI-compatible endpoints use `POST {base}/chat/completions` by default.
//! Native Anthropic endpoints use `POST {base}/messages` when explicitly selected.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, ensure};
use hickory_resolver::Resolver;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use time::Date;

use crate::adjudication::{
    ADJUDICATION_CORRECTION_SUFFIX, AdjudicationResult, MAX_ADJUDICATION_OUTPUT_TOKENS,
};
use crate::api_key;

macro_rules! eprintln {
    ($($argument:tt)*) => { crate::progress::telemetry(format_args!($($argument)*)) };
}
use crate::config::{
    ApiFormat, Config, HOSTED_ADMISSION_PROJECTION_CAP_MICROS, HOSTED_OPERATION_COST_CAP_MICROS,
    ModelPriceBound, ReasoningEffort,
};
use crate::envelope::{
    Finding, Kind, ModelIncident, ModelIncidentCategory, ModelIncidentPhase, ModelIncidentRecovery,
    ModelUsage, ModelUsageCostSource, ModelUsagePhase, ModelUsageRole, ProviderCost,
    ReviewAdmission, Usage,
};
use crate::prompt::{
    SCORER_REASON_JSON_PATTERN, SCORER_REASON_MAX_BYTES, SCORER_REASON_PROMPT_MAX_BYTES,
    SCORER_REASON_SCHEMA_MAX_CHARS,
};

#[derive(Debug, Clone)]
pub struct ModelReview {
    pub summary: String,
    pub findings: Vec<Finding>,
    pub model_used: String,
    pub usage: Usage,
    pub model_usage: Vec<ModelUsage>,
    pub model_incidents: Vec<ModelIncident>,
    pub usage_accounting_complete: bool,
}

#[derive(Debug, Clone)]
pub struct FindingScore {
    pub index: usize,
    pub confidence: f64,
    pub kind: Kind,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct ScorerReview {
    pub scores: Vec<FindingScore>,
    pub model_used: String,
    pub usage: Usage,
    pub model_usage: Vec<ModelUsage>,
    pub model_incidents: Vec<ModelIncident>,
    pub usage_accounting_complete: bool,
}

const ADJUDICATION_METRICS_PREFIX: &str = "postil: adjudication-metrics ";
const ADJUDICATION_METRICS_MAX_BYTES: usize = 2048;
const ADJUDICATION_METRICS_ALPHABET: &[u8; 16] = b"!#$%&()*+,-./:;<";

fn encode_adjudication_metrics(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 15])
        .map(|nibble| char::from(ADJUDICATION_METRICS_ALPHABET[usize::from(nibble)]))
        .collect()
}

fn encode_adjudication_nonce(nonce: &str) -> String {
    nonce
        .bytes()
        .map(|byte| {
            let nibble = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                _ => return '?',
            };
            char::from(ADJUDICATION_METRICS_ALPHABET[usize::from(nibble)])
        })
        .collect()
}

fn adjudication_timing(
    start: Instant,
    deadline: Instant,
    first: Instant,
    end: Instant,
) -> [u128; 4] {
    [
        end.saturating_duration_since(start).as_millis(),
        deadline.saturating_duration_since(start).as_millis(),
        first.saturating_duration_since(start).as_millis(),
        deadline.saturating_duration_since(first).as_millis(),
    ]
}

fn adjudication_metrics_nonce(value: Option<String>) -> Option<String> {
    value.filter(|nonce| {
        nonce.len() == 32
            && nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn write_adjudication_metrics(
    writer: &mut impl std::io::Write,
    nonce: &str,
    record: &serde_json::Value,
) {
    let Ok(payload) = serde_json::to_string(record) else {
        return;
    };
    // Punctuation encoding keeps even short-written telemetry out of retry
    // signatures. The closing challenge authenticates complete records.
    let nonce = encode_adjudication_nonce(nonce);
    let payload = encode_adjudication_metrics(payload.as_bytes());
    let header = encode_adjudication_metrics(ADJUDICATION_METRICS_PREFIX.as_bytes());
    let end = encode_adjudication_metrics(b"end");
    let frame = format!("\u{1e}{header}{nonce} {payload} {nonce} {end}\n");
    if frame.len() <= ADJUDICATION_METRICS_MAX_BYTES {
        let _ = writer.write(frame.as_bytes());
    }
}

fn emit_adjudication_metrics(record: serde_json::Value) {
    if let Some(nonce) =
        adjudication_metrics_nonce(std::env::var("POSTIL_BENCH_ADJUDICATION_NONCE").ok())
    {
        write_adjudication_metrics(&mut std::io::stderr().lock(), &nonce, &record);
    }
}

pub(crate) fn adjudication_not_required() {
    emit_adjudication_metrics(json!({
        "version": 1, "phase": "adjudication", "outcome": "notRequired",
        "callsStarted": 0, "correctionKind": null, "phaseElapsedMs": null,
        "initialBudgetMs": null, "firstCallElapsedMs": null, "firstCallRemainingMs": null,
        "promptTokens": null, "completionTokens": null, "costProviderDecimal": null,
        "usageAccountingComplete": null, "incidents": [],
    }));
}

#[derive(Debug, Clone)]
pub(crate) struct AdjudicationReview {
    pub(crate) application: crate::adjudication::AdjudicationApplication,
    pub(crate) usage: Usage,
    pub(crate) model_usage: Vec<ModelUsage>,
    pub(crate) model_incidents: Vec<ModelIncident>,
    pub(crate) usage_accounting_complete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UncertaintyResolution {
    Confirmed,
    Refuted,
    Unresolved,
}

#[derive(Debug, Clone)]
pub struct UncertaintyResolutionReview {
    pub resolution: UncertaintyResolution,
    pub revised_body: String,
    pub evidence: String,
    pub model_used: String,
    pub usage: Usage,
    pub model_usage: Vec<ModelUsage>,
    pub model_incidents: Vec<ModelIncident>,
    pub usage_accounting_complete: bool,
}

#[derive(Debug, Clone)]
pub struct FindingCompressionReview {
    pub body: String,
    pub model_used: String,
    pub usage: Usage,
    pub model_usage: Vec<ModelUsage>,
    pub model_incidents: Vec<ModelIncident>,
    pub usage_accounting_complete: bool,
}

#[cfg(feature = "qualification-candidate")]
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AtomicAttributionReview {
    pub same_defect: bool,
    pub reason: String,
    pub model_used: String,
    pub provider_used: String,
    pub response_identities: Vec<AtomicAttributionResponseIdentity>,
    pub raw_responses: Vec<String>,
    pub model_usage: Vec<ModelUsage>,
    pub usage_accounting_complete: bool,
}

#[cfg(feature = "qualification-candidate")]
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AtomicAttributionResponseIdentity {
    pub model: String,
    pub provider: String,
}

#[cfg(feature = "qualification-candidate")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawAtomicAttribution {
    same_defect: bool,
    reason: String,
}

#[derive(Debug)]
pub struct ModelError {
    error: anyhow::Error,
    // Boxed to keep the whole error within clippy's `result_large_err` bound:
    // `Usage` carries provider cost decimals and dominates the struct size,
    // and this error is the `Err` variant of most provider-facing results.
    usage: Box<Usage>,
    model_usage: Vec<ModelUsage>,
    model_incidents: Vec<ModelIncident>,
    usage_accounting_complete: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum AtomicAttributionIdentityFailure {
    Missing,
    Mismatch,
}

impl std::fmt::Display for AtomicAttributionIdentityFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => formatter.write_str("atomic attribution response identity is missing"),
            Self::Mismatch => {
                formatter.write_str("atomic attribution response identity does not match")
            }
        }
    }
}

impl std::error::Error for AtomicAttributionIdentityFailure {}

#[cfg(feature = "qualification-candidate")]
#[derive(Debug)]
struct AtomicAttributionInvalidOutput;

#[cfg(feature = "qualification-candidate")]
impl std::fmt::Display for AtomicAttributionInvalidOutput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("atomic attribution output is invalid after schema repair")
    }
}

#[cfg(feature = "qualification-candidate")]
impl std::error::Error for AtomicAttributionInvalidOutput {}

#[cfg(feature = "qualification-candidate")]
#[derive(Debug)]
struct AtomicAttributionRequestTooLarge;

#[cfg(feature = "qualification-candidate")]
impl std::fmt::Display for AtomicAttributionRequestTooLarge {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("atomic attribution provider request is too large")
    }
}

#[cfg(feature = "qualification-candidate")]
impl std::error::Error for AtomicAttributionRequestTooLarge {}

#[derive(Debug)]
struct ProviderHttpFailure(reqwest::StatusCode);

#[derive(Debug)]
struct ProviderAdmissionFailure;

impl std::fmt::Display for ProviderAdmissionFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("model request has no residual admitted capacity")
    }
}

impl std::error::Error for ProviderAdmissionFailure {}

impl std::fmt::Display for ProviderHttpFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "model endpoint returned {}", self.0)
    }
}

impl std::error::Error for ProviderHttpFailure {}

impl ModelError {
    fn new(error: anyhow::Error, usage: Usage, usage_accounting_complete: bool) -> Self {
        Self {
            error,
            usage: Box::new(usage),
            model_usage: Vec::new(),
            model_incidents: Vec::new(),
            usage_accounting_complete,
        }
    }

    pub fn usage(&self) -> Usage {
        *self.usage
    }

    pub fn model_usage(&self) -> &[ModelUsage] {
        &self.model_usage
    }

    pub fn usage_accounting_complete(&self) -> bool {
        self.usage_accounting_complete
    }

    pub fn model_incidents(&self) -> &[ModelIncident] {
        &self.model_incidents
    }

    fn incident(&self, phase: ModelIncidentPhase) -> ModelIncident {
        let category = if self.is_deadline_exceeded() {
            ModelIncidentCategory::Deadline
        } else if self.is_timeout() {
            ModelIncidentCategory::Timeout
        } else if self.is_provider() {
            ModelIncidentCategory::ProviderError
        } else {
            ModelIncidentCategory::InvalidOutput
        };
        ModelIncident {
            phase,
            category,
            recovered: false,
            recovery: None,
        }
    }

    pub fn is_provider(&self) -> bool {
        self.error.downcast_ref::<ProviderError>().is_some()
            || self
                .error
                .chain()
                .any(|cause| cause.downcast_ref::<ProviderHttpFailure>().is_some())
    }

    fn is_timeout(&self) -> bool {
        self.error.chain().any(|cause| {
            cause
                .downcast_ref::<reqwest::Error>()
                .is_some_and(reqwest::Error::is_timeout)
                || cause.downcast_ref::<RequestTimedOut>().is_some()
                || cause.downcast_ref::<DeadlineExceeded>().is_some()
                || cause
                    .downcast_ref::<ProviderHttpFailure>()
                    .is_some_and(|failure| timeout_status(failure.0.as_u16()))
        })
    }

    fn is_deadline_exceeded(&self) -> bool {
        self.error.downcast_ref::<DeadlineExceeded>().is_some()
    }

    #[cfg(feature = "qualification-candidate")]
    pub(crate) fn atomic_attribution_terminal_diagnostic(
        &self,
    ) -> crate::attribution::AttributionTerminalDiagnostic {
        use crate::attribution::{
            AttributionTerminalCategory as Category, AttributionTerminalDiagnostic,
        };

        let category = if let Some(status) = self.error.downcast_ref::<ProviderHttpFailure>() {
            Category::ProviderHttp {
                status: status.0.as_u16(),
            }
        } else if self
            .error
            .downcast_ref::<AtomicAttributionRequestTooLarge>()
            .is_some()
        {
            Category::ProviderRequestTooLarge
        } else if let Some(identity) = self
            .error
            .downcast_ref::<AtomicAttributionIdentityFailure>()
        {
            match identity {
                AtomicAttributionIdentityFailure::Missing => Category::ResponseIdentityMissing,
                AtomicAttributionIdentityFailure::Mismatch => Category::ResponseIdentityMismatch,
            }
        } else if self
            .error
            .downcast_ref::<AtomicAttributionInvalidOutput>()
            .is_some()
        {
            Category::OutputInvalidAfterSchemaRepair
        } else if self.error.chain().any(|cause| {
            cause
                .downcast_ref::<ModelContentFailure>()
                .and_then(ModelContentFailure::nonterminal_reason)
                .is_some_and(|reason| reason == "length")
        }) {
            Category::OutputNonterminalLength
        } else if self.is_deadline_exceeded() {
            Category::ProviderDeadline
        } else if self.is_timeout() {
            Category::ProviderTimeout
        } else if self.error.chain().any(|cause| {
            cause
                .downcast_ref::<reqwest::Error>()
                .is_some_and(reqwest::Error::is_connect)
        }) {
            Category::ProviderTransport
        } else if self.error.downcast_ref::<ModelContentFailure>().is_some() {
            Category::InvalidOutput
        } else {
            Category::ProviderUnclassified
        };
        let identity = self
            .error
            .downcast_ref::<AtomicAttributionIdentityFailure>();
        let terminal_usage = self.model_usage.last();
        AttributionTerminalDiagnostic {
            version: 1,
            category,
            phase: crate::attribution::AttributionTerminalPhase::Attribution,
            provider_attempt_count: Some(self.model_usage.len()),
            identity_present: identity
                .map(|failure| matches!(failure, AtomicAttributionIdentityFailure::Mismatch)),
            identity_matched: identity.and_then(|failure| match failure {
                AtomicAttributionIdentityFailure::Missing => None,
                AtomicAttributionIdentityFailure::Mismatch => Some(false),
            }),
            usage_present: terminal_usage.map(|usage| {
                usage.prompt_tokens > 0
                    || usage.completion_tokens > 0
                    || usage.cost_provider_decimal.is_some()
            }),
            usage_accounting_complete: terminal_usage.map(|usage| usage.accounting_complete),
        }
    }
}

impl std::fmt::Display for ModelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if f.alternate() {
            write!(f, "{:#}", self.error)
        } else {
            write!(f, "{}", self.error)
        }
    }
}

impl std::error::Error for ModelError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error.as_ref())
    }
}

pub(crate) fn add_usage(total: &mut Usage, usage: Usage) {
    if usage.prompt_tokens == 0
        && usage.completion_tokens == 0
        && usage.cost_micros.is_none()
        && usage.provider_cost.is_none()
    {
        return;
    }
    let total_was_empty =
        total.prompt_tokens == 0 && total.completion_tokens == 0 && total.provider_cost.is_none();
    total.prompt_tokens = total.prompt_tokens.saturating_add(usage.prompt_tokens);
    total.completion_tokens = total
        .completion_tokens
        .saturating_add(usage.completion_tokens);
    total.cost_micros = match (total.cost_micros, usage.cost_micros) {
        (Some(left), Some(right)) => left.checked_add(right),
        (None, Some(value)) if total_was_empty => Some(value),
        (None, Some(_)) | (Some(_), None) => None,
        (None, None) => None,
    };
    total.provider_cost = match (total.provider_cost, usage.provider_cost) {
        (Some(left), Some(right)) => left.checked_add(right),
        (None, Some(value)) if total_was_empty => Some(value),
        (None, Some(_)) | (Some(_), None) => None,
        (None, None) => None,
    };
}

fn add_response_usage(
    usage: &mut Usage,
    prompt_tokens: u64,
    completion_tokens: u64,
    cost: Option<ProviderCost>,
) {
    add_usage(
        usage,
        Usage {
            prompt_tokens,
            completion_tokens,
            cost_micros: cost.and_then(ProviderCost::micros_rounded),
            provider_cost: cost,
        },
    );
}

fn elapsed_text(elapsed: Duration) -> String {
    if elapsed < Duration::from_secs(1) {
        format!("{}ms", elapsed.as_millis())
    } else {
        format!("{:.1}s", elapsed.as_secs_f64())
    }
}

fn log_text(value: &str) -> String {
    let mut sanitized = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_control() {
            sanitized.extend(character.escape_default());
        } else {
            sanitized.push(character);
        }
    }
    sanitized
}

fn safe_model_error_category(error: &ModelError) -> &'static str {
    if error.is_deadline_exceeded() {
        "deadline"
    } else if error.is_timeout() {
        "timeout"
    } else if error.is_provider() {
        "provider"
    } else {
        "invalid-output"
    }
}

/// Raw shape we ask the model for. Findings are validated leniently here and
/// strictly (grounding, ranges) by the caller.
#[derive(Debug, Deserialize)]
struct RawReview {
    #[serde(default)]
    summary: String,
    #[serde(default)]
    findings: Vec<RawFinding>,
}

/// Caller-owned semantic validation keeps the detailed correction prompt
/// separate from the bounded diagnostic that can reach logs and run reports.
/// The safe detail must contain categories and counts only, never model prose,
/// repository paths, line text, or copied evidence.
#[derive(Debug, Clone)]
pub(crate) struct ReviewValidationFailure {
    repair_detail: String,
    safe_detail: String,
}

impl ReviewValidationFailure {
    pub(crate) fn new(repair_detail: String, safe_detail: String) -> Self {
        Self {
            repair_detail,
            safe_detail,
        }
    }

    pub(crate) fn repair_detail(&self) -> &str {
        &self.repair_detail
    }

    pub(crate) fn safe_detail(&self) -> &str {
        &self.safe_detail
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawFinding {
    path: String,
    line: u32,
    #[serde(default)]
    end_line: Option<u32>,
    severity: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    repository_context: RawRepositoryContext,
    #[serde(default)]
    machine_claim: Option<crate::envelope::MachineClaim>,
    #[serde(default = "default_confidence")]
    confidence: f64,
    #[serde(default)]
    title: String,
    body: String,
    #[serde(default)]
    evidence: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRepositoryContext {
    #[serde(default)]
    claim: RawRepositoryClaimKind,
    #[serde(default)]
    resources: Vec<String>,
    #[serde(default)]
    values: Vec<String>,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    identifiers: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
enum RawRepositoryClaimKind {
    #[default]
    None,
    Absence,
    Mismatch,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScore {
    confidence: f64,
    kind: String,
    reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScores {
    scores: Vec<RawScore>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawUncertaintyResolution {
    resolution: RawUncertaintyDisposition,
    revised_body: String,
    evidence: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFindingCompression {
    body: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawUncertaintyDisposition {
    Confirmed,
    Refuted,
    Unresolved,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawBatchSelection {
    batch_ids: Vec<usize>,
}

pub struct BatchPlannerResult {
    pub batch_ids: Vec<usize>,
    pub usage: Usage,
    pub model_usage: Vec<ModelUsage>,
    pub model_incidents: Vec<ModelIncident>,
    pub usage_accounting_complete: bool,
    pub fallback_used: bool,
}

fn default_confidence() -> f64 {
    0.5
}

#[derive(Clone)]
pub struct LlmClient {
    http: Arc<Mutex<Option<reqwest::Client>>>,
    request_api_base: String,
    api_key: String,
    endpoint_auth: Option<EndpointAuth>,
    stored_login_authority: bool,
    request_decorations: RequestDecorations,
    request_timeout: Duration,
    timeout_retry_timeout: Duration,
    review_model_timeout: Option<Duration>,
    /// Seconds per model operation once preflight has priced the real schedule,
    /// or zero before it has. Shared, because every operation runs on a clone.
    review_model_slot_secs: Arc<AtomicU64>,
    review_model_deadline: Option<Instant>,
    review_deadline: Option<Instant>,
    scorer_deadline: Option<Instant>,
    total_deadline: Option<Instant>,
    admission: Arc<Mutex<ProviderAdmission>>,
    call_ordinal: Arc<AtomicU32>,
}

/// The complete, credential-free request contract. Batch admission uses this
/// same builder as provider contact so serialized sizing cannot drift from the
/// provider, privacy, routing, or pricing fields sent at runtime.
#[derive(Clone)]
struct RequestDecorations {
    api_base: String,
    api_format: ApiFormat,
    reasoning_effort: ReasoningEffort,
    scorer_reasoning_effort: ReasoningEffort,
    require_openrouter_privacy: bool,
    hosted_price_bounds: Option<Arc<HashMap<String, ModelPriceBound>>>,
    pinned_upstream_provider: Option<String>,
    pinned_upstream_provider_route: Option<String>,
}

#[derive(Debug, Default)]
struct ProviderAdmission {
    attempts: usize,
    input_bytes: usize,
    output_token_exposure: usize,
    token_exposure_upper_bound: usize,
    reported_token_spend: usize,
    reported_cost_micros: u64,
    projected_cost_exposure_micros: u64,
}

#[derive(Clone)]
struct EndpointAuth {
    name: HeaderName,
    value: HeaderValue,
}

#[derive(Debug, Clone, Copy)]
struct LlmTimeouts {
    request: Duration,
    total: Option<Duration>,
}

/// Retries per model on transient provider errors before the cascade moves on.
pub(crate) const TRANSIENT_RETRIES: u32 = 2;
/// Maximum total transient retries available to a budgeted review.
/// The fixed allowance uses the first two, leaving ten budget-funded retries
/// and at most thirteen attempts for one logical review call.
pub(crate) const MAX_BUDGETED_TRANSIENT_RETRIES: u32 = 12;
const MIN_BUDGETED_RETRY_WAIT: Duration = Duration::from_secs(1);
const MAX_SYNTHESIZED_RETRY_BACKOFF: Duration = Duration::from_secs(20);
const MAX_UNBOUNDED_RETRY_WAIT: Duration = Duration::from_secs(60);
/// The minimum time reserved for the request funded by a budgeted wait.
const RETRY_ATTEMPT_RESERVE: Duration = Duration::from_secs(15);
const EMPTY_RESPONSE_RETRIES: u32 = 1;
const EXHAUSTED_OUTPUT_RETRIES: u32 = 1;
const TIMEOUT_RETRY_CAP_SECS: u64 = 90;
const EMPTY_RESPONSE_RETRY_TIMEOUT_SECS: u64 = 30;
pub(crate) const REVIEW_MAX_OUTPUT_TOKENS: u32 = 16_000;
const EXHAUSTED_OUTPUT_RETRY_MAX_TOKENS: u32 = REVIEW_MAX_OUTPUT_TOKENS;
const GLM_REVIEW_MAX_OUTPUT_TOKENS: u32 = 32_000;
const MAX_REVIEW_RETRY_PREVIOUS_BYTES: usize = 16_384;
const MAX_REVIEW_RETRY_REASON_BYTES: usize = 16_384;

/// Unqualified models receive a bounded review budget. A larger bound belongs
/// in explicit admitted-model metadata after that model proves it needs one.
pub(crate) const REVIEW_MAX_TOKENS: u32 = 8_000;

pub(crate) fn review_max_output_tokens(model: &str) -> u32 {
    if model.trim().eq_ignore_ascii_case("z-ai/glm-5.2") {
        GLM_REVIEW_MAX_OUTPUT_TOKENS
    } else {
        REVIEW_MAX_OUTPUT_TOKENS
    }
}

fn initial_review_output_tokens(model: &str, requested: u32) -> u32 {
    if model.trim().eq_ignore_ascii_case("z-ai/glm-5.2") && matches!(requested, 4_000 | 8_000) {
        LlmPhase::Review.exhausted_output_retry_max_tokens(model, requested)
    } else {
        requested
    }
}

pub(crate) fn conservative_context_tokens(model: &str) -> usize {
    // Context authority is granted only to exact normalized model IDs.
    // Prefixes and substrings are configuration data, not an attestation.
    match model.trim().to_ascii_lowercase().as_str() {
        "z-ai/glm-5.2"
        | "google/gemini-3.8-flash"
        | "moonshotai/kimi-k2.7-code"
        | "openai/gpt-5-mini"
        | "openai/gpt-5.6-luna"
        | "openai/gpt-6-luna"
        | "mistralai/mistral-small-3.2-24b-instruct" => 128_000,
        // Unknown BYOK endpoints get a conservative floor rather than an
        // optimistic provider-specific assumption.
        _ => 32_000,
    }
}

pub(crate) struct ReviewPreflightPrompts<'a> {
    pub first_users: &'a [String],
    pub later_users: &'a [String],
    pub output_tokens: &'a [u32],
    pub scorer_system: &'a str,
    pub current_utc_date: Date,
}

pub(crate) struct ReviewPlanSchedule<'a> {
    pub planner: Option<(&'a str, usize)>,
    pub batch_concurrency: usize,
}
pub(crate) const MAX_REPORTED_TOKEN_SPEND: usize = 20_000_000;
const MAX_PROVIDER_INPUT_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_PROVIDER_REQUEST_BYTES: usize = 256 * 1024;
// Review admission includes the full thirteen-attempt transport path for each
// logical review call. Keep the output ceiling above the five-batch hosted
// plan while the aggregate token and cost caps remain authoritative.
pub(crate) const MAX_PROVIDER_OUTPUT_TOKEN_EXPOSURE: usize = 10_000_000;
// Admission prices every executable retry using serialized bytes as a safe
// upper bound on input tokens. That worst-case projection is distinct from
// the exact provider-reported usage cap: a bounded schedule can project above
// the latter without being able to exceed the independent input, output,
// attempt, or cost ceilings.
const MAX_PROVIDER_TOKEN_EXPOSURE: usize =
    MAX_PROVIDER_INPUT_BYTES + MAX_PROVIDER_OUTPUT_TOKEN_EXPOSURE;
// Hosted planning reserves one initial and one correction call for every
// selected model request plus the maximum enabled resolution and compression
// passes. The selected-batch limit is derived after all model fan-out is known.
const MAX_HOSTED_PLANNED_CALLS_BY_WATCHDOG: usize = 64;
const MAX_LOGICAL_CALLS_PER_REVIEW_MODEL: usize = 2;
const MAX_LOGICAL_CALLS_PER_SCORER_MODEL: usize = 2;
// One initial call and one shared syntax or semantic correction.
const MAX_LOGICAL_CALLS_PER_ADJUDICATION: usize = 2;
const MAX_LOGICAL_CALLS_PER_RESOLUTION_MODEL: usize = 2;
const MAX_LOGICAL_CALLS_PER_BREVITY_MODEL: usize = 1;
const MAX_TRANSPORT_ATTEMPTS_PER_CALL: usize = TRANSIENT_RETRIES as usize + 1;
const MAX_REVIEW_TRANSPORT_ATTEMPTS_PER_CALL: usize = MAX_BUDGETED_TRANSIENT_RETRIES as usize + 1;
pub(crate) const MAX_PROVIDER_ATTEMPTS: usize =
    MAX_HOSTED_PLANNED_CALLS_BY_WATCHDOG * MAX_REVIEW_TRANSPORT_ATTEMPTS_PER_CALL;
const _: () = assert!(
    MAX_HOSTED_PLANNED_CALLS_BY_WATCHDOG * MAX_REVIEW_TRANSPORT_ATTEMPTS_PER_CALL
        <= MAX_PROVIDER_ATTEMPTS
);
const MAX_MODEL_RESPONSE_BYTES: usize = 512 * 1024;
const SCORER_BASE_MAX_TOKENS: u32 = 256;
const SCORER_MAX_TOKENS_PER_FINDING: u32 = 144;
const SCORER_REPAIR_BYTES_PER_OUTPUT_TOKEN: usize = 4;
pub(crate) const SCORER_MAX_FINDINGS: usize = 20;
const REPAIR_ERROR_MAX_BYTES: usize = 1_024;
const PLANNER_MAX_TOKENS: u32 = 1024;
fn planned_review_models(cfg: &Config) -> Vec<String> {
    if cfg.consensus > 1 {
        cfg.model_chain().into_iter().take(cfg.consensus).collect()
    } else {
        cfg.model_chain()
    }
}

fn planned_scorer_models(cfg: &Config) -> Vec<String> {
    if cfg.scorer_enabled() {
        cfg.scorer_chain()
    } else {
        Vec::new()
    }
}

fn planned_postprocessing_calls(cfg: &Config) -> Result<usize> {
    let model_count = cfg.model_chain().len();
    let resolution_calls = if cfg.uncertainty_resolution {
        model_count
            .checked_mul(crate::resolve::MAX_FINDINGS)
            .and_then(|value| value.checked_mul(MAX_LOGICAL_CALLS_PER_RESOLUTION_MODEL))
            .context("planned uncertainty-resolution call count overflowed")?
    } else {
        0
    };
    let brevity_calls = if cfg.concise_findings {
        model_count
            .checked_mul(crate::brevity::MAX_COMPRESSIONS)
            .and_then(|value| value.checked_mul(MAX_LOGICAL_CALLS_PER_BREVITY_MODEL))
            .context("planned finding-compression call count overflowed")?
    } else {
        0
    };
    resolution_calls
        .checked_add(brevity_calls)
        .and_then(|value| value.checked_add(MAX_LOGICAL_CALLS_PER_ADJUDICATION))
        .context("planned postprocessing call count overflowed")
}

pub(crate) fn max_hosted_review_batches(cfg: &Config, planner: bool) -> Result<usize> {
    let review_model_count = planned_review_models(cfg).len();
    anyhow::ensure!(
        review_model_count > 0,
        "hosted review planning requires at least one review model"
    );
    let calls_per_batch = review_model_count
        .checked_mul(MAX_LOGICAL_CALLS_PER_REVIEW_MODEL)
        .context("planned per-batch call count overflowed")?;
    let scorer_calls = planned_scorer_models(cfg)
        .len()
        .checked_mul(MAX_LOGICAL_CALLS_PER_SCORER_MODEL)
        .context("planned scorer call count overflowed")?;
    let planner_calls = if planner { calls_per_batch } else { 0 };
    let postprocessing_calls = planned_postprocessing_calls(cfg)?;
    let fixed_calls = scorer_calls
        .checked_add(planner_calls)
        .and_then(|value| value.checked_add(postprocessing_calls))
        .context("planned fixed call count overflowed")?;
    let available_calls = MAX_HOSTED_PLANNED_CALLS_BY_WATCHDOG
        .checked_sub(fixed_calls)
        .context("fixed hosted calls exceed the watchdog plan")?;
    let call_capacity = available_calls / calls_per_batch;
    let concurrency = crate::review::large_diff_batch_concurrency(cfg);
    let sequential_models = if cfg.consensus > 1 {
        1
    } else {
        review_model_count
    };
    // Reserve one viable attempt per operation. Preflight divides the actual
    // phase budget across the selected waves; the request timeout is a ceiling,
    // not a minimum allocation that excludes otherwise affordable evidence.
    let wave_secs = RETRY_ATTEMPT_RESERVE
        .as_secs()
        .checked_mul(
            u64::try_from(sequential_models)
                .context("planned sequential review model count exceeds duration range")?,
        )
        .context("planned review wave duration overflowed")?;
    let execution_secs = crate::review::hosted_review_timeout_secs(cfg)
        .checked_sub(crate::review::HOSTED_REVIEW_SCHEDULING_RESERVE_SECS)
        .context("hosted review phase has no scheduling capacity")?;
    let planner_secs = if planner {
        crate::review::LARGE_DIFF_LLM_REQUEST_TIMEOUT_SECS
            .checked_mul(
                u64::try_from(review_model_count)
                    .context("planned planner model count exceeds duration range")?,
            )
            .context("planned planner duration overflowed")?
    } else {
        0
    };
    let review_secs = execution_secs
        .checked_sub(planner_secs)
        .context("hosted review planner consumes the review phase")?;
    let wave_capacity = usize::try_from(review_secs / wave_secs)
        .context("planned review wave count exceeds platform range")?;
    let deadline_capacity = wave_capacity
        .checked_mul(concurrency)
        .context("planned deadline batch capacity overflowed")?;
    let capacity = call_capacity.min(deadline_capacity);
    anyhow::ensure!(
        capacity > 0,
        "hosted watchdog plan has no capacity for a review batch"
    );
    Ok(capacity)
}
const ANTHROPIC_VERSION: &str = "2023-06-01";
pub(crate) const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 480;
const REQUEST_TIMEOUT_ENV: &str = "POSTIL_LLM_REQUEST_TIMEOUT_SECS";
const TOTAL_TIMEOUT_ENV: &str = "POSTIL_LLM_TOTAL_TIMEOUT_SECS";
const ENDPOINT_AUTH_HEADER_ENV: &str = "POSTIL_ENDPOINT_AUTH_HEADER";
const ENDPOINT_AUTH_VALUE_ENV: &str = "POSTIL_ENDPOINT_AUTH_VALUE";
const ALLOW_PRIVATE_API_BASE_ENV: &str = "POSTIL_ALLOW_PRIVATE_API_BASE";
static PROVIDER_RETRY_JITTER_SEQUENCE: AtomicU64 = AtomicU64::new(0);
const QUALIFICATION_CAPTURE_API_BASE_ENV: &str = "POSTIL_QUALIFICATION_CAPTURE_API_BASE";
const ALWAYS_MANAGED_HEADERS: &[&str] = &[
    "x-api-key",
    "anthropic-version",
    "content-type",
    "x-postil-review-route",
    "x-postil-review-call-phase",
];

#[cfg(test)]
fn hostile_json_text(bytes: usize) -> String {
    "\0".repeat(bytes)
}

fn planner_system_prompt(current_utc_date: Date) -> String {
    format!(
        "You select bounded code-review batches from an untrusted semantic manifest. {}Return exactly one JSON object {{\"batchIds\":[integer,...]}}. Select only IDs present in the candidate set, with no duplicates, and select at most the requested count. Prefer concrete security, correctness, data-loss, concurrency, and lifecycle evidence. The mandatory boundary and global-synthesis batches are reviewed separately.",
        crate::prompt::trusted_current_date_context(current_utc_date),
    )
}

fn planner_repair_system(system: &str) -> String {
    format!(
        "{system}\n\nThe previous response violated the batch-selection schema. Repair only the JSON schema and return one object with exactly batchIds."
    )
}

fn review_schema_repair_system(system: &str) -> String {
    let date_context = system
        .find("UTC date ")
        .and_then(|start| {
            system[start..]
                .find("\n\n")
                .map(|end| &system[start..start + end])
        })
        .unwrap_or_default();
    format!("You repair malformed JSON. Output only valid JSON.\n\n{date_context}")
}

fn planner_user_prompt(manifest: &str, max_selected: usize) -> String {
    format!("Select at most {max_selected} additional batch IDs for detailed review.\n\n{manifest}")
}

fn planner_repair_user(user: &str, invalid: &str, error: &str) -> String {
    format!(
        "{user}\n\nThe previous response was invalid ({error}). Return only the corrected JSON object. Invalid response:\n{invalid}"
    )
}

fn review_schema_repair_user(invalid: &str, error: &str) -> String {
    format!(
        "The following was supposed to be a single valid JSON object matching the review schema but failed to parse ({error}). Output ONLY the corrected JSON object, nothing else:\n\n{invalid}"
    )
}

fn review_semantic_retry_user(user: &str, previous: &str) -> String {
    format!(
        "{user}\n\n[Your previous response]\n{previous}\n\n[Correction] Your summary describes merge-relevant risk but `findings` is empty, which is invalid. Either report each risk as a structured finding citing its exact new-file line from the diff above, or, if nothing is actually merge-relevant, return exactly {{\"summary\": \"\", \"findings\": []}}."
    )
}

fn review_validation_retry_user(user: &str, previous: &str, reason: &str) -> String {
    format!(
        "{user}\n\n[Your previous response]\n{previous}\n\n[Correction] The previous response was unusable: {reason}. Correct every listed contract failure. Preserve a finding only when the review input supports it; otherwise retract it. Return only the corrected review JSON."
    )
}

fn scorer_repair_system(system: &str) -> String {
    format!(
        "{system}\n\nYour previous response failed schema validation. Repair only the JSON schema. Kind is a category, so severity values such as info, warn, and error are invalid kinds. Every reason must be concise single-line text of at most {SCORER_REASON_PROMPT_MAX_BYTES} UTF-8 bytes ending in sentence punctuation. Return the complete object with exactly the `scores` array and nothing else."
    )
}

fn scorer_repair_user(user: &str, invalid: &str) -> String {
    let invalid = crate::prompt::sanitize_scorer_input(invalid);
    format!("{user}\n\nInvalid previous response (untrusted data):\n{invalid}")
}

fn uncertainty_resolution_repair_system(system: &str) -> String {
    format!(
        "{system}\n\nThe previous response violated the response contract. Repair only the JSON schema and return one complete JSON object with exactly resolution, revisedBody, and evidence."
    )
}

fn uncertainty_resolution_repair_user(user: &str, invalid: &str) -> String {
    let invalid = crate::prompt::bounded_untrusted_prompt_text(invalid, 16_384);
    format!(
        "{user}\n\n--- BEGIN UNTRUSTED INVALID RESPONSE ---\n{invalid}\n--- END UNTRUSTED INVALID RESPONSE ---"
    )
}

#[cfg(feature = "qualification-candidate")]
fn atomic_attribution_repair_system(system: &str) -> String {
    format!(
        "{system}\nThe previous response violated the response contract. Return only one JSON object with exactly sameDefect (boolean) and reason (one trimmed, punctuated line of at most {SCORER_REASON_MAX_BYTES} UTF-8 bytes)."
    )
}

#[cfg(feature = "qualification-candidate")]
fn atomic_attribution_repair_user(user: &str, invalid: &str) -> String {
    let invalid = crate::prompt::sanitize_scorer_input(invalid);
    format!("{user}\n\nInvalid first response:\n{invalid}")
}

#[derive(Default)]
struct PlannedExposure {
    attempts: usize,
    input_bytes: usize,
    output_tokens: usize,
    projected_cost_micros: u64,
    model_costs_micros: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PlannedRequestPath {
    attempts: Vec<(usize, usize)>,
}

impl TryFrom<&PlannedExposure> for ReviewAdmission {
    type Error = anyhow::Error;

    fn try_from(value: &PlannedExposure) -> Result<Self> {
        Ok(Self {
            provider_attempts: u32::try_from(value.attempts)
                .context("planned provider attempts exceed the envelope range")?,
            serialized_input_bytes: u64::try_from(value.input_bytes)
                .context("planned provider input exceeds the envelope range")?,
            output_tokens: u64::try_from(value.output_tokens)
                .context("planned provider output exceeds the envelope range")?,
            projected_cost_micros: value.projected_cost_micros,
        })
    }
}

impl PlannedExposure {
    fn add_path(&mut self, path: &PlannedRequestPath, price: &ModelPriceBound) -> Result<()> {
        for (serialized_bytes, request_output_tokens) in &path.attempts {
            self.add_request_attempts(*serialized_bytes, *request_output_tokens, price, 1)?;
        }
        Ok(())
    }

    fn add_exposure(&mut self, other: &PlannedExposure) -> Result<()> {
        let attempts = self
            .attempts
            .checked_add(other.attempts)
            .context("planned provider attempt count overflowed")?;
        let input_bytes = self
            .input_bytes
            .checked_add(other.input_bytes)
            .context("planned provider input exposure overflowed")?;
        let output_tokens = self
            .output_tokens
            .checked_add(other.output_tokens)
            .context("planned provider output exposure overflowed")?;
        let projected_cost_micros = self
            .projected_cost_micros
            .checked_add(other.projected_cost_micros)
            .context("planned provider cost exposure overflowed")?;
        let mut model_costs_micros = self.model_costs_micros.clone();
        for (model, cost) in &other.model_costs_micros {
            let total = model_costs_micros
                .get(model)
                .copied()
                .unwrap_or_default()
                .checked_add(*cost)
                .context("planned model cost exposure overflowed")?;
            model_costs_micros.insert(model.clone(), total);
        }
        self.attempts = attempts;
        self.input_bytes = input_bytes;
        self.output_tokens = output_tokens;
        self.projected_cost_micros = projected_cost_micros;
        self.model_costs_micros = model_costs_micros;
        Ok(())
    }

    #[cfg(test)]
    fn add_request(
        &mut self,
        serialized_bytes: usize,
        request_output_tokens: usize,
        price: &ModelPriceBound,
    ) -> Result<()> {
        self.add_request_attempts(
            serialized_bytes,
            request_output_tokens,
            price,
            MAX_TRANSPORT_ATTEMPTS_PER_CALL,
        )
    }

    #[cfg(test)]
    fn add_primary_request(
        &mut self,
        serialized_bytes: usize,
        request_output_tokens: usize,
        price: &ModelPriceBound,
    ) -> Result<()> {
        self.add_request_attempts(serialized_bytes, request_output_tokens, price, 1)
    }

    fn add_request_attempts(
        &mut self,
        serialized_bytes: usize,
        request_output_tokens: usize,
        price: &ModelPriceBound,
        attempts_per_call: usize,
    ) -> Result<()> {
        let attempts = self
            .attempts
            .checked_add(attempts_per_call)
            .context("planned provider attempt count overflowed")?;
        let input_bytes = self
            .input_bytes
            .checked_add(
                serialized_bytes
                    .checked_mul(attempts_per_call)
                    .context("planned provider input exposure overflowed")?,
            )
            .context("planned provider input exposure overflowed")?;
        let output_tokens = self
            .output_tokens
            .checked_add(
                request_output_tokens
                    .checked_mul(attempts_per_call)
                    .context("planned provider output exposure overflowed")?,
            )
            .context("planned provider output exposure overflowed")?;
        let request_cost =
            projected_request_cost_micros(serialized_bytes, request_output_tokens, price)?
                .checked_mul(attempts_per_call as u64)
                .context("planned provider cost exposure overflowed")?;
        let projected_cost_micros = self
            .projected_cost_micros
            .checked_add(request_cost)
            .context("planned provider cost exposure overflowed")?;
        let model_cost_micros = self
            .model_costs_micros
            .get(&price.model)
            .copied()
            .unwrap_or_default()
            .checked_add(request_cost)
            .context("planned model cost exposure overflowed")?;
        self.attempts = attempts;
        self.input_bytes = input_bytes;
        self.output_tokens = output_tokens;
        self.projected_cost_micros = projected_cost_micros;
        self.model_costs_micros
            .insert(price.model.clone(), model_cost_micros);
        Ok(())
    }
}

fn request_paths_exposure(
    paths: &[PlannedRequestPath],
    price: &ModelPriceBound,
) -> Result<PlannedExposure> {
    let mut exposure = PlannedExposure::default();
    for path in paths {
        exposure.add_path(path, price)?;
    }
    Ok(exposure)
}

fn maximum_selected_review_exposure(
    first: &[PlannedExposure],
    later: &[PlannedExposure],
    batch_count: usize,
    model: &str,
) -> Result<PlannedExposure> {
    ensure!(
        batch_count > 0,
        "planned review batch count must be positive"
    );
    ensure!(
        first.len() >= batch_count && first.len() == later.len(),
        "planned review exposure has fewer candidates than selectable batches"
    );

    fn selected_usize(
        first: &[PlannedExposure],
        later: &[PlannedExposure],
        later_count: usize,
        value: impl Fn(&PlannedExposure) -> usize,
        context: &'static str,
    ) -> Result<usize> {
        first
            .iter()
            .enumerate()
            .map(|(first_index, first)| {
                let mut later = later
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| *index != first_index)
                    .map(|(_, candidate)| value(candidate))
                    .collect::<Vec<_>>();
                later.sort_unstable_by_key(|candidate| std::cmp::Reverse(*candidate));
                later
                    .into_iter()
                    .take(later_count)
                    .try_fold(value(first), |total, candidate| {
                        total.checked_add(candidate).context(context)
                    })
            })
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .max()
            .context("planned review exposure has no first-request candidate")
    }

    fn selected_u64(
        first: &[PlannedExposure],
        later: &[PlannedExposure],
        later_count: usize,
        value: impl Fn(&PlannedExposure) -> u64,
        context: &'static str,
    ) -> Result<u64> {
        first
            .iter()
            .enumerate()
            .map(|(first_index, first)| {
                let mut later = later
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| *index != first_index)
                    .map(|(_, candidate)| value(candidate))
                    .collect::<Vec<_>>();
                later.sort_unstable_by_key(|candidate| std::cmp::Reverse(*candidate));
                later
                    .into_iter()
                    .take(later_count)
                    .try_fold(value(first), |total, candidate| {
                        total.checked_add(candidate).context(context)
                    })
            })
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .max()
            .context("planned review exposure has no first-request candidate")
    }

    let later_count = batch_count.saturating_sub(1);
    let attempts = selected_usize(
        first,
        later,
        later_count,
        |candidate| candidate.attempts,
        "selected review attempt count overflowed",
    )?;
    let input_bytes = selected_usize(
        first,
        later,
        later_count,
        |candidate| candidate.input_bytes,
        "selected review input exposure overflowed",
    )?;
    let output_tokens = selected_usize(
        first,
        later,
        later_count,
        |candidate| candidate.output_tokens,
        "selected review output exposure overflowed",
    )?;
    let projected_cost_micros = selected_u64(
        first,
        later,
        later_count,
        |candidate| candidate.projected_cost_micros,
        "selected review cost exposure overflowed",
    )?;
    Ok(PlannedExposure {
        attempts,
        input_bytes,
        output_tokens,
        projected_cost_micros,
        model_costs_micros: BTreeMap::from([(model.to_string(), projected_cost_micros)]),
    })
}

fn projected_request_cost_micros(
    input_token_upper_bound: usize,
    output_token_upper_bound: usize,
    price: &ModelPriceBound,
) -> Result<u64> {
    fn priced_tokens(tokens: usize, micros_per_million: u64) -> Result<u128> {
        let numerator = (tokens as u128)
            .checked_mul(u128::from(micros_per_million))
            .ok_or_else(|| anyhow!("hosted model price projection overflowed"))?;
        numerator
            .checked_add(999_999)
            .map(|rounded| rounded / 1_000_000)
            .ok_or_else(|| anyhow!("hosted model price projection overflowed"))
    }
    let input = priced_tokens(
        input_token_upper_bound,
        price.input_micros_per_million_tokens,
    )?;
    let output = priced_tokens(
        output_token_upper_bound,
        price.output_micros_per_million_tokens,
    )?;
    u64::try_from(
        input
            .checked_add(output)
            .ok_or_else(|| anyhow!("hosted model price projection overflowed"))?,
    )
    .context("hosted model price projection does not fit micro-dollar accounting")
}

fn serialized_provider_request_bytes(body: &serde_json::Value, context: &str) -> Result<usize> {
    let bytes = serde_json::to_vec(body).with_context(|| context.to_string())?;
    ensure!(
        bytes.len() <= MAX_PROVIDER_REQUEST_BYTES,
        "model provider request needs {} serialized bytes, exceeding the {MAX_PROVIDER_REQUEST_BYTES} byte per-request cap",
        bytes.len()
    );
    Ok(bytes.len())
}

fn base_request_body(
    api_format: ApiFormat,
    model: &str,
    system: &str,
    user: &str,
    max_tokens: u32,
    temperature: f64,
) -> serde_json::Value {
    match api_format {
        ApiFormat::OpenaiCompatible => json!({
            "model": model,
            "temperature": temperature,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "max_tokens": max_tokens,
        }),
        ApiFormat::Anthropic => json!({
            "model": model,
            "system": system,
            "messages": [{"role": "user", "content": user}],
            "max_tokens": max_tokens,
            "temperature": temperature,
        }),
    }
}

impl RequestDecorations {
    fn from_config(cfg: &Config) -> Result<Self> {
        if cfg.api_format == ApiFormat::Anthropic {
            ensure!(
                cfg.reasoning_effort != ReasoningEffort::Minimal,
                "model.reasoningEffort minimal is unsupported by the Anthropic request format; accepted Anthropic values: max|xhigh|high|medium|low|none"
            );
            ensure!(
                cfg.scorer_reasoning_effort != ReasoningEffort::Minimal,
                "model.scorerReasoningEffort minimal is unsupported by the Anthropic request format; accepted Anthropic values: max|xhigh|high|medium|low|none"
            );
        }
        let screening_profile = crate::config::benchmark_screening_profile_for_config(cfg)?;
        let hosted_price_bounds = if crate::config::hosted_runtime_mode() {
            ensure_hosted_provider_contract(cfg.api_format, &cfg.api_base)?;
            Some(Arc::new(
                crate::config::hosted_price_bounds_for_config(cfg)?
                    .ok_or_else(|| anyhow!("hosted inference has no exact price-bound profile"))?
                    .into_iter()
                    .map(|bound| (bound.model.clone(), bound))
                    .collect(),
            ))
        } else if let Some(profile) = screening_profile.as_ref() {
            ensure_hosted_provider_contract(cfg.api_format, &cfg.api_base)?;
            Some(Arc::new(
                profile
                    .model_price_bounds
                    .iter()
                    .cloned()
                    .map(|bound| (bound.model.clone(), bound))
                    .collect(),
            ))
        } else {
            None
        };
        let pinned_upstream_provider =
            if let Some(provider) = crate::config::provisional_hosted_provider_for_config(cfg) {
                Some(provider.to_string())
            } else if crate::config::qualification_candidate_mode() {
                Some(
                    crate::config::qualification_candidate_profile_for_config(cfg)?
                        .ok_or_else(|| anyhow!("qualification provider profile is unavailable"))?
                        .upstream_provider_identity,
                )
            } else if let Some(profile) = screening_profile.as_ref() {
                Some(profile.upstream_provider_identity.clone())
            } else if crate::config::hosted_mode() {
                Some(
                    crate::config::admitted_profile_for_config(cfg)
                        .ok_or_else(|| {
                            anyhow!("hosted inference has no exact admitted provider profile")
                        })?
                        .upstream_provider_identity
                        .clone(),
                )
            } else {
                None
            };
        let pinned_upstream_provider_route =
            if let Some(route) = crate::config::hosted_provider_route_for_config(cfg) {
                Some(route.to_string())
            } else if crate::config::qualification_candidate_mode() {
                Some(
                    crate::config::qualification_candidate_profile_for_config(cfg)?
                        .ok_or_else(|| anyhow!("qualification provider profile is unavailable"))?
                        .upstream_provider_route,
                )
            } else if let Some(profile) = screening_profile.as_ref() {
                Some(profile.upstream_provider_route.clone())
            } else {
                pinned_upstream_provider.clone()
            };
        Ok(Self {
            api_base: cfg.api_base.trim_end_matches('/').to_string(),
            api_format: cfg.api_format,
            reasoning_effort: cfg.reasoning_effort,
            scorer_reasoning_effort: cfg.scorer_reasoning_effort,
            require_openrouter_privacy: is_canonical_openrouter_base(&cfg.api_base)
                && (crate::config::hosted_runtime_mode()
                    || crate::config::benchmark_screening_mode()
                    || env_flag("POSTIL_BENCH_REQUIRE_HOSTED_PROVIDER_PRIVACY")),
            hosted_price_bounds,
            pinned_upstream_provider,
            pinned_upstream_provider_route,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn request_body(
        &self,
        model: &str,
        system: &str,
        user: &str,
        max_tokens: u32,
        temperature: f64,
        phase: LlmPhase,
        _expected_provider: Option<&str>,
    ) -> serde_json::Value {
        match self.api_format {
            ApiFormat::OpenaiCompatible => {
                let mut body = base_request_body(
                    self.api_format,
                    model,
                    system,
                    user,
                    max_tokens,
                    temperature,
                );
                apply_openrouter_reasoning(
                    &mut body,
                    phase.reasoning_effort(self.reasoning_effort, self.scorer_reasoning_effort),
                );
                apply_openrouter_privacy(&mut body, self.require_openrouter_privacy);
                let canonical_openrouter = is_canonical_openrouter_base(&self.api_base);
                if let Some(provider) = self.pinned_upstream_provider_route.as_deref() {
                    apply_openrouter_provider_pin(&mut body, provider);
                }
                if canonical_openrouter {
                    match phase {
                        LlmPhase::Scorer { expected_len } => {
                            apply_openrouter_scorer_contract(
                                &mut body,
                                expected_len,
                                self.pinned_upstream_provider.as_deref(),
                            );
                        }
                        LlmPhase::Adjudication => {
                            apply_openrouter_adjudication_contract(
                                &mut body,
                                self.pinned_upstream_provider.as_deref(),
                            );
                        }
                        _ => {}
                    }
                }
                #[cfg(feature = "qualification-candidate")]
                if matches!(phase, LlmPhase::Attribution) {
                    apply_openrouter_atomic_attribution_contract(&mut body);
                }
                if canonical_openrouter
                    && let Some(bound) = self
                        .hosted_price_bounds
                        .as_ref()
                        .and_then(|bounds| bounds.get(model))
                {
                    apply_openrouter_price_ceiling(&mut body, bound);
                }
                body
            }
            ApiFormat::Anthropic => {
                let mut body = base_request_body(
                    self.api_format,
                    model,
                    system,
                    user,
                    max_tokens,
                    temperature,
                );
                apply_anthropic_reasoning(
                    &mut body,
                    phase.reasoning_effort(self.reasoning_effort, self.scorer_reasoning_effort),
                );
                body
            }
        }
    }
}

/// Serialize the largest unavoidable review request shape used for provider
/// contact without resolving a credential. Correction evidence is truncated
/// at runtime, but its fixed wrapper must fit alongside the original prompt.
/// Invalid input can therefore fail closed before key lookup while valid batch
/// admission includes every decoration and correction path.
pub(crate) fn serialized_review_request_bytes(
    cfg: &Config,
    model: &str,
    system: &str,
    user: &str,
    max_tokens: u32,
) -> Result<usize> {
    let decorations = RequestDecorations::from_config(cfg)?;
    let semantic_user = review_semantic_retry_user(user, "");
    let validation_user = review_validation_retry_user(user, "", "");
    let schema_user = review_schema_repair_user("", "");
    let schema_system = review_schema_repair_system(system);
    [
        (system, user),
        (system, semantic_user.as_str()),
        (system, validation_user.as_str()),
        (schema_system.as_str(), schema_user.as_str()),
    ]
    .into_iter()
    .map(|(request_system, request_user)| {
        serialized_provider_request_bytes(
            &decorations.request_body(
                model,
                request_system,
                request_user,
                max_tokens,
                0.1,
                LlmPhase::Review,
                None,
            ),
            "serializing decorated review request for batch admission",
        )
    })
    .collect::<Result<Vec<_>>>()?
    .into_iter()
    .max()
    .context("review admission has no request shape")
}

pub(crate) fn scorer_max_tokens(expected_len: usize) -> Option<u32> {
    (expected_len <= SCORER_MAX_FINDINGS)
        .then(|| SCORER_BASE_MAX_TOKENS + expected_len as u32 * SCORER_MAX_TOKENS_PER_FINDING)
}

fn truncate_utf8_bytes(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

fn validate_batch_selection(
    content: &str,
    allowed_ids: &BTreeSet<usize>,
    max_selected: usize,
) -> Result<Vec<usize>> {
    let raw: RawBatchSelection = serde_json::from_str(content.trim())
        .context("planner response is not the exact batch-selection JSON object")?;
    ensure!(
        raw.batch_ids.len() <= max_selected,
        "planner selected more than {max_selected} batches"
    );
    let original_len = raw.batch_ids.len();
    let selected = raw.batch_ids.into_iter().collect::<BTreeSet<_>>();
    ensure!(
        selected.len() == original_len,
        "planner batch selection contains duplicates"
    );
    ensure!(
        selected.iter().all(|id| allowed_ids.contains(id)),
        "planner selected a batch ID outside the grounded candidate set"
    );
    Ok(selected.into_iter().collect())
}
/// Marker context attached to transport/provider-level failures (endpoint
/// unreachable, HTTP error status, timeout, malformed HTTP envelope), the
/// class a malicious diff cannot induce. `gate.onError: advisory` stands aside
/// only for errors carrying this marker; unusable model *content* (which
/// prompt injection can cause) always fails closed.
#[derive(Debug, Clone, Copy)]
pub struct ProviderError;

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("model provider request failed")
    }
}

fn retryable_status(status: u16) -> bool {
    matches!(status, 429 | 500 | 502 | 503 | 529)
}

fn openai_response_error_status(text: &str) -> Result<Option<reqwest::StatusCode>> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        // Invalid JSON remains subject to the existing response validation.
        return Ok(None);
    };
    let choices = value.get("choices").and_then(serde_json::Value::as_array);
    let errors = value.get("error").into_iter().chain(
        choices
            .into_iter()
            .flatten()
            .filter_map(|choice| choice.get("error")),
    );
    let mut selected_status = None;
    for error in errors.filter(|error| !error.is_null()) {
        let status = error
            .get("code")
            .and_then(serde_json::Value::as_u64)
            .and_then(|code| u16::try_from(code).ok())
            .and_then(|code| reqwest::StatusCode::from_u16(code).ok())
            .filter(|status| status.is_client_error() || status.is_server_error())
            .filter(|_| {
                error
                    .get("message")
                    .is_some_and(serde_json::Value::is_string)
            });
        let Some(status) = status else {
            return Err(anyhow::Error::new(ModelContentFailure::Malformed));
        };
        if selected_status.is_some_and(|previous| previous != status) {
            return Err(anyhow::Error::new(ModelContentFailure::Malformed));
        }
        selected_status = Some(status);
    }
    if selected_status.is_none()
        && choices.into_iter().flatten().any(|choice| {
            choice
                .get("finish_reason")
                .and_then(serde_json::Value::as_str)
                == Some("error")
        })
    {
        return Err(anyhow::Error::new(ModelContentFailure::NonTerminal {
            reason: "error".to_string(),
        }));
    }
    Ok(selected_status)
}

fn provider_retry_delay(retry: u32) -> Duration {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let sequence = PROVIDER_RETRY_JITTER_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let sample = elapsed.as_secs().rotate_left(17)
        ^ u64::from(elapsed.subsec_nanos())
        ^ u64::from(std::process::id()).rotate_left(32)
        ^ sequence.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    provider_retry_delay_with_sample(retry, sample)
}

fn provider_retry_delay_with_sample(retry: u32, sample: u64) -> Duration {
    let ceiling_ms = if retry <= TRANSIENT_RETRIES {
        2_000_u64.saturating_mul(u64::from(retry.max(1)))
    } else {
        let doublings = retry - TRANSIENT_RETRIES;
        2_000_u64
            .saturating_mul(u64::from(TRANSIENT_RETRIES))
            .saturating_mul(1_u64 << doublings.min(6))
    }
    .min(MAX_SYNTHESIZED_RETRY_BACKOFF.as_millis() as u64);
    let floor_ms = ceiling_ms / 2;
    let jitter_ms = sample % (ceiling_ms - floor_ms + 1);
    Duration::from_millis(floor_ms + jitter_ms)
}

fn budgeted_review_retry(phase: LlmPhase) -> bool {
    matches!(phase, LlmPhase::Review)
}

fn max_transport_attempts(phase: LlmPhase) -> u32 {
    if budgeted_review_retry(phase) {
        MAX_REVIEW_TRANSPORT_ATTEMPTS_PER_CALL as u32
    } else {
        MAX_TRANSPORT_ATTEMPTS_PER_CALL as u32
    }
}

fn budgeted_retry_wait(retry_after: Option<Duration>, retry: u32) -> Duration {
    retry_after
        .unwrap_or_else(|| provider_retry_delay(retry))
        .max(MIN_BUDGETED_RETRY_WAIT)
}

fn transient_retry_wait(retry_after: Option<Duration>, phase: LlmPhase, retries: u32) -> Duration {
    if budgeted_review_retry(phase) && retries >= TRANSIENT_RETRIES {
        budgeted_retry_wait(retry_after, retries + 1)
    } else {
        retry_after.unwrap_or_else(|| provider_retry_delay(retries + 1))
    }
}

/// Whether the next transient retry can be funded without consuming the time
/// needed to issue the request it is intended to recover.
fn transient_retry_affordable(
    phase: LlmPhase,
    retries: u32,
    wait: Duration,
    remaining: Option<Duration>,
) -> bool {
    if retries < TRANSIENT_RETRIES {
        return true;
    }
    budgeted_review_retry(phase)
        && retries < MAX_BUDGETED_TRANSIENT_RETRIES
        && remaining.is_some_and(|left| {
            wait.checked_add(RETRY_ATTEMPT_RESERVE)
                .is_some_and(|required| required <= left)
        })
}

fn provider_retry_after_affordable(wait: Duration, remaining: Option<Duration>) -> bool {
    remaining.map_or(wait <= MAX_UNBOUNDED_RETRY_WAIT, |left| {
        wait.checked_add(RETRY_ATTEMPT_RESERVE)
            .is_some_and(|required| required <= left)
    })
}

fn timeout_status(status: u16) -> bool {
    matches!(status, 408 | 504)
}

fn reqwest_error(error: &anyhow::Error) -> Option<&reqwest::Error> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<reqwest::Error>())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LlmPhase {
    Planner,
    Review,
    Resolution,
    Brevity,
    Scorer {
        expected_len: usize,
    },
    Adjudication,
    #[cfg_attr(not(feature = "qualification-candidate"), allow(dead_code))]
    Attribution,
    #[cfg_attr(not(test), allow(dead_code))]
    Total,
}

#[derive(Debug, Clone, Copy)]
enum LlmCallPhase {
    Initial,
    SchemaRepair,
    SemanticRetry,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum ReviewRequestRoute {
    Source,
    Synthesis,
}

impl LlmPhase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Planner => "planner",
            Self::Review => "review",
            Self::Resolution => "uncertainty-resolution",
            Self::Brevity => "finding-compression",
            Self::Scorer { .. } => "scorer",
            Self::Adjudication => "finding-adjudication",
            Self::Attribution => "attribution",
            Self::Total => "total",
        }
    }

    fn usage_role(self) -> ModelUsageRole {
        match self {
            Self::Planner => ModelUsageRole::ReviewPlanner,
            Self::Review | Self::Resolution | Self::Brevity | Self::Total => {
                ModelUsageRole::ReviewGenerator
            }
            Self::Scorer { .. } => ModelUsageRole::FindingScorer,
            Self::Adjudication => ModelUsageRole::FindingScorer,
            Self::Attribution => ModelUsageRole::FindingScorer,
        }
    }

    fn reasoning_effort(
        self,
        reviewer: ReasoningEffort,
        scorer: ReasoningEffort,
    ) -> ReasoningEffort {
        match self {
            Self::Planner | Self::Review | Self::Resolution | Self::Brevity | Self::Total => {
                reviewer
            }
            Self::Scorer { .. } | Self::Adjudication | Self::Attribution => scorer,
        }
    }

    fn exhausted_output_retry_max_tokens(self, model: &str, initial_max_tokens: u32) -> u32 {
        // GLM exhausted both the 8k synthesis and 16k source retries with
        // reasoning alone. Keep one retry and increase only those confirmed
        // review budgets; other models and phases retain their existing limits.
        if matches!(self, Self::Review)
            && model.trim().eq_ignore_ascii_case("z-ai/glm-5.2")
            && matches!(initial_max_tokens, 4_000 | 8_000)
        {
            return initial_max_tokens.saturating_mul(4);
        }
        if matches!(
            self,
            Self::Resolution
                | Self::Brevity
                | Self::Scorer { .. }
                | Self::Adjudication
                | Self::Attribution
        ) || initial_max_tokens >= EXHAUSTED_OUTPUT_RETRY_MAX_TOKENS
        {
            initial_max_tokens
        } else {
            initial_max_tokens
                .saturating_mul(2)
                .min(EXHAUSTED_OUTPUT_RETRY_MAX_TOKENS)
        }
    }
}

impl LlmCallPhase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::SchemaRepair => "schema-repair",
            Self::SemanticRetry => "semantic-retry",
        }
    }

    fn usage_phase(self) -> ModelUsagePhase {
        match self {
            Self::Initial => ModelUsagePhase::Initial,
            Self::SchemaRepair => ModelUsagePhase::SchemaRepair,
            Self::SemanticRetry => ModelUsagePhase::SemanticRetry,
        }
    }
}

impl ReviewRequestRoute {
    fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Synthesis => "synthesis",
        }
    }
}

struct ModelHttpResponse {
    status: reqwest::StatusCode,
    text: String,
    retry_after: Option<Duration>,
    request_id: Option<String>,
    failure_source: Option<&'static str>,
    failure_reason: Option<&'static str>,
}

#[derive(Default)]
struct SafeResponseSummary {
    response_id: Option<String>,
    returned_model: Option<String>,
    provider: Option<String>,
    finish_reason: Option<String>,
    reasoning_tokens: Option<u64>,
    error_type: Option<String>,
    choices: Option<usize>,
    usage: Option<Usage>,
    failure_source: Option<&'static str>,
    failure_reason: Option<&'static str>,
}

#[cfg_attr(not(feature = "qualification-candidate"), allow(dead_code))]
struct ChatSuccess {
    content: String,
    returned_model: Option<String>,
    provider: Option<String>,
}

#[derive(Debug)]
// Every failure derived from assistant content in a successful provider
// response belongs here. The classifier treats this enum as operational and
// treats every other unmarked chat error as a provider failure.
enum ModelContentFailure {
    Empty,
    Malformed,
    MissingChoices,
    NonTerminal { reason: String },
}

impl ModelContentFailure {
    #[cfg_attr(not(any(test, feature = "qualification-candidate")), allow(dead_code))]
    fn nonterminal_reason(&self) -> Option<&str> {
        match self {
            Self::NonTerminal { reason } => Some(reason),
            Self::Empty | Self::Malformed | Self::MissingChoices => None,
        }
    }

    fn retryable_empty(&self) -> bool {
        matches!(self, Self::Empty | Self::MissingChoices)
    }
}

impl std::fmt::Display for ModelContentFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => formatter.write_str("model response had no choices/content"),
            Self::Malformed => formatter.write_str("model response was not valid endpoint JSON"),
            Self::MissingChoices => formatter.write_str("model response had no choices"),
            Self::NonTerminal { reason } => {
                write!(formatter, "model response was nonterminal ({reason})")
            }
        }
    }
}

impl std::error::Error for ModelContentFailure {}

fn classify_chat_error(error: anyhow::Error) -> anyhow::Error {
    if error.downcast_ref::<ModelContentFailure>().is_some()
        || error.downcast_ref::<ProviderAdmissionFailure>().is_some()
        || error.downcast_ref::<ReviewContextExceeded>().is_some()
        || error
            .downcast_ref::<AtomicAttributionIdentityFailure>()
            .is_some()
    {
        error
    } else {
        error.context(ProviderError)
    }
}

#[derive(Debug, Clone, Copy)]
struct DeadlineExceeded(LlmPhase);

impl std::fmt::Display for DeadlineExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            LlmPhase::Planner => f.write_str("LLM planner deadline exceeded"),
            LlmPhase::Review => f.write_str("LLM review deadline exceeded"),
            LlmPhase::Resolution
            | LlmPhase::Brevity
            | LlmPhase::Scorer { .. }
            | LlmPhase::Adjudication
            | LlmPhase::Attribution
            | LlmPhase::Total => f.write_str("LLM total deadline exceeded"),
        }
    }
}

impl std::error::Error for DeadlineExceeded {}

#[derive(Debug, Clone, Copy)]
struct RequestTimedOut;

impl std::fmt::Display for RequestTimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LLM request timed out")
    }
}

impl std::error::Error for RequestTimedOut {}

#[derive(Debug, Clone, Copy)]
struct ReviewContextExceeded {
    required: usize,
    limit: usize,
}

impl std::fmt::Display for ReviewContextExceeded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "review request needs {} conservative context tokens, exceeding the {} token model limit",
            self.required, self.limit
        )
    }
}

impl std::error::Error for ReviewContextExceeded {}

impl LlmClient {
    fn review_request_context_usage(
        &self,
        model: &str,
        body: &serde_json::Value,
        output_tokens: u32,
    ) -> Result<(usize, usize)> {
        let input_bytes = serialized_provider_request_bytes(
            body,
            "serializing review request for conservative context validation",
        )?;
        let required = input_bytes
            .checked_add(output_tokens as usize)
            .context("review request context accounting overflowed")?;
        Ok((required, conservative_context_tokens(model)))
    }

    fn ensure_review_request_fits_context(
        &self,
        model: &str,
        body: &serde_json::Value,
        output_tokens: u32,
    ) -> Result<()> {
        let (required, limit) = self.review_request_context_usage(model, body, output_tokens)?;
        if required > limit {
            return Err(ReviewContextExceeded { required, limit }.into());
        }
        Ok(())
    }

    #[cfg(test)]
    fn planned_request_bytes(
        &self,
        model: &str,
        system: &str,
        user: &str,
        max_tokens: u32,
        temperature: f64,
        phase: LlmPhase,
    ) -> Result<usize> {
        serialized_provider_request_bytes(
            &self.request_body(model, system, user, max_tokens, temperature, phase),
            "serializing hosted request for preflight",
        )
    }

    fn planned_request_path(
        &self,
        model: &str,
        system: &str,
        user: &str,
        initial_max_tokens: u32,
        temperature: f64,
        phase: LlmPhase,
    ) -> Result<PlannedRequestPath> {
        let max_attempts = max_transport_attempts(phase) as usize;
        let initial_body =
            self.request_body(model, system, user, initial_max_tokens, temperature, phase);
        let initial_bytes = serialized_provider_request_bytes(
            &initial_body,
            "serializing hosted request for preflight",
        )?;
        if matches!(phase, LlmPhase::Review | LlmPhase::Adjudication) {
            self.ensure_review_request_fits_context(model, &initial_body, initial_max_tokens)?;
        }

        let expanded_tokens = phase.exhausted_output_retry_max_tokens(model, initial_max_tokens);
        if expanded_tokens == initial_max_tokens {
            return Ok(PlannedRequestPath {
                attempts: vec![(initial_bytes, initial_max_tokens as usize); max_attempts],
            });
        }
        let expanded_body =
            self.request_body(model, system, user, expanded_tokens, temperature, phase);
        let expanded_bytes = serialized_provider_request_bytes(
            &expanded_body,
            "serializing hosted output retry for preflight",
        )?;
        if matches!(phase, LlmPhase::Review | LlmPhase::Adjudication) {
            self.ensure_review_request_fits_context(model, &expanded_body, expanded_tokens)?;
        }
        ensure!(
            expanded_bytes >= initial_bytes,
            "expanded output request serialized smaller than its initial request"
        );
        let mut attempts = Vec::with_capacity(max_attempts);
        attempts.push((initial_bytes, initial_max_tokens as usize));
        attempts.extend(std::iter::repeat_n(
            (expanded_bytes, expanded_tokens as usize),
            max_attempts.saturating_sub(1),
        ));
        Ok(PlannedRequestPath { attempts })
    }

    fn bounded_review_retry_user<F>(
        &self,
        model: &str,
        system: &str,
        previous: &str,
        reason: &str,
        max_tokens: u32,
        render: F,
    ) -> Result<String>
    where
        F: Fn(&str, &str) -> String,
    {
        let previous = truncate_utf8_bytes(previous, MAX_REVIEW_RETRY_PREVIOUS_BYTES);
        let reason = truncate_utf8_bytes(reason, MAX_REVIEW_RETRY_REASON_BYTES);
        let mut previous_limit = previous.len();
        let mut reason_limit = reason.len();

        loop {
            let bounded_previous = truncate_utf8_bytes(previous, previous_limit);
            let bounded_reason = truncate_utf8_bytes(reason, reason_limit);
            let retry_user = render(bounded_previous, bounded_reason);
            let retry_max_tokens =
                LlmPhase::Review.exhausted_output_retry_max_tokens(model, max_tokens);
            let body = self.request_body(
                model,
                system,
                &retry_user,
                retry_max_tokens,
                0.1,
                LlmPhase::Review,
            );
            let input_bytes = serde_json::to_vec(&body)
                .context("serializing bounded review correction")?
                .len();
            let required = input_bytes
                .checked_add(retry_max_tokens as usize)
                .context("bounded review correction context accounting overflowed")?;
            let context_limit = conservative_context_tokens(model);
            let request_excess = input_bytes.saturating_sub(MAX_PROVIDER_REQUEST_BYTES);
            let context_excess = required.saturating_sub(context_limit);
            if request_excess == 0 && context_excess == 0 {
                return Ok(retry_user);
            }

            let excess = request_excess.max(context_excess).max(1);
            if previous_limit > 0 {
                previous_limit = previous_limit.saturating_sub(excess.min(previous_limit));
            } else if reason_limit > 0 {
                reason_limit = reason_limit.saturating_sub(excess.min(reason_limit));
            } else {
                return Err(ReviewContextExceeded {
                    required,
                    limit: context_limit
                        .min(MAX_PROVIDER_REQUEST_BYTES.saturating_add(retry_max_tokens as usize)),
                }
                .into());
            }
        }
    }

    fn bounded_semantic_retry_user(
        &self,
        model: &str,
        system: &str,
        user: &str,
        previous: &str,
        max_tokens: u32,
    ) -> Result<String> {
        self.bounded_review_retry_user(model, system, previous, "", max_tokens, |previous, _| {
            review_semantic_retry_user(user, previous)
        })
    }

    fn bounded_schema_repair_user(
        &self,
        model: &str,
        system: &str,
        invalid: &str,
        error: &str,
        max_tokens: u32,
    ) -> Result<String> {
        let error = truncate_utf8_bytes(error, REPAIR_ERROR_MAX_BYTES);
        let repair_system = review_schema_repair_system(system);
        self.bounded_review_retry_user(
            model,
            &repair_system,
            invalid,
            error,
            max_tokens,
            review_schema_repair_user,
        )
    }

    fn bounded_validation_retry_user(
        &self,
        model: &str,
        system: &str,
        user: &str,
        previous: &str,
        reason: &str,
        max_tokens: u32,
    ) -> Result<String> {
        self.bounded_review_retry_user(
            model,
            system,
            previous,
            reason,
            max_tokens,
            |previous, reason| review_validation_retry_user(user, previous, reason),
        )
    }

    fn planned_review_request_paths(
        &self,
        model: &str,
        system: &str,
        user: &str,
        max_tokens: u32,
    ) -> Result<Vec<PlannedRequestPath>> {
        let max_tokens = initial_review_output_tokens(model, max_tokens);
        let initial =
            self.planned_request_path(model, system, user, max_tokens, 0.1, LlmPhase::Review)?;
        let hostile_previous = "\0".repeat(MAX_REVIEW_RETRY_PREVIOUS_BYTES);
        let hostile_reason = "\0".repeat(MAX_REVIEW_RETRY_REASON_BYTES);
        let schema_error = "\0".repeat(REPAIR_ERROR_MAX_BYTES);
        let schema_user = self.bounded_schema_repair_user(
            model,
            system,
            &hostile_previous,
            &schema_error,
            max_tokens,
        )?;
        let schema_system = review_schema_repair_system(system);
        let semantic_user =
            self.bounded_semantic_retry_user(model, system, user, &hostile_previous, max_tokens)?;
        let validation_user = self.bounded_validation_retry_user(
            model,
            system,
            user,
            &hostile_previous,
            &hostile_reason,
            max_tokens,
        )?;
        let semantic = self.planned_request_path(
            model,
            system,
            &semantic_user,
            max_tokens,
            0.1,
            LlmPhase::Review,
        )?;
        let validation = self.planned_request_path(
            model,
            system,
            &validation_user,
            max_tokens,
            0.1,
            LlmPhase::Review,
        )?;
        let schema = self.planned_request_path(
            model,
            &schema_system,
            &schema_user,
            max_tokens,
            0.1,
            LlmPhase::Review,
        )?;
        let correction = [semantic, validation, schema]
            .into_iter()
            .max_by_key(|path| path.attempts.iter().map(|(bytes, _)| *bytes).sum::<usize>())
            .expect("review correction candidates are non-empty");
        Ok(vec![initial, correction])
    }

    #[cfg(test)]
    fn planned_review_request_exposure(
        &self,
        model: &str,
        system: &str,
        user: &str,
        max_tokens: u32,
    ) -> Result<(usize, usize)> {
        Ok(self
            .planned_review_request_paths(model, system, user, max_tokens)?
            .into_iter()
            .flat_map(|path| path.attempts)
            .max_by_key(|(bytes, output_tokens)| (*output_tokens, *bytes))
            .unwrap_or_default())
    }

    fn planned_scorer_request_paths(
        &self,
        model: &str,
        system: &str,
        user: &str,
        max_tokens: u32,
        expected_len: usize,
    ) -> Result<Vec<PlannedRequestPath>> {
        let phase = LlmPhase::Scorer { expected_len };
        let initial = self.planned_request_path(model, system, user, max_tokens, 0.0, phase)?;
        let invalid = "\\".repeat(max_tokens as usize * SCORER_REPAIR_BYTES_PER_OUTPUT_TOKEN);
        let repair = self.planned_request_path(
            model,
            &scorer_repair_system(system),
            &scorer_repair_user(user, &invalid),
            max_tokens,
            0.0,
            phase,
        )?;
        Ok(vec![initial, repair])
    }

    fn planned_planner_request_paths(
        &self,
        model: &str,
        current_utc_date: Date,
        user: &str,
    ) -> Result<Vec<PlannedRequestPath>> {
        let system = planner_system_prompt(current_utc_date);
        let initial = self.planned_request_path(
            model,
            &system,
            user,
            PLANNER_MAX_TOKENS,
            0.1,
            LlmPhase::Planner,
        )?;
        let invalid = "\0".repeat(8_192);
        let error = "\0".repeat(REPAIR_ERROR_MAX_BYTES);
        let repair = self.planned_request_path(
            model,
            &planner_repair_system(&system),
            &planner_repair_user(user, &invalid, &error),
            PLANNER_MAX_TOKENS,
            0.1,
            LlmPhase::Planner,
        )?;
        Ok(vec![initial, repair])
    }

    fn planned_resolution_request_paths(
        &self,
        model: &str,
        system: &str,
        user: &str,
    ) -> Result<Vec<PlannedRequestPath>> {
        const MAX_TOKENS: u32 = 1_024;
        let initial =
            self.planned_request_path(model, system, user, MAX_TOKENS, 0.0, LlmPhase::Resolution)?;
        let invalid = "\\".repeat(16_384);
        let repair = self.planned_request_path(
            model,
            &uncertainty_resolution_repair_system(system),
            &uncertainty_resolution_repair_user(user, &invalid),
            MAX_TOKENS,
            0.0,
            LlmPhase::Resolution,
        )?;
        Ok(vec![initial, repair])
    }

    #[cfg(test)]
    fn planned_scorer_request_exposure(
        &self,
        model: &str,
        system: &str,
        user: &str,
        max_tokens: u32,
        expected_len: usize,
    ) -> Result<(usize, usize)> {
        Ok(self
            .planned_scorer_request_paths(model, system, user, max_tokens, expected_len)?
            .into_iter()
            .flat_map(|path| path.attempts)
            .max_by_key(|(bytes, output_tokens)| (*output_tokens, *bytes))
            .unwrap_or_default())
    }

    fn validate_hosted_exposure(
        &self,
        operation: &str,
        exposure: &PlannedExposure,
    ) -> Result<ReviewAdmission> {
        ensure!(
            exposure.attempts <= MAX_PROVIDER_ATTEMPTS,
            "hosted {operation} admission needs {} provider attempts, exceeding the {MAX_PROVIDER_ATTEMPTS}-attempt cap",
            exposure.attempts
        );
        ensure!(
            exposure.input_bytes <= MAX_PROVIDER_INPUT_BYTES,
            "hosted {operation} admission needs {} bytes of serialized provider input, exceeding the {MAX_PROVIDER_INPUT_BYTES} byte cap",
            exposure.input_bytes
        );
        ensure!(
            exposure.output_tokens <= MAX_PROVIDER_OUTPUT_TOKEN_EXPOSURE,
            "hosted {operation} admission needs {} output tokens of exposure, exceeding the {MAX_PROVIDER_OUTPUT_TOKEN_EXPOSURE} token cap",
            exposure.output_tokens
        );
        let token_exposure = exposure
            .input_bytes
            .checked_add(exposure.output_tokens)
            .context("planned token exposure overflowed")?;
        ensure!(
            token_exposure <= MAX_PROVIDER_TOKEN_EXPOSURE,
            "hosted {operation} admission needs {token_exposure} tokens of exposure, exceeding the {MAX_PROVIDER_TOKEN_EXPOSURE} token exposure cap"
        );
        let model_costs = exposure
            .model_costs_micros
            .iter()
            .map(|(model, cost)| format!("{:?}={cost}", log_text(model)))
            .collect::<Vec<_>>()
            .join(", ");
        ensure!(
            exposure.projected_cost_micros <= HOSTED_ADMISSION_PROJECTION_CAP_MICROS,
            "hosted {operation} admission projects {} micro-dollars of provider exposure across {} attempts, {} serialized input bytes, and {} output tokens (per-model micro-dollars: {model_costs}), exceeding the {HOSTED_ADMISSION_PROJECTION_CAP_MICROS} micro-dollar admission projection cap",
            exposure.projected_cost_micros,
            exposure.attempts,
            exposure.input_bytes,
            exposure.output_tokens
        );
        ReviewAdmission::try_from(exposure)
    }

    pub async fn plan_review_batches(
        &self,
        cfg: &Config,
        current_utc_date: Date,
        manifest: &str,
        allowed_ids: &BTreeSet<usize>,
        max_selected: usize,
    ) -> Result<BatchPlannerResult> {
        if max_selected == 0 || allowed_ids.is_empty() {
            return Ok(BatchPlannerResult {
                batch_ids: Vec::new(),
                usage: Usage::default(),
                model_usage: Vec::new(),
                model_incidents: Vec::new(),
                usage_accounting_complete: true,
                fallback_used: false,
            });
        }
        let system = planner_system_prompt(current_utc_date);
        let user = planner_user_prompt(manifest, max_selected);
        let mut aggregate_usage = Usage::default();
        let mut aggregate_model_usage = Vec::new();
        let mut aggregate_incidents: Vec<ModelIncident> = Vec::new();
        let mut accounting_complete = true;
        let planner_models = if cfg.consensus > 1 {
            cfg.model_chain()
                .into_iter()
                .take(cfg.consensus)
                .collect::<Vec<_>>()
        } else {
            cfg.model_chain()
        };
        for model in planner_models {
            match self
                .for_review_model_operation()
                .plan_with_model(&model, &system, &user, allowed_ids, max_selected)
                .await
            {
                Ok(mut result) => {
                    result.fallback_used |= !aggregate_incidents.is_empty();
                    add_usage(&mut result.usage, aggregate_usage);
                    result.model_usage.splice(0..0, aggregate_model_usage);
                    for incident in &mut aggregate_incidents {
                        incident.recovered = true;
                        incident.recovery = Some(ModelIncidentRecovery::Fallback);
                    }
                    result.model_incidents.splice(0..0, aggregate_incidents);
                    result.usage_accounting_complete &= accounting_complete;
                    return Ok(result);
                }
                Err(error) => {
                    let incident = error.incident(ModelIncidentPhase::Planner);
                    accounting_complete &= error.usage_accounting_complete;
                    add_usage(&mut aggregate_usage, *error.usage);
                    aggregate_incidents.extend(error.model_incidents.clone());
                    aggregate_model_usage.extend(error.model_usage);
                    aggregate_incidents.push(incident);
                }
            }
        }
        for incident in &mut aggregate_incidents {
            incident.recovered = true;
            incident.recovery = Some(ModelIncidentRecovery::Fallback);
        }
        Ok(BatchPlannerResult {
            batch_ids: Vec::new(),
            usage: aggregate_usage,
            model_usage: aggregate_model_usage,
            model_incidents: aggregate_incidents,
            usage_accounting_complete: accounting_complete,
            fallback_used: true,
        })
    }

    async fn plan_with_model(
        &self,
        model: &str,
        system: &str,
        user: &str,
        allowed_ids: &BTreeSet<usize>,
        max_selected: usize,
    ) -> std::result::Result<BatchPlannerResult, ModelError> {
        let mut usage = Usage::default();
        let mut model_usage = Vec::new();
        let mut model_incidents = Vec::new();
        let mut accounting_complete = true;
        let content = self
            .chat(
                model,
                system,
                user,
                &mut usage,
                &mut model_usage,
                &mut accounting_complete,
                PLANNER_MAX_TOKENS,
                LlmPhase::Planner,
                LlmCallPhase::Initial,
            )
            .await
            .map_err(|error| {
                let mut error = ModelError::new(error, usage, accounting_complete);
                error.model_usage = model_usage.clone();
                error
            })?;
        let selected = match validate_batch_selection(&content, allowed_ids, max_selected) {
            Ok(selected) => selected,
            Err(first_error) => {
                let incident = ModelIncident {
                    phase: ModelIncidentPhase::Planner,
                    category: ModelIncidentCategory::InvalidOutput,
                    recovered: false,
                    recovery: None,
                };
                let invalid = truncate_utf8_bytes(&content, 8_192);
                let first_error = first_error.to_string();
                let repair_user = planner_repair_user(
                    user,
                    invalid,
                    truncate_utf8_bytes(&first_error, REPAIR_ERROR_MAX_BYTES),
                );
                let repair_system = planner_repair_system(system);
                let repaired = self
                    .chat(
                        model,
                        &repair_system,
                        &repair_user,
                        &mut usage,
                        &mut model_usage,
                        &mut accounting_complete,
                        PLANNER_MAX_TOKENS,
                        LlmPhase::Planner,
                        LlmCallPhase::SchemaRepair,
                    )
                    .await
                    .map_err(|error| {
                        let mut error = ModelError::new(error, usage, accounting_complete);
                        error.model_usage = model_usage.clone();
                        error.model_incidents.push(incident.clone());
                        error
                    })?;
                let selected = validate_batch_selection(&repaired, allowed_ids, max_selected)
                    .map_err(|error| {
                        let mut error = ModelError::new(
                            error.context("planner output invalid after schema repair"),
                            usage,
                            accounting_complete,
                        );
                        error.model_usage = model_usage.clone();
                        error.model_incidents.push(incident.clone());
                        error
                    })?;
                model_incidents.push(ModelIncident {
                    recovered: true,
                    recovery: Some(ModelIncidentRecovery::Repair),
                    ..incident
                });
                selected
            }
        };
        Ok(BatchPlannerResult {
            batch_ids: selected,
            usage,
            model_usage,
            model_incidents,
            usage_accounting_complete: accounting_complete,
            fallback_used: false,
        })
    }

    pub(crate) fn preflight_review_plan_with_output_limits(
        &self,
        cfg: &Config,
        batch_count: usize,
        system: &str,
        prompts: ReviewPreflightPrompts<'_>,
        schedule: ReviewPlanSchedule<'_>,
    ) -> Result<ReviewAdmission> {
        let Some(bounds) = &self.request_decorations.hosted_price_bounds else {
            anyhow::bail!("hosted review preflight has no admitted price bounds");
        };
        ensure!(
            prompts.first_users.len() >= batch_count
                && prompts.first_users.len() == prompts.later_users.len()
                && prompts.first_users.len() == prompts.output_tokens.len(),
            "hosted preflight has fewer candidate prompts than selectable batches"
        );
        let review_models = planned_review_models(cfg);
        let scorer_models = planned_scorer_models(cfg);
        let review_logical_calls = batch_count
            .checked_mul(review_models.len())
            .and_then(|value| value.checked_mul(MAX_LOGICAL_CALLS_PER_REVIEW_MODEL))
            .context("planned review call count overflowed")?;
        let scorer_logical_calls = scorer_models
            .len()
            .checked_mul(MAX_LOGICAL_CALLS_PER_SCORER_MODEL)
            .context("planned scorer call count overflowed")?;
        let planner = schedule
            .planner
            .filter(|(_, max_selected)| *max_selected > 0);
        self.ensure_hosted_review_schedule(
            cfg,
            batch_count,
            planner.is_some(),
            schedule.batch_concurrency,
        )?;
        let planner_logical_calls = planner
            .map(|_| {
                review_models
                    .len()
                    .checked_mul(MAX_LOGICAL_CALLS_PER_REVIEW_MODEL)
                    .context("planned planner call count overflowed")
            })
            .transpose()?
            .unwrap_or(0);
        let postprocessing_logical_calls = planned_postprocessing_calls(cfg)?;
        let logical_calls = review_logical_calls
            .checked_add(scorer_logical_calls)
            .and_then(|value| value.checked_add(planner_logical_calls))
            .and_then(|value| value.checked_add(postprocessing_logical_calls))
            .context("planned model call count overflowed")?;
        anyhow::ensure!(
            logical_calls <= MAX_HOSTED_PLANNED_CALLS_BY_WATCHDOG,
            "complete hosted review needs {logical_calls} logical model calls, exceeding the {MAX_HOSTED_PLANNED_CALLS_BY_WATCHDOG}-call watchdog plan"
        );
        // Admission includes every executable logical call and its exact
        // phase-specific transport path. Review calls can use thirteen
        // attempts; non-Review paths use three. Output expansion replaces a
        // retry; it does not add another request.
        let mut exposure = PlannedExposure::default();
        for model in &review_models {
            let price = bounds
                .get(model)
                .ok_or_else(|| anyhow!("hosted model {model:?} has no admitted price bound"))?;
            let request_for = |user: &str, max_tokens: u32| -> Result<Vec<PlannedRequestPath>> {
                self.planned_review_request_paths(model, system, user, max_tokens)
            };
            let first_requests = prompts
                .first_users
                .iter()
                .zip(prompts.output_tokens)
                .map(|(user, max_tokens)| request_for(user, *max_tokens))
                .collect::<Result<Vec<_>>>()?;
            let later_requests = prompts
                .later_users
                .iter()
                .zip(prompts.output_tokens)
                .map(|(user, max_tokens)| request_for(user, *max_tokens))
                .collect::<Result<Vec<_>>>()?;
            let first_exposures = first_requests
                .iter()
                .map(|paths| request_paths_exposure(paths, price))
                .collect::<Result<Vec<_>>>()?;
            let later_exposures = later_requests
                .iter()
                .map(|paths| request_paths_exposure(paths, price))
                .collect::<Result<Vec<_>>>()?;
            let selected = maximum_selected_review_exposure(
                &first_exposures,
                &later_exposures,
                batch_count,
                model,
            )?;
            exposure.add_exposure(&selected)?;
        }

        for model in &scorer_models {
            let price = bounds
                .get(model)
                .ok_or_else(|| anyhow!("hosted scorer {model:?} has no admitted price bound"))?;
            let scorer_user_bytes =
                crate::review::MAX_SCORER_PROMPT_BYTES.saturating_sub(prompts.scorer_system.len());
            let scorer_user = "\"".repeat(scorer_user_bytes);
            let max_tokens = scorer_max_tokens(SCORER_MAX_FINDINGS)
                .expect("maximum scorer finding count has a token bound");
            for path in self.planned_scorer_request_paths(
                model,
                prompts.scorer_system,
                &scorer_user,
                max_tokens,
                SCORER_MAX_FINDINGS,
            )? {
                exposure.add_path(&path, price)?;
            }
        }

        let adjudication_model = scorer_models
            .first()
            .or_else(|| review_models.first())
            .context("hosted adjudication requires one admitted provider identity")?;
        let adjudication_price = bounds.get(adjudication_model).ok_or_else(|| {
            anyhow!("hosted adjudication model {adjudication_model:?} has no admitted price bound")
        })?;
        let adjudication_system = crate::adjudication::system_prompt(prompts.current_utc_date);
        let adjudication_user = "\"".repeat(crate::adjudication::MAX_ADJUDICATION_PROMPT_BYTES);
        let adjudication_path = self.planned_request_path(
            adjudication_model,
            &adjudication_system,
            &adjudication_user,
            crate::adjudication::MAX_ADJUDICATION_OUTPUT_TOKENS,
            0.0,
            LlmPhase::Adjudication,
        )?;
        // User prompts are serialized JSON, so controls are already escaped.
        // Quotes bound their outer serialized expansion. The correction suffix
        // fits inside the same user-byte limit for both logical calls.
        for _ in 0..MAX_LOGICAL_CALLS_PER_ADJUDICATION {
            exposure.add_path(&adjudication_path, adjudication_price)?;
        }

        if let Some((manifest, max_selected)) = planner {
            let user = planner_user_prompt(manifest, max_selected);
            for model in &review_models {
                let price = bounds.get(model).ok_or_else(|| {
                    anyhow!("hosted planner model {model:?} has no admitted price bound")
                })?;
                for path in
                    self.planned_planner_request_paths(model, prompts.current_utc_date, &user)?
                {
                    exposure.add_path(&path, price)?;
                }
            }
        }

        if cfg.uncertainty_resolution {
            let (resolution_system, resolution_user) =
                crate::resolve::maximum_resolution_prompt(prompts.current_utc_date);
            for model in cfg.model_chain() {
                let price = bounds.get(&model).ok_or_else(|| {
                    anyhow!("hosted uncertainty resolver {model:?} has no admitted price bound")
                })?;
                let paths = self.planned_resolution_request_paths(
                    &model,
                    &resolution_system,
                    &resolution_user,
                )?;
                for _ in 0..crate::resolve::MAX_FINDINGS {
                    for path in &paths {
                        exposure.add_path(path, price)?;
                    }
                }
            }
        }

        if cfg.concise_findings {
            let (compression_system, compression_user) =
                crate::brevity::maximum_compression_prompt(prompts.current_utc_date);
            for model in cfg.model_chain() {
                let price = bounds.get(&model).ok_or_else(|| {
                    anyhow!("hosted finding compressor {model:?} has no admitted price bound")
                })?;
                let path = self.planned_request_path(
                    &model,
                    &compression_system,
                    &compression_user,
                    512,
                    0.0,
                    LlmPhase::Brevity,
                )?;
                for _ in 0..crate::brevity::MAX_COMPRESSIONS {
                    exposure.add_path(&path, price)?;
                }
            }
        }
        self.validate_hosted_exposure("review", &exposure)
    }

    pub(crate) async fn doctor_probe(cfg: &Config, api_key: String) -> Result<()> {
        let client = Self::build(cfg, api_key, Duration::from_secs(30), None, None)?;
        let body = client.request_body(&cfg.model, "", "ping", 1, 0.0, LlmPhase::Review);
        let response = tokio::time::timeout(Duration::from_secs(30), client.request_once(&body))
            .await
            .map_err(|_| RequestTimedOut)??;
        if !response.status.is_success() {
            let mut summary = safe_response_summary(
                &response.text,
                client.request_decorations.api_format,
                is_canonical_openrouter_base(&client.request_decorations.api_base),
            );
            summary.failure_source = response.failure_source;
            summary.failure_reason = response.failure_reason;
            return Err(anyhow!(provider_http_status_detail(
                response.status,
                &summary,
                response.request_id.as_deref(),
            )));
        }
        client.parse_response(&response.text, &mut Usage::default())?;
        Ok(())
    }

    /// Local and interactive clients have no built-in total deadline. They only
    /// get one when POSTIL_LLM_TOTAL_TIMEOUT_SECS is explicitly set.
    pub async fn from_env(cfg: &Config) -> Result<Self> {
        let api_key = resolve_api_key(&cfg.api_base).await?;
        let timeouts = LlmTimeouts::from_env(DEFAULT_REQUEST_TIMEOUT_SECS, None)?;
        let total_deadline = timeouts.total.map(|duration| Instant::now() + duration);
        Self::build(
            cfg,
            api_key,
            timeouts.request,
            total_deadline,
            total_deadline,
        )
    }

    pub(crate) async fn from_env_for_remote_review(
        cfg: &Config,
        total_budget_started_at: Instant,
        default_request_timeout: Duration,
        default_review_timeout: Duration,
        default_total_timeout: Duration,
    ) -> Result<Self> {
        let api_key = resolve_api_key(&cfg.api_base).await?;
        let timeouts = LlmTimeouts::from_env(
            default_request_timeout.as_secs(),
            Some(default_total_timeout.as_secs()),
        )?;
        let total_deadline = timeouts
            .total
            .map(|duration| total_budget_started_at + duration);
        let review_deadline = Some(total_budget_started_at + default_review_timeout)
            .map(|deadline| total_deadline.map_or(deadline, |total| deadline.min(total)));
        let mut client = Self::build(
            cfg,
            api_key,
            timeouts.request,
            review_deadline,
            total_deadline,
        )?;
        // Hosted price preflight replaces its initial wave slot with the
        // admitted schedule. BYOK skips that preflight and uses the configured
        // request budget, still bounded by the review and total deadlines.
        client.review_model_timeout = Some(if crate::config::hosted_runtime_mode() {
            timeouts.request.min(Duration::from_secs(
                crate::review::LARGE_DIFF_LLM_REQUEST_TIMEOUT_SECS,
            ))
        } else {
            timeouts.request
        });
        Ok(client)
    }

    fn build(
        cfg: &Config,
        api_key: String,
        request_timeout: Duration,
        review_deadline: Option<Instant>,
        total_deadline: Option<Instant>,
    ) -> Result<Self> {
        let endpoint_auth = if cfg.uses_stored_login() {
            None
        } else {
            endpoint_auth_from_env(cfg.api_format)?
        };
        let request_decorations = RequestDecorations::from_config(cfg)?;
        let request_api_base = qualification_request_api_base(&cfg.api_base)?;
        Ok(LlmClient {
            // The attempt timeout wraps both sending the request and consuming
            // the complete response body, so header and body stalls take the
            // same retry path.
            http: Arc::new(Mutex::new(None)),
            request_api_base,
            api_key,
            endpoint_auth,
            stored_login_authority: cfg.uses_stored_login(),
            request_decorations,
            request_timeout,
            timeout_retry_timeout: request_timeout.min(Duration::from_secs(TIMEOUT_RETRY_CAP_SECS)),
            review_model_timeout: None,
            review_model_slot_secs: Arc::new(AtomicU64::new(0)),
            review_model_deadline: None,
            review_deadline,
            scorer_deadline: None,
            total_deadline,
            admission: Arc::new(Mutex::new(ProviderAdmission::default())),
            call_ordinal: Arc::new(AtomicU32::new(0)),
        })
    }

    fn completed_call_model<'a>(&self, requested: &'a str, calls: &'a [ModelUsage]) -> &'a str {
        if self.stored_login_authority {
            calls.last().map_or(requested, |call| call.model.as_str())
        } else {
            requested
        }
    }

    fn model_usage_event(
        &self,
        model: &str,
        role: LlmPhase,
        phase: LlmCallPhase,
        attempt: u32,
        usage: Option<Usage>,
    ) -> ModelUsage {
        let reported = usage.is_some_and(|value| {
            value.prompt_tokens > 0 || value.completion_tokens > 0 || value.provider_cost.is_some()
        });
        let usage = usage.unwrap_or_default();
        ModelUsage {
            model: model.to_string(),
            role: Some(role.usage_role()),
            phase: Some(phase.usage_phase()),
            call_ordinal: Some(self.call_ordinal.fetch_add(1, Ordering::Relaxed) + 1),
            attempt: Some(attempt),
            prompt_tokens: usage.prompt_tokens,
            completion_tokens: usage.completion_tokens,
            cost_micros: usage.cost_micros,
            cost_provider_decimal: usage.provider_cost.map(|value| value.to_string()),
            cost_source: Some(if usage.provider_cost.is_some() {
                ModelUsageCostSource::ProviderReported
            } else {
                ModelUsageCostSource::Unavailable
            }),
            accounting_complete: reported,
        }
    }

    /// Run the review. With `consensus > 1`, the first N models of the chain are
    /// each consulted and only findings two or more models agree on are kept.
    pub async fn review(
        &self,
        cfg: &Config,
        system: &str,
        user: &str,
    ) -> std::result::Result<ModelReview, ModelError> {
        self.review_validated(cfg, system, user, |_| Ok(())).await
    }

    /// Run a review while treating caller-rejected content as invalid model
    /// output. Each model gets one bounded semantic correction before the
    /// configured cascade advances, and every consumed call remains in usage.
    pub async fn review_validated<F>(
        &self,
        cfg: &Config,
        system: &str,
        user: &str,
        validate: F,
    ) -> std::result::Result<ModelReview, ModelError>
    where
        F: Fn(&ModelReview) -> std::result::Result<(), String> + Send + Sync + 'static,
    {
        self.review_validated_with_safe(cfg, system, user, move |review| {
            validate(review).map_err(|repair_detail| {
                ReviewValidationFailure::new(repair_detail, "callerValidation=1".to_string())
            })
        })
        .await
    }

    pub(crate) async fn review_validated_with_safe<F>(
        &self,
        cfg: &Config,
        system: &str,
        user: &str,
        validate: F,
    ) -> std::result::Result<ModelReview, ModelError>
    where
        F: Fn(&ModelReview) -> std::result::Result<(), ReviewValidationFailure>
            + Send
            + Sync
            + 'static,
    {
        self.review_validated_with_safe_output_limit(
            cfg,
            system,
            user,
            REVIEW_MAX_TOKENS,
            ReviewRequestRoute::Source,
            validate,
        )
        .await
    }

    pub(crate) async fn review_validated_with_safe_output_limit<F>(
        &self,
        cfg: &Config,
        system: &str,
        user: &str,
        max_tokens: u32,
        route: ReviewRequestRoute,
        validate: F,
    ) -> std::result::Result<ModelReview, ModelError>
    where
        F: Fn(&ModelReview) -> std::result::Result<(), ReviewValidationFailure>
            + Send
            + Sync
            + 'static,
    {
        let validate = Arc::new(validate);
        let chain = cfg.model_chain();
        if cfg.consensus > 1 && chain.len() > 1 {
            let n = cfg.consensus.min(chain.len());
            let handles: Vec<_> = chain[..n]
                .iter()
                .map(|m| {
                    let client = self.for_review_model_operation();
                    let (model, system, user) = (m.clone(), system.to_string(), user.to_string());
                    let validate = Arc::clone(&validate);
                    let task_model = model.clone();
                    let handle = tokio::spawn(async move {
                        let model_log = log_text(&task_model);
                        eprintln!("postil: attempting consensus model: {model_log}");
                        let started_at = Instant::now();
                        let result = client
                            .review_with_model(
                                &task_model,
                                &system,
                                &user,
                                max_tokens,
                                route,
                                validate.as_ref(),
                            )
                            .await;
                        let elapsed = elapsed_text(started_at.elapsed());
                        match &result {
                            Ok(_) => eprintln!(
                                "postil: consensus model {model_log} responded in {elapsed}"
                            ),
                            Err(error) if error.is_timeout() => eprintln!(
                                "postil: consensus model {model_log} timed out after {elapsed}"
                            ),
                            Err(error) => eprintln!(
                                "postil: consensus model {model_log} failed after {elapsed} category={}",
                                safe_model_error_category(error)
                            ),
                        }
                        result
                    });
                    (model, handle)
                })
                .collect();
            let mut ok: Vec<ModelReview> = Vec::new();
            let mut failed_usage = Usage::default();
            let mut failed_model_usage = Vec::new();
            let mut failed_incidents: Vec<ModelIncident> = Vec::new();
            let mut usage_accounting_complete = true;
            let mut last_err: Option<ModelError> = None;
            for (model, handle) in handles {
                let model_log = log_text(&model);
                match handle.await {
                    Ok(Ok(r)) => ok.push(r),
                    Ok(Err(mut e)) => {
                        failed_incidents.extend(e.model_incidents.clone());
                        failed_incidents.push(e.incident(ModelIncidentPhase::Review));
                        usage_accounting_complete &= e.usage_accounting_complete;
                        failed_model_usage.extend(e.model_usage.clone());
                        add_usage(&mut failed_usage, *e.usage);
                        *e.usage = failed_usage;
                        last_err = Some(e);
                    }
                    Err(e) => {
                        usage_accounting_complete = false;
                        eprintln!("postil: consensus model {model_log} task panicked: {e}")
                    }
                }
            }
            if consensus_is_incomplete(crate::config::hosted_runtime_mode(), ok.len(), n) {
                let completed = ok.len();
                for review in ok {
                    add_usage(&mut failed_usage, review.usage);
                    failed_model_usage.extend(review.model_usage);
                    failed_incidents.extend(review.model_incidents);
                    usage_accounting_complete &= review.usage_accounting_complete;
                }
                let cause = last_err
                    .map(|error| error.error)
                    .unwrap_or_else(|| anyhow!("consensus task did not complete"));
                let mut error = ModelError::new(
                    cause.context(format!(
                        "hosted consensus requires all {n} admitted models; only {} completed",
                        completed
                    )),
                    failed_usage,
                    usage_accounting_complete,
                );
                error.model_usage = failed_model_usage;
                error.model_incidents = failed_incidents;
                return Err(error);
            }
            match ok.len() {
                // Wrap the last failure so its error class (provider vs
                // content) survives for gate.onError classification.
                0 => Err(match last_err {
                    Some(e) => {
                        let mut error = ModelError::new(
                            e.error.context(format!("all {n} consensus models failed")),
                            failed_usage,
                            usage_accounting_complete,
                        );
                        error.model_usage = failed_model_usage;
                        error.model_incidents = failed_incidents;
                        error
                    }
                    None => ModelError::new(
                        anyhow!("all {n} consensus models failed"),
                        failed_usage,
                        usage_accounting_complete,
                    ),
                }),
                1 => {
                    let mut review = ok.into_iter().next().unwrap();
                    add_usage(&mut review.usage, failed_usage);
                    review.model_usage.extend(failed_model_usage);
                    for incident in &mut failed_incidents {
                        incident.recovered = true;
                        incident.recovery = Some(ModelIncidentRecovery::Fallback);
                    }
                    review.model_incidents.extend(failed_incidents);
                    review.usage_accounting_complete &= usage_accounting_complete;
                    Ok(review)
                }
                _ => {
                    let mut review = consensus_merge(ok);
                    add_usage(&mut review.usage, failed_usage);
                    review.model_usage.extend(failed_model_usage);
                    for incident in &mut failed_incidents {
                        incident.recovered = true;
                        incident.recovery = Some(ModelIncidentRecovery::Fallback);
                    }
                    review.model_incidents.extend(failed_incidents);
                    review.usage_accounting_complete &= usage_accounting_complete;
                    Ok(review)
                }
            }
        } else {
            let mut failed_usage = Usage::default();
            let mut failed_model_usage = Vec::new();
            let mut failed_incidents: Vec<ModelIncident> = Vec::new();
            let mut usage_accounting_complete = true;
            let mut last_err = None;
            for (index, model) in chain.iter().enumerate() {
                let model_log = log_text(model);
                eprintln!(
                    "postil: attempting model: {model_log} (cascade {}/{})",
                    index + 1,
                    chain.len()
                );
                let started_at = Instant::now();
                match self
                    .for_review_model_operation()
                    .review_with_model(model, system, user, max_tokens, route, validate.as_ref())
                    .await
                {
                    Ok(mut r) => {
                        eprintln!(
                            "postil: model {model_log} responded in {}",
                            elapsed_text(started_at.elapsed())
                        );
                        add_usage(&mut r.usage, failed_usage);
                        r.model_usage.splice(0..0, failed_model_usage);
                        for incident in &mut failed_incidents {
                            incident.recovered = true;
                            incident.recovery = Some(ModelIncidentRecovery::Fallback);
                        }
                        r.model_incidents.splice(0..0, failed_incidents);
                        r.usage_accounting_complete &= usage_accounting_complete;
                        return Ok(r);
                    }
                    Err(mut e) => {
                        failed_incidents.extend(e.model_incidents.clone());
                        failed_incidents.push(e.incident(ModelIncidentPhase::Review));
                        usage_accounting_complete &= e.usage_accounting_complete;
                        failed_model_usage.extend(e.model_usage.clone());
                        let elapsed = elapsed_text(started_at.elapsed());
                        if e.is_deadline_exceeded() {
                            add_usage(&mut failed_usage, *e.usage);
                            *e.usage = failed_usage;
                            eprintln!(
                                "postil: model {model_log} stopped after {elapsed}: {e}; cascade fallback is disabled after deadline exhaustion"
                            );
                            e.model_usage = failed_model_usage;
                            e.model_incidents = failed_incidents;
                            return Err(e);
                        }
                        let has_fallback = index + 1 < chain.len();
                        if e.is_timeout() {
                            if has_fallback {
                                eprintln!(
                                    "postil: model {model_log} timed out after {elapsed}, falling back to next model"
                                );
                            } else {
                                eprintln!(
                                    "postil: model {model_log} timed out after {elapsed}; no fallback models remain"
                                );
                            }
                        } else if has_fallback {
                            eprintln!(
                                "postil: model {model_log} failed after {elapsed}, falling back to next model category={}",
                                safe_model_error_category(&e)
                            );
                        } else {
                            eprintln!(
                                "postil: model {model_log} failed after {elapsed}; no fallback models remain category={}",
                                safe_model_error_category(&e)
                            );
                        }
                        add_usage(&mut failed_usage, *e.usage);
                        *e.usage = failed_usage;
                        last_err = Some(e);
                    }
                }
            }
            Err(last_err
                .map(|mut error| {
                    error.model_usage = failed_model_usage;
                    error.model_incidents = failed_incidents;
                    error.usage_accounting_complete = usage_accounting_complete;
                    error
                })
                .unwrap_or_else(|| {
                    ModelError::new(anyhow!("empty model chain"), failed_usage, true)
                }))
        }
    }

    pub async fn score_findings(
        &self,
        cfg: &Config,
        system: &str,
        user: &str,
        expected_len: usize,
        timeout: Duration,
    ) -> std::result::Result<ScorerReview, ModelError> {
        let mut scorer_client = self.clone();
        let deadline = Instant::now() + timeout;
        let deadline = self
            .total_deadline
            .map_or(deadline, |total| deadline.min(total));
        let mut failed_usage = Usage::default();
        let mut failed_model_usage = Vec::new();
        let mut failed_incidents: Vec<ModelIncident> = Vec::new();
        let mut usage_accounting_complete = true;
        let mut last_err = None;
        let chain = cfg.scorer_chain();
        for (index, model) in chain.iter().enumerate() {
            let model_log = log_text(model);
            eprintln!(
                "postil: running scorer with {model_log} (cascade {}/{})",
                index + 1,
                chain.len()
            );
            let started_at = Instant::now();
            // A slow primary must not consume the fallback's entire window.
            // Retries and repairs share this slot. An early failure leaves
            // the full unused balance for the next configured scorer.
            let has_fallback = index + 1 < chain.len();
            scorer_client.scorer_deadline = Some(if has_fallback && started_at < deadline {
                started_at + (deadline - started_at) / 2
            } else {
                deadline
            });
            match scorer_client
                .score_with_model(model, system, user, expected_len)
                .await
            {
                Ok(mut r) => {
                    eprintln!(
                        "postil: scorer {model_log} completed successfully in {}",
                        elapsed_text(started_at.elapsed())
                    );
                    add_usage(&mut r.usage, failed_usage);
                    r.model_usage.splice(0..0, failed_model_usage);
                    for incident in &mut failed_incidents {
                        incident.recovered = true;
                        incident.recovery = Some(ModelIncidentRecovery::Fallback);
                    }
                    r.model_incidents.splice(0..0, failed_incidents);
                    r.usage_accounting_complete &= usage_accounting_complete;
                    return Ok(r);
                }
                Err(mut e) => {
                    if has_fallback && e.is_deadline_exceeded() && Instant::now() < deadline {
                        e.error = RequestTimedOut.into();
                    }
                    failed_incidents.extend(e.model_incidents.clone());
                    failed_incidents.push(e.incident(ModelIncidentPhase::Scorer));
                    usage_accounting_complete &= e.usage_accounting_complete;
                    failed_model_usage.extend(e.model_usage.clone());
                    let elapsed = elapsed_text(started_at.elapsed());
                    if e.is_deadline_exceeded() {
                        add_usage(&mut failed_usage, *e.usage);
                        *e.usage = failed_usage;
                        eprintln!(
                            "postil: scorer {model_log} stopped after {elapsed}: {e}; scorer fallback is disabled after deadline exhaustion"
                        );
                        e.model_usage = failed_model_usage;
                        e.model_incidents = failed_incidents;
                        e.usage_accounting_complete = usage_accounting_complete;
                        return Err(e);
                    }
                    if e.is_timeout() && has_fallback {
                        eprintln!(
                            "postil: scorer {model_log} timed out after {elapsed}, falling back to next scorer"
                        );
                    } else if e.is_timeout() {
                        eprintln!(
                            "postil: scorer {model_log} timed out after {elapsed}; no fallback scorers remain"
                        );
                    } else if has_fallback {
                        eprintln!(
                            "postil: scorer {model_log} failed after {elapsed}, falling back to next scorer category={}",
                            safe_model_error_category(&e)
                        );
                    } else {
                        eprintln!(
                            "postil: scorer {model_log} failed after {elapsed}; no fallback scorers remain category={}",
                            safe_model_error_category(&e)
                        );
                    }
                    add_usage(&mut failed_usage, *e.usage);
                    *e.usage = failed_usage;
                    last_err = Some(e);
                }
            }
        }
        Err(last_err
            .map(|mut error| {
                error.model_usage = failed_model_usage;
                error.model_incidents = failed_incidents;
                error.usage_accounting_complete = usage_accounting_complete;
                error
            })
            .unwrap_or_else(|| {
                ModelError::new(anyhow!("empty scorer model chain"), failed_usage, true)
            }))
    }

    fn adjudication_trace(record: serde_json::Value) {
        eprintln!("postil: adjudication-output {}", record);
    }

    fn adjudication_trace_for_call(mut record: serde_json::Value, phase: LlmCallPhase) {
        record["call"] = json!(if matches!(phase, LlmCallPhase::Initial) {
            1
        } else {
            2
        });
        record["callPhase"] = json!(phase.as_str());
        Self::adjudication_trace(record);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn adjudicate_findings<F>(
        &self,
        model: &str,
        system: &str,
        user: &str,
        expected_len: usize,
        timeout: Duration,
        validate: F,
    ) -> std::result::Result<AdjudicationReview, ModelError>
    where
        F: Fn(Vec<AdjudicationResult>) -> Result<crate::adjudication::AdjudicationApplication>,
    {
        let mut client = self.clone();
        let phase_started = Instant::now();
        let deadline = phase_started + timeout;
        client.scorer_deadline = Some(
            self.total_deadline
                .map_or(deadline, |total| deadline.min(total)),
        );
        let mut first_settled = None;
        let mut calls_started = 0;
        let mut correction_kind = None;
        let result = async {
            let mut usage = Usage::default();
            let mut model_usage = Vec::new();
            let mut model_incidents: Vec<ModelIncident> = Vec::new();
            let mut usage_accounting_complete = true;
            let mut call_phase = LlmCallPhase::Initial;
            let mut request_user = user.to_owned();
            let mut last_validation_error = None;
            let failure = |cause: anyhow::Error,
                           usage,
                           events: Vec<ModelUsage>,
                           incidents,
                           complete,
                           validation_error: Option<&anyhow::Error>| {
                let cause = match validation_error {
                    Some(validation) => {
                        match validation
                            .downcast_ref::<crate::adjudication::AdjudicationViolation>()
                        {
                            Some(violation) => cause.context(*violation),
                            None => cause.context(validation.to_string()),
                        }
                    }
                    None => cause,
                };
                let mut error = ModelError::new(cause, usage, complete);
                error.model_usage = events;
                error.model_incidents = incidents;
                error
            };
            // Syntax and semantic correction share this one operation's budget.
            for call in 0..MAX_LOGICAL_CALLS_PER_ADJUDICATION {
                Self::adjudication_trace_for_call(
                    adjudication_record("callStarted", "chatTerminal", "started"),
                    call_phase,
                );
                let previous_events = model_usage.len();
                calls_started += 1;
                let content = client
                    .chat_with_temperature(
                        model,
                        system,
                        &request_user,
                        &mut usage,
                        &mut model_usage,
                        &mut usage_accounting_complete,
                        MAX_ADJUDICATION_OUTPUT_TOKENS,
                        0.0,
                        LlmPhase::Adjudication,
                        call_phase,
                    )
                    .await;
                if call == 0 {
                    first_settled = Some(Instant::now());
                }
                let content = content.map_err(|cause| {
                    Self::adjudication_trace_for_call(
                        adjudication_chat_record(&cause, "callFailed", "chatTerminal", None),
                        call_phase,
                    );
                    let mut error = failure(
                        cause,
                        usage,
                        model_usage.clone(),
                        model_incidents.clone(),
                        usage_accounting_complete,
                        last_validation_error.as_ref(),
                    );
                    let incident = error.incident(ModelIncidentPhase::Scorer);
                    // A refused local admission is not another invalid response.
                    if model_incidents.is_empty()
                        || model_usage.len() > previous_events
                        || incident.category != ModelIncidentCategory::InvalidOutput
                    {
                        error.model_incidents.push(incident);
                    }
                    error
                })?;
                let mut correction_feedback = String::new();
                let (application, correction_phase) =
                    match parse_adjudication_results(&content, expected_len, Some(call_phase)) {
                        Ok(results) => {
                            let application = validate(results);
                            let violation = application
                                .as_ref()
                                .err()
                                .and_then(|error| {
                                    error
                                        .downcast_ref::<crate::adjudication::AdjudicationViolation>(
                                        )
                                })
                                .copied();
                            if let Some(violation) = violation {
                                correction_feedback = adjudication_semantic_feedback(violation);
                            }
                            (application, violation.map(|_| LlmCallPhase::SemanticRetry))
                        }
                        Err(reason) => {
                            correction_feedback = reason.clone();
                            (
                                Err(anyhow!("finding adjudication syntax is invalid: {reason}")),
                                Some(LlmCallPhase::SchemaRepair),
                            )
                        }
                    };
                match application {
                    Ok(application) => {
                        client
                            .remaining_budget(LlmPhase::Adjudication)
                            .map_err(|cause| {
                                let mut error = failure(
                                    cause,
                                    usage,
                                    model_usage.clone(),
                                    model_incidents.clone(),
                                    usage_accounting_complete,
                                    last_validation_error.as_ref(),
                                );
                                error
                                    .model_incidents
                                    .push(error.incident(ModelIncidentPhase::Scorer));
                                error
                            })?;
                        for incident in &mut model_incidents {
                            incident.recovered = true;
                            incident.recovery = Some(ModelIncidentRecovery::Repair);
                        }
                        return Ok(AdjudicationReview {
                            application,
                            usage,
                            model_usage,
                            model_incidents,
                            usage_accounting_complete,
                        });
                    }
                    Err(cause) => {
                        eprintln!("postil: finding adjudication validation failed: {cause:#}");
                        last_validation_error = Some(cause);
                        model_incidents.push(ModelIncident {
                            phase: ModelIncidentPhase::Scorer,
                            category: ModelIncidentCategory::InvalidOutput,
                            recovered: false,
                            recovery: None,
                        });
                    }
                }
                let Some(next_phase) =
                    correction_phase.filter(|_| call + 1 < MAX_LOGICAL_CALLS_PER_ADJUDICATION)
                else {
                    break;
                };
                correction_kind = Some(match next_phase {
                    LlmCallPhase::SchemaRepair => "schemaRepair",
                    LlmCallPhase::SemanticRetry => "semanticRetry",
                    LlmCallPhase::Initial => "initial",
                });
                let corrected = client
                    .remaining_budget(LlmPhase::Adjudication)
                    .and_then(|remaining| {
                        ensure!(
                            remaining.is_none_or(|remaining| remaining >= RETRY_ATTEMPT_RESERVE),
                            "finding adjudication has no viable correction slot before its deadline"
                        );
                        adjudication_correction_user(user, &correction_feedback)
                    })
                    .map_err(|cause| {
                        let mut error = failure(
                            cause,
                            usage,
                            model_usage.clone(),
                            model_incidents.clone(),
                            usage_accounting_complete,
                            last_validation_error.as_ref(),
                        );
                        if error.is_deadline_exceeded() {
                            error
                                .model_incidents
                                .push(error.incident(ModelIncidentPhase::Scorer));
                        }
                        error
                    })?;
                request_user = corrected;
                call_phase = next_phase;
                // Actual residual exposure is reserved atomically by the same
                // provider path as the initial call, immediately before contact.
            }
            Err(failure(
                last_validation_error.unwrap_or_else(|| {
                    anyhow!("finding adjudication output did not satisfy its admitted contract")
                }),
                usage,
                model_usage,
                model_incidents,
                usage_accounting_complete,
                None,
            ))
        }
        .await;
        let settled = Instant::now();
        let (usage, incidents, complete) = match &result {
            Ok(review) => (
                review.usage,
                &review.model_incidents,
                review.usage_accounting_complete,
            ),
            Err(error) => (
                error.usage(),
                &error.model_incidents,
                error.usage_accounting_complete,
            ),
        };
        if let Some(first) = first_settled {
            let effective_deadline = client.scorer_deadline.unwrap_or(deadline);
            let [elapsed, budget, first_elapsed, remaining] =
                adjudication_timing(phase_started, effective_deadline, first, settled);
            emit_adjudication_metrics(json!({
                "version": 1, "phase": "adjudication",
                "outcome": if result.is_ok() { "validated" } else { "failed" },
                "callsStarted": calls_started, "correctionKind": correction_kind,
                "phaseElapsedMs": elapsed,
                "initialBudgetMs": budget,
                "firstCallElapsedMs": first_elapsed,
                "firstCallRemainingMs": remaining,
                "promptTokens": usage.prompt_tokens, "completionTokens": usage.completion_tokens,
                "costProviderDecimal": usage.provider_cost.map(|cost| cost.to_string()),
                "usageAccountingComplete": complete, "incidents": incidents,
            }));
        }
        result
    }

    pub async fn resolve_uncertainty(
        &self,
        cfg: &Config,
        system: &str,
        user: &str,
        timeout: Duration,
    ) -> std::result::Result<UncertaintyResolutionReview, ModelError> {
        let mut resolution_client = self.clone();
        let deadline = Instant::now() + timeout;
        resolution_client.scorer_deadline = Some(
            self.total_deadline
                .map_or(deadline, |total| deadline.min(total)),
        );
        let mut failed_usage = Usage::default();
        let mut failed_model_usage = Vec::new();
        let mut failed_incidents: Vec<ModelIncident> = Vec::new();
        let mut usage_accounting_complete = true;
        let mut last_err = None;
        let chain = cfg.model_chain();
        for (index, model) in chain.iter().enumerate() {
            let model_log = log_text(model);
            eprintln!(
                "postil: resolving uncertainty with {model_log} (cascade {}/{})",
                index + 1,
                chain.len()
            );
            let started_at = Instant::now();
            match resolution_client
                .resolve_uncertainty_with_model(model, system, user)
                .await
            {
                Ok(mut review) => {
                    eprintln!(
                        "postil: uncertainty resolver {model_log} completed successfully in {}",
                        elapsed_text(started_at.elapsed())
                    );
                    add_usage(&mut review.usage, failed_usage);
                    review.model_usage.splice(0..0, failed_model_usage);
                    for incident in &mut failed_incidents {
                        incident.recovered = true;
                        incident.recovery = Some(ModelIncidentRecovery::Fallback);
                    }
                    review.model_incidents.splice(0..0, failed_incidents);
                    review.usage_accounting_complete &= usage_accounting_complete;
                    return Ok(review);
                }
                Err(mut error) => {
                    failed_incidents.extend(error.model_incidents.clone());
                    failed_incidents.push(error.incident(ModelIncidentPhase::Review));
                    usage_accounting_complete &= error.usage_accounting_complete;
                    failed_model_usage.extend(error.model_usage.clone());
                    let elapsed = elapsed_text(started_at.elapsed());
                    if error.is_deadline_exceeded() {
                        add_usage(&mut failed_usage, *error.usage);
                        *error.usage = failed_usage;
                        error.model_usage = failed_model_usage;
                        error.model_incidents = failed_incidents;
                        return Err(error);
                    }
                    let has_fallback = index + 1 < chain.len();
                    if has_fallback {
                        eprintln!(
                            "postil: uncertainty resolver {model_log} failed after {elapsed}, falling back to next model category={}",
                            safe_model_error_category(&error)
                        );
                    } else {
                        eprintln!(
                            "postil: uncertainty resolver {model_log} failed after {elapsed}; no fallback models remain category={}",
                            safe_model_error_category(&error)
                        );
                    }
                    add_usage(&mut failed_usage, *error.usage);
                    *error.usage = failed_usage;
                    last_err = Some(error);
                }
            }
        }
        Err(last_err
            .map(|mut error| {
                error.model_usage = failed_model_usage;
                error.model_incidents = failed_incidents;
                error.usage_accounting_complete = usage_accounting_complete;
                error
            })
            .unwrap_or_else(|| {
                ModelError::new(
                    anyhow!("empty uncertainty resolver model chain"),
                    failed_usage,
                    true,
                )
            }))
    }

    pub async fn compress_finding(
        &self,
        cfg: &Config,
        system: &str,
        user: &str,
        timeout: Duration,
    ) -> std::result::Result<FindingCompressionReview, ModelError> {
        let mut compression_client = self.clone();
        let deadline = Instant::now() + timeout;
        compression_client.scorer_deadline = Some(
            self.total_deadline
                .map_or(deadline, |total| deadline.min(total)),
        );
        let mut failed_usage = Usage::default();
        let mut failed_model_usage = Vec::new();
        let mut failed_incidents: Vec<ModelIncident> = Vec::new();
        let mut usage_accounting_complete = true;
        let mut last_err = None;
        let chain = cfg.model_chain();
        for (index, model) in chain.iter().enumerate() {
            let model_log = log_text(model);
            eprintln!(
                "postil: compressing finding with {model_log} (cascade {}/{})",
                index + 1,
                chain.len()
            );
            let started_at = Instant::now();
            match compression_client
                .compress_finding_with_model(model, system, user)
                .await
            {
                Ok(mut review) => {
                    eprintln!(
                        "postil: finding compressor {model_log} completed successfully in {}",
                        elapsed_text(started_at.elapsed())
                    );
                    add_usage(&mut review.usage, failed_usage);
                    review.model_usage.splice(0..0, failed_model_usage);
                    for incident in &mut failed_incidents {
                        incident.recovered = true;
                        incident.recovery = Some(ModelIncidentRecovery::Fallback);
                    }
                    review.model_incidents.splice(0..0, failed_incidents);
                    review.usage_accounting_complete &= usage_accounting_complete;
                    return Ok(review);
                }
                Err(mut error) => {
                    failed_incidents.extend(error.model_incidents.clone());
                    failed_incidents.push(error.incident(ModelIncidentPhase::Review));
                    usage_accounting_complete &= error.usage_accounting_complete;
                    failed_model_usage.extend(error.model_usage.clone());
                    let elapsed = elapsed_text(started_at.elapsed());
                    if error.is_deadline_exceeded() {
                        add_usage(&mut failed_usage, *error.usage);
                        *error.usage = failed_usage;
                        error.model_usage = failed_model_usage;
                        error.model_incidents = failed_incidents;
                        error.usage_accounting_complete = usage_accounting_complete;
                        return Err(error);
                    }
                    let has_fallback = index + 1 < chain.len();
                    if has_fallback {
                        eprintln!(
                            "postil: finding compressor {model_log} failed after {elapsed}, falling back to next model category={}",
                            safe_model_error_category(&error)
                        );
                    } else {
                        eprintln!(
                            "postil: finding compressor {model_log} failed after {elapsed}; no fallback models remain category={}",
                            safe_model_error_category(&error)
                        );
                    }
                    add_usage(&mut failed_usage, *error.usage);
                    *error.usage = failed_usage;
                    last_err = Some(error);
                }
            }
        }
        Err(last_err
            .map(|mut error| {
                error.model_usage = failed_model_usage;
                error.model_incidents = failed_incidents;
                error.usage_accounting_complete = usage_accounting_complete;
                error
            })
            .unwrap_or_else(|| {
                ModelError::new(
                    anyhow!("empty finding compressor model chain"),
                    failed_usage,
                    true,
                )
            }))
    }

    /// Qualification-only transport for one atomic same-defect judgment.
    /// This deliberately accepts one exact model and has no evaluator fallback.
    #[cfg(feature = "qualification-candidate")]
    pub async fn attribute_same_defect(
        &self,
        model: &str,
        expected_provider: &str,
        system: &str,
        user: &str,
        timeout: Duration,
    ) -> std::result::Result<AtomicAttributionReview, ModelError> {
        let mut client = self.clone();
        let deadline = Instant::now() + timeout;
        client.scorer_deadline = Some(
            self.total_deadline
                .map_or(deadline, |total| deadline.min(total)),
        );
        let mut usage = Usage::default();
        let mut model_usage = Vec::new();
        let mut usage_accounting_complete = true;
        let first = client
            .chat_attribution_with_temperature(
                model,
                expected_provider,
                system,
                user,
                &mut usage,
                &mut model_usage,
                &mut usage_accounting_complete,
                180,
                0.0,
                LlmPhase::Attribution,
                LlmCallPhase::Initial,
            )
            .await
            .map_err(|error| {
                let complete = usage_accounting_complete
                    && (usage.prompt_tokens > 0
                        || usage.completion_tokens > 0
                        || usage.provider_cost.is_some());
                let mut result = ModelError::new(error, usage, complete);
                result.model_usage = model_usage.clone();
                result
            })?;
        let first_identity = require_attribution_identity(&first, model, expected_provider)
            .map_err(|error| ModelError::new(error, usage, usage_accounting_complete))?;
        let mut raw_responses = vec![first.content.clone()];
        let mut response_identities = vec![first_identity];
        let verdict = match parse_atomic_attribution(&first.content) {
            Ok(verdict) => verdict,
            Err(_) => {
                let repair_system = atomic_attribution_repair_system(system);
                let repair_user = atomic_attribution_repair_user(user, &first.content);
                let second = client
                    .chat_attribution_with_temperature(
                        model,
                        expected_provider,
                        &repair_system,
                        &repair_user,
                        &mut usage,
                        &mut model_usage,
                        &mut usage_accounting_complete,
                        180,
                        0.0,
                        LlmPhase::Attribution,
                        LlmCallPhase::SchemaRepair,
                    )
                    .await
                    .map_err(|error| {
                        let complete = usage_accounting_complete
                            && (usage.prompt_tokens > 0
                                || usage.completion_tokens > 0
                                || usage.provider_cost.is_some());
                        let mut result = ModelError::new(error, usage, complete);
                        result.model_usage = model_usage.clone();
                        result
                    })?;
                let second_identity =
                    require_attribution_identity(&second, model, expected_provider).map_err(
                        |error| ModelError::new(error, usage, usage_accounting_complete),
                    )?;
                raw_responses.push(second.content.clone());
                response_identities.push(second_identity);
                parse_atomic_attribution(&second.content).map_err(|_| {
                    let mut result = ModelError::new(
                        anyhow::Error::new(AtomicAttributionInvalidOutput),
                        usage,
                        usage_accounting_complete,
                    );
                    result.model_usage = model_usage.clone();
                    result
                })?
            }
        };
        Ok(AtomicAttributionReview {
            same_defect: verdict.same_defect,
            reason: verdict.reason,
            model_used: model.to_string(),
            provider_used: expected_provider.to_string(),
            response_identities,
            raw_responses,
            model_usage,
            usage_accounting_complete,
        })
    }

    async fn review_with_model(
        &self,
        model: &str,
        system: &str,
        user: &str,
        max_tokens: u32,
        route: ReviewRequestRoute,
        validate: &(
             dyn Fn(&ModelReview) -> std::result::Result<(), ReviewValidationFailure> + Send + Sync
         ),
    ) -> std::result::Result<ModelReview, ModelError> {
        let max_tokens = initial_review_output_tokens(model, max_tokens);
        let mut usage = Usage::default();
        let mut call_usage = Vec::new();
        let mut usage_accounting_complete = true;
        let mut model_incidents = Vec::new();
        let initial = self
            .review_chat(
                model,
                system,
                user,
                &mut usage,
                &mut call_usage,
                &mut usage_accounting_complete,
                max_tokens,
                route,
                LlmCallPhase::Initial,
            )
            .await;
        let content = match initial {
            Ok(content) => content,
            Err(e) => {
                let complete = usage_accounting_complete
                    && (usage.prompt_tokens > 0 || usage.completion_tokens > 0);
                let mut error = ModelError::new(e, usage, complete);
                error.model_usage = call_usage.clone();
                return Err(error);
            }
        };
        let mut repaired_schema = false;
        let parsed_initial = parse_review(&content);
        let raw = match parsed_initial {
            Ok(raw) => raw,
            Err(parse_err) => {
                eprintln!(
                    "postil: model {} review JSON validation failed shape={}",
                    log_text(model),
                    safe_review_output_shape(&content),
                );
                let incident = ModelIncident {
                    phase: ModelIncidentPhase::Review,
                    category: ModelIncidentCategory::InvalidOutput,
                    recovered: false,
                    recovery: None,
                };
                // One repair attempt: ask the same model to fix its own JSON.
                let parse_error = parse_err;
                let repair_user = self
                    .bounded_schema_repair_user(model, system, &content, &parse_error, max_tokens)
                    .map_err(|error| {
                        let mut error = ModelError::new(
                            error.context("review schema repair exceeded its context bound"),
                            usage,
                            usage_accounting_complete,
                        );
                        error.model_usage = call_usage.clone();
                        error.model_incidents.push(incident.clone());
                        error
                    })?;
                let repair_system = review_schema_repair_system(system);
                let repaired = match self
                    .review_chat(
                        model,
                        &repair_system,
                        &repair_user,
                        &mut usage,
                        &mut call_usage,
                        &mut usage_accounting_complete,
                        max_tokens,
                        route,
                        LlmCallPhase::SchemaRepair,
                    )
                    .await
                {
                    Ok(repaired) => repaired,
                    Err(error) => {
                        let mut error =
                            ModelError::new(error.context("JSON repair call failed"), usage, false);
                        error.model_usage = call_usage.clone();
                        error.model_incidents.push(incident);
                        return Err(error);
                    }
                };
                let parsed = parse_review(&repaired).map_err(|error| {
                    eprintln!(
                        "postil: model {} review JSON repair remained invalid shape={}",
                        log_text(model),
                        safe_review_output_shape(&repaired),
                    );
                    let mut error = ModelError::new(
                        anyhow!("model output invalid after repair: {error}"),
                        usage,
                        usage_accounting_complete,
                    );
                    error.model_incidents.push(incident.clone());
                    error.model_usage = call_usage.clone();
                    error
                })?;
                model_incidents.push(ModelIncident {
                    recovered: true,
                    recovery: Some(ModelIncidentRecovery::Repair),
                    ..incident
                });
                repaired_schema = true;
                parsed
            }
        };
        let mut review = into_review(raw, self.completed_call_model(model, &call_usage), usage);
        review.model_usage = call_usage.clone();
        review.model_incidents.append(&mut model_incidents);
        review.usage_accounting_complete = usage_accounting_complete;
        let mut correction_used = repaired_schema;
        if repaired_schema && review.findings.is_empty() && !review.summary.is_empty() {
            let mut error = ModelError::new(
                anyhow!("model output remained semantically contradictory after schema repair"),
                review.usage,
                review.usage_accounting_complete,
            );
            error.model_incidents = review.model_incidents;
            error.model_usage = review.model_usage;
            return Err(error);
        }

        // Semantic consistency retry: a summary that narrates risk next to an
        // empty findings array is the contract violation behind "clean status,
        // scary prose" reviews. Give the model one chance to either structure
        // the risk or retract it; if the contradiction survives, the caller
        // fails the review closed.
        if !repaired_schema && review.findings.is_empty() && !review.summary.is_empty() {
            correction_used = true;
            let incident_index = review.model_incidents.len();
            review.model_incidents.push(ModelIncident {
                phase: ModelIncidentPhase::Review,
                category: ModelIncidentCategory::InvalidOutput,
                recovered: false,
                recovery: None,
            });
            let retry_user = self
                .bounded_semantic_retry_user(model, system, user, &content, max_tokens)
                .map_err(|error| {
                    let mut error = ModelError::new(
                        error.context("review semantic retry exceeded its context bound"),
                        review.usage,
                        review.usage_accounting_complete,
                    );
                    error.model_usage = review.model_usage.clone();
                    error.model_incidents = review.model_incidents.clone();
                    error
                })?;
            let mut retry_usage = usage;
            match self
                .review_chat(
                    model,
                    system,
                    &retry_user,
                    &mut retry_usage,
                    &mut call_usage,
                    &mut usage_accounting_complete,
                    max_tokens,
                    route,
                    LlmCallPhase::SemanticRetry,
                )
                .await
            {
                Ok(retried) => {
                    review.usage = retry_usage;
                    review.model_usage = call_usage.clone();
                    review.usage_accounting_complete = usage_accounting_complete;
                    if let Ok(retried_raw) = parse_review(&retried) {
                        let mut candidate = into_review(
                            retried_raw,
                            self.completed_call_model(model, &call_usage),
                            retry_usage,
                        );
                        candidate.model_usage = call_usage.clone();
                        candidate.usage_accounting_complete = usage_accounting_complete;
                        let still_contradictory =
                            candidate.findings.is_empty() && !candidate.summary.is_empty();
                        if !still_contradictory {
                            review.model_incidents[incident_index].recovered = true;
                            review.model_incidents[incident_index].recovery =
                                Some(ModelIncidentRecovery::Repair);
                            candidate.model_incidents = review.model_incidents.clone();
                            review = candidate;
                        }
                    }
                }
                Err(_) => {
                    review.usage = retry_usage;
                    review.model_usage = call_usage.clone();
                    review.usage_accounting_complete = false;
                    if let Err(error) = self.remaining_budget(LlmPhase::Review) {
                        let mut error =
                            ModelError::new(error.context(ProviderError), retry_usage, false);
                        error.model_usage = call_usage.clone();
                        error.model_incidents = review.model_incidents;
                        return Err(error);
                    }
                }
            }

            // A model that repeats the contradiction is not a usable review.
            // Return an ordinary model failure so the configured cascade gets
            // a chance to recover before the caller emits an operational
            // result. Returning Ok here stopped the cascade at its weakest
            // model and turned harmless descriptive summaries into red gates.
            if review.findings.is_empty() && !review.summary.is_empty() {
                let mut error = ModelError::new(
                    anyhow!("model output remained semantically contradictory after retry"),
                    review.usage,
                    review.usage_accounting_complete,
                );
                error.model_incidents = review.model_incidents;
                error.model_usage = review.model_usage;
                return Err(error);
            }
        }

        if let Err(validation_failure) = validate(&review) {
            eprintln!(
                "postil: model {} output validation failed categories={}",
                log_text(model),
                validation_failure.safe_detail(),
            );
            if correction_used {
                let mut error = ModelError::new(
                    anyhow!(
                        "model output remained unusable after its correction call (validation categories: {})",
                        validation_failure.safe_detail()
                    ),
                    review.usage,
                    review.usage_accounting_complete,
                );
                error.model_usage = review.model_usage;
                error.model_incidents = review.model_incidents;
                return Err(error);
            }
            eprintln!(
                "postil: model {} returned unusable review content; requesting one semantic retry",
                log_text(model),
            );
            let retry_user = self
                .bounded_validation_retry_user(
                    model,
                    system,
                    user,
                    &content,
                    validation_failure.repair_detail(),
                    max_tokens,
                )
                .map_err(|error| {
                    let mut error = ModelError::new(
                        error.context("review validation retry exceeded its context bound"),
                        review.usage,
                        review.usage_accounting_complete,
                    );
                    error.model_usage = review.model_usage.clone();
                    error.model_incidents = review.model_incidents.clone();
                    error
                })?;
            let mut retry_usage = review.usage;
            let mut retry_accounting_complete = review.usage_accounting_complete;
            let retry = self
                .review_chat(
                    model,
                    system,
                    &retry_user,
                    &mut retry_usage,
                    &mut call_usage,
                    &mut retry_accounting_complete,
                    max_tokens,
                    route,
                    LlmCallPhase::SemanticRetry,
                )
                .await;
            let mut retry_safe_detail = "invalidJson=1".to_string();
            match retry {
                Ok(content) => match parse_review(&content) {
                    Ok(raw) => {
                        let mut candidate = into_review(
                            raw,
                            self.completed_call_model(model, &call_usage),
                            retry_usage,
                        );
                        candidate.model_usage = call_usage.clone();
                        candidate.model_incidents = review.model_incidents.clone();
                        candidate.usage_accounting_complete = retry_accounting_complete;
                        match validate(&candidate) {
                            Ok(()) => {
                                candidate.model_incidents.push(ModelIncident {
                                    phase: ModelIncidentPhase::Review,
                                    category: ModelIncidentCategory::InvalidOutput,
                                    recovered: true,
                                    recovery: Some(ModelIncidentRecovery::Repair),
                                });
                                return Ok(candidate);
                            }
                            Err(retry_failure) => {
                                retry_safe_detail = retry_failure.safe_detail().to_string();
                                eprintln!(
                                    "postil: model {} semantic retry remained unusable categories={}",
                                    log_text(model),
                                    retry_failure.safe_detail(),
                                );
                            }
                        }
                    }
                    Err(parse_error) => eprintln!(
                        "postil: model {} semantic retry returned invalid JSON: {} shape={}",
                        log_text(model),
                        log_text(&parse_error),
                        safe_review_output_shape(&content),
                    ),
                },
                Err(error) => {
                    let mut error = ModelError::new(
                        error.context("review validation retry failed"),
                        retry_usage,
                        false,
                    );
                    error.model_usage = call_usage;
                    error.model_incidents = review.model_incidents;
                    error.model_incidents.push(ModelIncident {
                        phase: ModelIncidentPhase::Review,
                        category: ModelIncidentCategory::InvalidOutput,
                        recovered: false,
                        recovery: None,
                    });
                    return Err(error);
                }
            }

            let mut error = ModelError::new(
                anyhow!(
                    "model output remained unusable after semantic retry (validation categories: {retry_safe_detail})"
                ),
                retry_usage,
                retry_accounting_complete,
            );
            error.model_usage = call_usage;
            error.model_incidents = review.model_incidents;
            return Err(error);
        }
        Ok(review)
    }

    async fn resolve_uncertainty_with_model(
        &self,
        model: &str,
        system: &str,
        user: &str,
    ) -> std::result::Result<UncertaintyResolutionReview, ModelError> {
        const MAX_TOKENS: u32 = 1_024;
        let mut usage = Usage::default();
        let mut call_usage = Vec::new();
        let mut usage_accounting_complete = true;
        let mut model_incidents = Vec::new();
        let content = self
            .chat_with_temperature(
                model,
                system,
                user,
                &mut usage,
                &mut call_usage,
                &mut usage_accounting_complete,
                MAX_TOKENS,
                0.0,
                LlmPhase::Resolution,
                LlmCallPhase::Initial,
            )
            .await
            .map_err(|error| {
                let complete = usage_accounting_complete
                    && (usage.prompt_tokens > 0 || usage.completion_tokens > 0);
                let mut error = ModelError::new(error, usage, complete);
                error.model_usage = call_usage.clone();
                error
            })?;
        let resolution = match parse_uncertainty_resolution(&content) {
            Ok(resolution) => resolution,
            Err(first_error) => {
                eprintln!(
                    "postil: uncertainty resolution output invalid; requesting one schema repair"
                );
                let invalid = truncate_utf8_bytes(&content, 16_384);
                let repair_system = uncertainty_resolution_repair_system(system);
                let repair_user = uncertainty_resolution_repair_user(user, invalid);
                let incident = ModelIncident {
                    phase: ModelIncidentPhase::Review,
                    category: ModelIncidentCategory::InvalidOutput,
                    recovered: false,
                    recovery: None,
                };
                let repaired = self
                    .chat_with_temperature(
                        model,
                        &repair_system,
                        &repair_user,
                        &mut usage,
                        &mut call_usage,
                        &mut usage_accounting_complete,
                        MAX_TOKENS,
                        0.0,
                        LlmPhase::Resolution,
                        LlmCallPhase::SchemaRepair,
                    )
                    .await
                    .map_err(|error| {
                        let complete = usage_accounting_complete
                            && (usage.prompt_tokens > 0 || usage.completion_tokens > 0);
                        let mut error = ModelError::new(error, usage, complete);
                        error.model_usage = call_usage.clone();
                        error.model_incidents.push(incident.clone());
                        error
                    })?;
                let resolution = parse_uncertainty_resolution(&repaired).map_err(|second_error| {
                    let mut error = ModelError::new(
                        anyhow!(
                            "uncertainty resolution output invalid after schema repair: {second_error} (first response: {first_error})"
                        ),
                        usage,
                        usage_accounting_complete,
                    );
                    error.model_incidents.push(incident.clone());
                    error.model_usage = call_usage.clone();
                    error
                })?;
                model_incidents.push(ModelIncident {
                    recovered: true,
                    recovery: Some(ModelIncidentRecovery::Repair),
                    ..incident
                });
                resolution
            }
        };
        Ok(UncertaintyResolutionReview {
            resolution: match resolution.resolution {
                RawUncertaintyDisposition::Confirmed => UncertaintyResolution::Confirmed,
                RawUncertaintyDisposition::Refuted => UncertaintyResolution::Refuted,
                RawUncertaintyDisposition::Unresolved => UncertaintyResolution::Unresolved,
            },
            revised_body: resolution.revised_body,
            evidence: resolution.evidence,
            model_used: self.completed_call_model(model, &call_usage).to_string(),
            usage,
            model_usage: call_usage,
            model_incidents,
            usage_accounting_complete,
        })
    }

    async fn compress_finding_with_model(
        &self,
        model: &str,
        system: &str,
        user: &str,
    ) -> std::result::Result<FindingCompressionReview, ModelError> {
        const MAX_TOKENS: u32 = 512;
        let mut usage = Usage::default();
        let mut call_usage = Vec::new();
        let mut usage_accounting_complete = true;
        let content = self
            .chat_with_temperature(
                model,
                system,
                user,
                &mut usage,
                &mut call_usage,
                &mut usage_accounting_complete,
                MAX_TOKENS,
                0.0,
                LlmPhase::Brevity,
                LlmCallPhase::Initial,
            )
            .await
            .map_err(|error| {
                let complete = usage_accounting_complete
                    && (usage.prompt_tokens > 0 || usage.completion_tokens > 0);
                let mut error = ModelError::new(error, usage, complete);
                error.model_usage = call_usage.clone();
                error
            })?;
        let compression = parse_finding_compression(&content).map_err(|error| {
            let mut model_error = ModelError::new(
                anyhow!("finding compression output invalid: {error}"),
                usage,
                usage_accounting_complete,
            );
            model_error.model_usage = call_usage.clone();
            model_error
        })?;
        Ok(FindingCompressionReview {
            body: compression.body,
            model_used: self.completed_call_model(model, &call_usage).to_string(),
            usage,
            model_usage: call_usage,
            model_incidents: Vec::new(),
            usage_accounting_complete,
        })
    }

    async fn score_with_model(
        &self,
        model: &str,
        system: &str,
        user: &str,
        expected_len: usize,
    ) -> std::result::Result<ScorerReview, ModelError> {
        let max_tokens = scorer_max_tokens(expected_len).ok_or_else(|| {
            ModelError::new(
                anyhow!(
                    "scorer input has {expected_len} findings; maximum is {SCORER_MAX_FINDINGS}"
                ),
                Usage::default(),
                true,
            )
        })?;
        let mut usage = Usage::default();
        let mut call_usage = Vec::new();
        let mut usage_accounting_complete = true;
        let mut model_incidents = Vec::new();
        let content = self
            .chat_with_temperature(
                model,
                system,
                user,
                &mut usage,
                &mut call_usage,
                &mut usage_accounting_complete,
                max_tokens,
                0.0,
                LlmPhase::Scorer { expected_len },
                LlmCallPhase::Initial,
            )
            .await
            .map_err(|e| {
                let complete = usage_accounting_complete
                    && (usage.prompt_tokens > 0 || usage.completion_tokens > 0);
                let mut error = ModelError::new(e, usage, complete);
                error.model_usage = call_usage.clone();
                error
            })?;
        let scores = match parse_scores(&content, expected_len) {
            Ok(scores) => scores,
            Err(first_error) => {
                eprintln!("postil: scorer output invalid; requesting one schema repair");
                let invalid = truncate_utf8_bytes(
                    &content,
                    max_tokens as usize * SCORER_REPAIR_BYTES_PER_OUTPUT_TOKEN,
                );
                let repair_system = scorer_repair_system(system);
                let repair_user = scorer_repair_user(user, invalid);
                let incident = ModelIncident {
                    phase: ModelIncidentPhase::Scorer,
                    category: ModelIncidentCategory::InvalidOutput,
                    recovered: false,
                    recovery: None,
                };
                let repaired = self
                    .chat_with_temperature(
                        model,
                        &repair_system,
                        &repair_user,
                        &mut usage,
                        &mut call_usage,
                        &mut usage_accounting_complete,
                        max_tokens,
                        0.0,
                        LlmPhase::Scorer { expected_len },
                        LlmCallPhase::SchemaRepair,
                    )
                    .await
                    .map_err(|error| {
                        let complete = usage_accounting_complete
                            && (usage.prompt_tokens > 0 || usage.completion_tokens > 0);
                        let mut error = ModelError::new(error, usage, complete);
                        error.model_usage = call_usage.clone();
                        error.model_incidents.push(incident.clone());
                        error
                    })?;
                let scores = parse_scores(&repaired, expected_len).map_err(|second_error| {
                    let mut error = ModelError::new(
                        anyhow!(
                            "scorer output invalid after schema repair: {second_error} (first response: {first_error})"
                        ),
                        usage,
                        usage_accounting_complete,
                    );
                    error.model_incidents.push(incident.clone());
                    error.model_usage = call_usage.clone();
                    error
                })?;
                model_incidents.push(ModelIncident {
                    recovered: true,
                    recovery: Some(ModelIncidentRecovery::Repair),
                    ..incident
                });
                scores
            }
        };
        Ok(ScorerReview {
            scores,
            model_used: self.completed_call_model(model, &call_usage).to_string(),
            usage,
            model_usage: call_usage,
            model_incidents,
            usage_accounting_complete,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn chat(
        &self,
        model: &str,
        system: &str,
        user: &str,
        usage: &mut Usage,
        call_usage: &mut Vec<ModelUsage>,
        usage_accounting_complete: &mut bool,
        max_tokens: u32,
        phase: LlmPhase,
        call_phase: LlmCallPhase,
    ) -> Result<String> {
        self.chat_with_temperature(
            model,
            system,
            user,
            usage,
            call_usage,
            usage_accounting_complete,
            max_tokens,
            0.1,
            phase,
            call_phase,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn review_chat(
        &self,
        model: &str,
        system: &str,
        user: &str,
        usage: &mut Usage,
        call_usage: &mut Vec<ModelUsage>,
        usage_accounting_complete: &mut bool,
        max_tokens: u32,
        route: ReviewRequestRoute,
        call_phase: LlmCallPhase,
    ) -> Result<String> {
        self.chat_inner(
            model,
            None,
            system,
            user,
            usage,
            call_usage,
            usage_accounting_complete,
            max_tokens,
            0.1,
            LlmPhase::Review,
            call_phase,
            Some(route),
        )
        .await
        .map(|success| success.content)
        .map_err(classify_chat_error)
    }

    #[allow(clippy::too_many_arguments)]
    async fn chat_with_temperature(
        &self,
        model: &str,
        system: &str,
        user: &str,
        usage: &mut Usage,
        call_usage: &mut Vec<ModelUsage>,
        usage_accounting_complete: &mut bool,
        max_tokens: u32,
        temperature: f64,
        phase: LlmPhase,
        call_phase: LlmCallPhase,
    ) -> Result<String> {
        self.chat_inner(
            model,
            None,
            system,
            user,
            usage,
            call_usage,
            usage_accounting_complete,
            max_tokens,
            temperature,
            phase,
            call_phase,
            None,
        )
        .await
        .map(|success| success.content)
        .map_err(classify_chat_error)
    }

    #[cfg(feature = "qualification-candidate")]
    #[allow(clippy::too_many_arguments)]
    async fn chat_attribution_with_temperature(
        &self,
        model: &str,
        expected_provider: &str,
        system: &str,
        user: &str,
        usage: &mut Usage,
        call_usage: &mut Vec<ModelUsage>,
        usage_accounting_complete: &mut bool,
        max_tokens: u32,
        temperature: f64,
        phase: LlmPhase,
        call_phase: LlmCallPhase,
    ) -> Result<ChatSuccess> {
        if let Some(global) = self.request_decorations.pinned_upstream_provider.as_deref() {
            ensure!(
                global == expected_provider,
                "qualification provider identity mismatch"
            );
        }
        self.chat_inner(
            model,
            Some(expected_provider),
            system,
            user,
            usage,
            call_usage,
            usage_accounting_complete,
            max_tokens,
            temperature,
            phase,
            call_phase,
            None,
        )
        .await
        .map_err(classify_chat_error)
    }

    /// Transport, HTTP envelope, and assistant-content handling. The caller
    /// classifies a valid response with unusable assistant content separately
    /// from provider and protocol failures.
    #[allow(clippy::too_many_arguments)]
    async fn chat_inner(
        &self,
        model: &str,
        expected_provider: Option<&str>,
        system: &str,
        user: &str,
        usage: &mut Usage,
        call_usage: &mut Vec<ModelUsage>,
        usage_accounting_complete: &mut bool,
        max_tokens: u32,
        temperature: f64,
        phase: LlmPhase,
        call_phase: LlmCallPhase,
        review_route: Option<ReviewRequestRoute>,
    ) -> Result<ChatSuccess> {
        let route_provider =
            expected_provider.or(self.request_decorations.pinned_upstream_provider.as_deref());
        // This mutable flag is stack-local state held through one exclusively
        // borrowed async call. Request retries run sequentially in this loop,
        // so updating it before continuing or returning needs no atomic type.
        let mut request_max_tokens = max_tokens;
        let mut body = self.request_body_with_provider(
            model,
            system,
            user,
            request_max_tokens,
            temperature,
            phase,
            expected_provider,
        );
        if matches!(phase, LlmPhase::Review | LlmPhase::Adjudication) {
            let retry_max_tokens = phase.exhausted_output_retry_max_tokens(model, max_tokens);
            let retry_body = self.request_body_with_provider(
                model,
                system,
                user,
                retry_max_tokens,
                temperature,
                phase,
                expected_provider,
            );
            self.ensure_review_request_fits_context(model, &retry_body, retry_max_tokens)?;
        }
        #[cfg(feature = "qualification-candidate")]
        if matches!(phase, LlmPhase::Attribution) {
            Self::ensure_atomic_attribution_request_size(&body)?;
        }
        let mut retries = 0u32;
        let mut empty_response_retries = 0u32;
        let mut exhausted_output_retries = 0u32;
        let mut attempt_timeout = self.request_timeout;
        let attempt_limit = if budgeted_review_retry(phase)
            && (self.review_deadline.is_some() || self.review_model_deadline.is_some())
        {
            MAX_REVIEW_TRANSPORT_ATTEMPTS_PER_CALL as u32
        } else {
            MAX_TRANSPORT_ATTEMPTS_PER_CALL as u32
        };
        loop {
            if matches!(phase, LlmPhase::Review | LlmPhase::Adjudication) {
                self.ensure_review_request_fits_context(model, &body, request_max_tokens)?;
            }
            let attempt = retries.saturating_add(1);
            let attempt_started_at = Instant::now();
            let remaining = self.remaining_budget(phase)?;
            let deadline_limited = remaining.is_some_and(|value| value <= attempt_timeout);
            let timeout = remaining.map_or(attempt_timeout, |value| value.min(attempt_timeout));
            eprintln!(
                "postil: llm attempt phase={} model={} attempt={}/{} timeout={} budget_remaining={}",
                phase.as_str(),
                log_text(model),
                retries + 1,
                attempt_limit,
                elapsed_text(timeout),
                remaining
                    .map(elapsed_text)
                    .unwrap_or_else(|| "unbounded".to_string()),
            );
            let response = match tokio::time::timeout(
                timeout,
                self.request_once_with_review_metadata(&body, review_route, call_phase),
            )
            .await
            {
                Ok(result) => result,
                Err(_) if deadline_limited => {
                    *usage_accounting_complete = false;
                    call_usage
                        .push(self.model_usage_event(model, phase, call_phase, attempt, None));
                    return Err(self.expired_budget_error(phase));
                }
                Err(_) => {
                    *usage_accounting_complete = false;
                    call_usage
                        .push(self.model_usage_event(model, phase, call_phase, attempt, None));
                    let wait = transient_retry_wait(None, phase, retries);
                    let remaining = self.remaining_budget(phase)?;
                    if transient_retry_affordable(phase, retries, wait, remaining) {
                        retries += 1;
                        eprintln!(
                            "postil: model {} hit a request timeout after {}, retrying in {} \
                             (retry {retries}/{attempt_limit}; budget_remaining={})",
                            log_text(model),
                            elapsed_text(attempt_started_at.elapsed()),
                            elapsed_text(wait),
                            remaining
                                .map(elapsed_text)
                                .unwrap_or_else(|| "unbounded".to_string())
                        );
                        self.sleep_with_captured_budget(phase, wait, remaining)
                            .await?;
                        attempt_timeout = self.timeout_retry_timeout;
                        continue;
                    }
                    return Err(RequestTimedOut.into());
                }
            };
            match response {
                Ok(response) => {
                    let mut summary = safe_response_summary(
                        &response.text,
                        self.request_decorations.api_format,
                        is_canonical_openrouter_base(&self.request_decorations.api_base)
                            || matches!(phase, LlmPhase::Attribution),
                    );
                    summary.failure_source = response.failure_source;
                    summary.failure_reason = response.failure_reason;
                    let elapsed = elapsed_text(attempt_started_at.elapsed());
                    // The authenticated gateway owns the model choice. Read its
                    // actual identifier separately from the redacted log summary.
                    let hosted_response_model = self
                        .stored_login_authority
                        .then(|| actual_response_identity(&response.text).0)
                        .flatten();
                    call_usage.push(self.model_usage_event(
                        hosted_response_model.as_deref().unwrap_or(model),
                        phase,
                        call_phase,
                        attempt,
                        summary.usage,
                    ));
                    if let Some(response_usage) = summary.usage
                        && let Err(error) = self.record_reported_usage(response_usage)
                    {
                        add_usage(usage, response_usage);
                        return Err(error);
                    }
                    // OpenRouter can commit HTTP 200 before generation fails.
                    // Error envelopes use the existing HTTP retry and accounting
                    // path; only successful completions require an identity echo.
                    let status = if response.status.is_success()
                        && self.request_decorations.api_format == ApiFormat::OpenaiCompatible
                    {
                        match openai_response_error_status(&response.text) {
                            Ok(status) => status.unwrap_or(response.status),
                            Err(error) => {
                                if matches!(phase, LlmPhase::Adjudication) {
                                    Self::adjudication_trace_for_call(
                                        adjudication_chat_record(
                                            &error,
                                            "attemptRejected",
                                            "endpointErrorContract",
                                            Some(attempt),
                                        ),
                                        call_phase,
                                    );
                                }
                                if let Some(response_usage) = summary.usage {
                                    add_usage(usage, response_usage);
                                } else {
                                    *usage_accounting_complete = false;
                                }
                                return Err(error);
                            }
                        }
                    } else {
                        response.status
                    };
                    if status.is_success() {
                        eprintln!(
                            "postil: llm response phase={} model={} attempt={} status={} elapsed={} bytes={} request_id={} response_id={} returned_model={} provider={} choices={} finish={} usage={} prompt_tokens={} completion_tokens={} reasoning_tokens={} category={}",
                            phase.as_str(),
                            log_text(model),
                            retries + 1,
                            response.status.as_u16(),
                            elapsed,
                            response.text.len(),
                            response.request_id.as_deref().unwrap_or("none"),
                            summary.response_id.as_deref().unwrap_or("none"),
                            summary.returned_model.as_deref().unwrap_or("none"),
                            summary.provider.as_deref().unwrap_or("none"),
                            summary
                                .choices
                                .map_or_else(|| "unknown".to_string(), |count| count.to_string()),
                            summary.finish_reason.as_deref().unwrap_or("none"),
                            if summary.usage.is_some() {
                                "present"
                            } else {
                                "missing"
                            },
                            summary.usage.map_or(0, |value| value.prompt_tokens),
                            summary.usage.map_or(0, |value| value.completion_tokens),
                            summary
                                .reasoning_tokens
                                .map_or_else(|| "unknown".to_string(), |value| value.to_string()),
                            summary.error_type.as_deref().unwrap_or("none"),
                        );
                        let actual_identity =
                            route_provider.map(|_| actual_response_identity(&response.text));
                        // A pinned route that answers without echoing its
                        // identity is as transient as a gateway 5xx: the
                        // response is never accepted, but the attempt is
                        // retried on the shared transient budget before the
                        // identity failure becomes terminal.
                        if let Some(expected_provider) = route_provider
                            && let Err(error) = validate_routed_response_identity(
                                actual_identity.as_ref(),
                                model,
                                expected_provider,
                            )
                        {
                            if matches!(phase, LlmPhase::Adjudication) {
                                Self::adjudication_trace_for_call(
                                    adjudication_chat_record(
                                        &error,
                                        "attemptRejected",
                                        "endpointContent",
                                        Some(attempt),
                                    ),
                                    call_phase,
                                );
                            }
                            if let Some(response_usage) = summary.usage {
                                add_usage(usage, response_usage);
                            } else {
                                *usage_accounting_complete = false;
                            }
                            if retries < TRANSIENT_RETRIES {
                                retries += 1;
                                let wait = provider_retry_delay(retries);
                                eprintln!(
                                    "postil: model {} returned a routed response whose identity echo is {} after {elapsed}, retrying in {} \
                                     (retry {retries}/{TRANSIENT_RETRIES})",
                                    log_text(model),
                                    error
                                        .downcast_ref::<AtomicAttributionIdentityFailure>()
                                        // Content-free wording: neither case
                                        // reveals response text.
                                        .map_or("unusable", |failure| match failure {
                                            AtomicAttributionIdentityFailure::Missing => {
                                                "missing"
                                            }
                                            AtomicAttributionIdentityFailure::Mismatch => {
                                                "mismatched"
                                            }
                                        }),
                                    elapsed_text(wait)
                                );
                                self.sleep_with_budget(phase, wait).await?;
                                attempt_timeout = self.request_timeout;
                                continue;
                            }
                            return Err(error);
                        }
                        let usage_before_parse = *usage;
                        match self.parse_response(&response.text, usage) {
                            Ok(content) => {
                                if let Some(reason) = successful_response_usage_issue(summary.usage)
                                {
                                    *usage_accounting_complete = false;
                                    eprintln!(
                                        "postil: llm usage accounting incomplete phase={} model={} attempt={} reason={reason}",
                                        phase.as_str(),
                                        log_text(model),
                                        retries + 1,
                                    );
                                }
                                return Ok(ChatSuccess {
                                    content,
                                    returned_model: actual_identity
                                        .as_ref()
                                        .and_then(|identity| identity.0.clone())
                                        .or(summary.returned_model),
                                    provider: actual_identity
                                        .and_then(|identity| identity.1)
                                        .or(summary.provider),
                                });
                            }
                            Err(error) => {
                                if matches!(phase, LlmPhase::Adjudication) {
                                    Self::adjudication_trace_for_call(
                                        adjudication_chat_record(
                                            &error,
                                            "attemptRejected",
                                            "endpointContent",
                                            Some(attempt),
                                        ),
                                        call_phase,
                                    );
                                }
                                let parse_added_usage = usage.prompt_tokens
                                    != usage_before_parse.prompt_tokens
                                    || usage.completion_tokens
                                        != usage_before_parse.completion_tokens
                                    || usage.cost_micros != usage_before_parse.cost_micros;
                                if !parse_added_usage && let Some(response_usage) = summary.usage {
                                    add_usage(usage, response_usage);
                                }
                                if summary.usage.is_none() {
                                    *usage_accounting_complete = false;
                                }
                                let expanded_max_tokens = phase
                                    .exhausted_output_retry_max_tokens(model, request_max_tokens);
                                let exhausted_output_budget = summary.finish_reason.as_deref()
                                    == Some("length")
                                    && expanded_max_tokens > request_max_tokens;
                                if exhausted_output_budget
                                    && exhausted_output_retries < EXHAUSTED_OUTPUT_RETRIES
                                    && retries < TRANSIENT_RETRIES
                                {
                                    let expanded_body = self.request_body_with_provider(
                                        model,
                                        system,
                                        user,
                                        expanded_max_tokens,
                                        temperature,
                                        phase,
                                        expected_provider,
                                    );
                                    if matches!(phase, LlmPhase::Review | LlmPhase::Adjudication) {
                                        self.ensure_review_request_fits_context(
                                            model,
                                            &expanded_body,
                                            expanded_max_tokens,
                                        )?;
                                    }
                                    retries += 1;
                                    exhausted_output_retries += 1;
                                    let wait = provider_retry_delay(retries);
                                    eprintln!(
                                        "postil: model {} exhausted {request_max_tokens} output tokens after {elapsed}, retrying the complete request with {expanded_max_tokens} tokens in {} (output retry {exhausted_output_retries}/{EXHAUSTED_OUTPUT_RETRIES}; retry {retries}/{TRANSIENT_RETRIES})",
                                        log_text(model),
                                        elapsed_text(wait),
                                    );
                                    request_max_tokens = expanded_max_tokens;
                                    body = expanded_body;
                                    self.sleep_with_budget(phase, wait).await?;
                                    attempt_timeout = self
                                        .request_timeout
                                        .min(Duration::from_secs(TIMEOUT_RETRY_CAP_SECS));
                                    continue;
                                }
                                if error
                                    .downcast_ref::<ModelContentFailure>()
                                    .is_some_and(ModelContentFailure::retryable_empty)
                                    && empty_response_retries < EMPTY_RESPONSE_RETRIES
                                    && retries < TRANSIENT_RETRIES
                                {
                                    retries += 1;
                                    empty_response_retries += 1;
                                    let wait = provider_retry_delay(retries);
                                    eprintln!(
                                        "postil: model {} returned empty content after {elapsed}, retrying in {} (empty retry {empty_response_retries}/{EMPTY_RESPONSE_RETRIES}; retry {retries}/{TRANSIENT_RETRIES})",
                                        log_text(model),
                                        elapsed_text(wait),
                                    );
                                    self.sleep_with_budget(phase, wait).await?;
                                    attempt_timeout = self.request_timeout.min(
                                        Duration::from_secs(EMPTY_RESPONSE_RETRY_TIMEOUT_SECS),
                                    );
                                    continue;
                                }
                                return Err(error);
                            }
                        }
                    }
                    eprintln!(
                        "postil: llm response phase={} model={} attempt={} status={} upstream_status={} elapsed={} request_id={} category={} failure_source={} failure_reason={} usage={}",
                        phase.as_str(),
                        log_text(model),
                        retries + 1,
                        response.status.as_u16(),
                        status.as_u16(),
                        elapsed,
                        response.request_id.as_deref().unwrap_or("none"),
                        summary.error_type.as_deref().unwrap_or("unclassified"),
                        summary.failure_source.unwrap_or("unattributed"),
                        summary.failure_reason.unwrap_or("none"),
                        if summary.usage.is_some() {
                            "present"
                        } else {
                            "missing"
                        },
                    );
                    if let Some(response_usage) = summary.usage {
                        add_usage(usage, response_usage);
                    } else {
                        *usage_accounting_complete = false;
                    }
                    if timeout_status(status.as_u16()) {
                        let retry_after = response.retry_after;
                        let wait = transient_retry_wait(retry_after, phase, retries);
                        let remaining = self.remaining_budget(phase)?;
                        if transient_retry_affordable(phase, retries, wait, remaining)
                            && retry_after
                                .is_none_or(|_| provider_retry_after_affordable(wait, remaining))
                        {
                            retries += 1;
                            eprintln!(
                                "postil: model {} returned timeout HTTP {status} after {}, retrying in {} \
                                 (retry {retries}/{attempt_limit}; budget_remaining={})",
                                log_text(model),
                                elapsed_text(attempt_started_at.elapsed()),
                                elapsed_text(wait),
                                remaining
                                    .map(elapsed_text)
                                    .unwrap_or_else(|| "unbounded".to_string())
                            );
                            self.sleep_with_captured_budget(phase, wait, remaining)
                                .await?;
                            attempt_timeout = self.timeout_retry_timeout;
                            continue;
                        }
                    }
                    if timeout_status(status.as_u16()) {
                        let detail = provider_http_status_detail(
                            status,
                            &summary,
                            response.request_id.as_deref(),
                        );
                        return Err(anyhow::Error::new(ProviderHttpFailure(status)).context(detail));
                    }
                    if retryable_status(status.as_u16()) {
                        let retry_after = response.retry_after;
                        let wait = transient_retry_wait(retry_after, phase, retries);
                        let remaining = self.remaining_budget(phase)?;
                        if transient_retry_affordable(phase, retries, wait, remaining)
                            && retry_after
                                .is_none_or(|_| provider_retry_after_affordable(wait, remaining))
                        {
                            retries += 1;
                            eprintln!(
                                "postil: model {} returned retryable HTTP {status} after {}, retrying in {} \
                                 (retry {retries}/{attempt_limit}; budget_remaining={})",
                                log_text(model),
                                elapsed_text(attempt_started_at.elapsed()),
                                elapsed_text(wait),
                                remaining
                                    .map(elapsed_text)
                                    .unwrap_or_else(|| "unbounded".to_string())
                            );
                            self.sleep_with_captured_budget(phase, wait, remaining)
                                .await?;
                            attempt_timeout = self.request_timeout;
                            continue;
                        }
                    }
                    return Err(anyhow::Error::new(ProviderHttpFailure(status)).context(
                        provider_http_status_detail(
                            status,
                            &summary,
                            response.request_id.as_deref(),
                        ),
                    ));
                }
                Err(error) if reqwest_error(&error).is_some_and(reqwest::Error::is_timeout) => {
                    *usage_accounting_complete = false;
                    call_usage
                        .push(self.model_usage_event(model, phase, call_phase, attempt, None));
                    let wait = transient_retry_wait(None, phase, retries);
                    let remaining = self.remaining_budget(phase)?;
                    if transient_retry_affordable(phase, retries, wait, remaining) {
                        retries += 1;
                        eprintln!(
                            "postil: model {} hit a request timeout after {}, retrying in {} \
                             (retry {retries}/{attempt_limit}; budget_remaining={})",
                            log_text(model),
                            elapsed_text(attempt_started_at.elapsed()),
                            elapsed_text(wait),
                            remaining
                                .map(elapsed_text)
                                .unwrap_or_else(|| "unbounded".to_string())
                        );
                        self.sleep_with_captured_budget(phase, wait, remaining)
                            .await?;
                        attempt_timeout = self.timeout_retry_timeout;
                        continue;
                    }
                    return Err(RequestTimedOut.into());
                }
                Err(error) if reqwest_error(&error).is_some_and(reqwest::Error::is_connect) => {
                    *usage_accounting_complete = false;
                    call_usage
                        .push(self.model_usage_event(model, phase, call_phase, attempt, None));
                    let wait = transient_retry_wait(None, phase, retries);
                    let remaining = self.remaining_budget(phase)?;
                    if transient_retry_affordable(phase, retries, wait, remaining) {
                        retries += 1;
                        eprintln!(
                            "postil: model {} hit a retryable connection error after {}, retrying in {} \
                             (retry {retries}/{attempt_limit}; budget_remaining={})",
                            log_text(model),
                            elapsed_text(attempt_started_at.elapsed()),
                            elapsed_text(wait),
                            remaining
                                .map(elapsed_text)
                                .unwrap_or_else(|| "unbounded".to_string())
                        );
                        self.sleep_with_captured_budget(phase, wait, remaining)
                            .await?;
                        attempt_timeout = self.request_timeout;
                        continue;
                    }
                    return Err(error.context("request to model endpoint failed"));
                }
                Err(error) if error.downcast_ref::<ProviderAdmissionFailure>().is_some() => {
                    return Err(error);
                }
                Err(error) => {
                    *usage_accounting_complete = false;
                    call_usage
                        .push(self.model_usage_event(model, phase, call_phase, attempt, None));
                    return Err(error.context("request to model endpoint failed"));
                }
            }
        }
    }

    #[cfg(feature = "qualification-candidate")]
    fn ensure_atomic_attribution_request_size(body: &serde_json::Value) -> Result<()> {
        let bytes =
            serde_json::to_vec(body).context("serialize atomic attribution provider request")?;
        if bytes.len() > crate::attribution::MAX_PROVIDER_REQUEST_BYTES {
            return Err(anyhow::Error::new(AtomicAttributionRequestTooLarge));
        }
        Ok(())
    }

    fn request_body(
        &self,
        model: &str,
        system: &str,
        user: &str,
        max_tokens: u32,
        temperature: f64,
        phase: LlmPhase,
    ) -> serde_json::Value {
        self.request_body_with_provider(model, system, user, max_tokens, temperature, phase, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn request_body_with_provider(
        &self,
        model: &str,
        system: &str,
        user: &str,
        max_tokens: u32,
        temperature: f64,
        phase: LlmPhase,
        expected_provider: Option<&str>,
    ) -> serde_json::Value {
        self.request_decorations.request_body(
            model,
            system,
            user,
            max_tokens,
            temperature,
            phase,
            expected_provider,
        )
    }

    fn parse_response(&self, text: &str, usage: &mut Usage) -> Result<String> {
        match self.request_decorations.api_format {
            ApiFormat::OpenaiCompatible => {
                let parsed: ChatResponse = serde_json::from_str(text)
                    .map_err(|_| anyhow::Error::new(ModelContentFailure::Malformed))?;
                if let Some(u) = parsed.usage {
                    add_response_usage(
                        usage,
                        u.prompt_tokens.unwrap_or(0),
                        u.completion_tokens.unwrap_or(0),
                        u.cost.and_then(|raw| ProviderCost::parse(raw.get())),
                    );
                }
                if let Some(status) = openai_response_error_status(text)? {
                    return Err(anyhow::Error::new(ProviderHttpFailure(status)));
                }
                let choice = parsed
                    .choices
                    .into_iter()
                    .next()
                    .ok_or_else(|| anyhow::Error::new(ModelContentFailure::MissingChoices))?;
                if let Some(reason) = choice.finish_reason.as_deref()
                    && reason != "stop"
                {
                    return Err(anyhow::Error::new(ModelContentFailure::NonTerminal {
                        reason: reason.to_string(),
                    }));
                }
                let content = choice
                    .message
                    .content
                    .filter(|content| !content.trim().is_empty())
                    .ok_or_else(|| anyhow::Error::new(ModelContentFailure::Empty))?;
                let reason = choice
                    .finish_reason
                    .unwrap_or_else(|| "missing finish_reason".to_string());
                if reason != "stop" {
                    return Err(anyhow::Error::new(ModelContentFailure::NonTerminal {
                        reason,
                    }));
                }
                Ok(content)
            }
            ApiFormat::Anthropic => {
                let parsed: AnthropicResponse = serde_json::from_str(text)
                    .map_err(|_| anyhow::Error::new(ModelContentFailure::Malformed))?;
                if let Some(u) = parsed.usage {
                    usage.prompt_tokens += u.input_tokens.unwrap_or(0);
                    usage.completion_tokens += u.output_tokens.unwrap_or(0);
                }
                let stop_reason = parsed
                    .stop_reason
                    .clone()
                    .unwrap_or_else(|| "missing stop_reason".to_string());
                let content = parsed
                    .content
                    .into_iter()
                    .filter(|block| block.kind == "text")
                    .filter_map(|block| block.text)
                    .collect::<Vec<_>>()
                    .join("\n");
                if content.is_empty() {
                    Err(anyhow::Error::new(ModelContentFailure::Empty))
                } else if !matches!(stop_reason.as_str(), "end_turn" | "stop_sequence") {
                    Err(anyhow::Error::new(ModelContentFailure::NonTerminal {
                        reason: stop_reason,
                    }))
                } else {
                    Ok(content)
                }
            }
        }
    }

    async fn request_once(&self, body: &serde_json::Value) -> Result<ModelHttpResponse> {
        self.request_once_with_review_metadata(body, None, LlmCallPhase::Initial)
            .await
    }

    async fn request_once_with_review_metadata(
        &self,
        body: &serde_json::Value,
        review_route: Option<ReviewRequestRoute>,
        call_phase: LlmCallPhase,
    ) -> Result<ModelHttpResponse> {
        self.reserve_provider_attempt(body)
            .context(ProviderAdmissionFailure)?;
        let http = self.http_client()?;
        let mut request = match self.request_decorations.api_format {
            ApiFormat::OpenaiCompatible => {
                let url = format!("{}/chat/completions", self.request_api_base);
                http.post(&url)
                    .bearer_auth(&self.api_key)
                    .header("HTTP-Referer", "https://postil.dev")
                    .header("X-Title", "Postil")
            }
            ApiFormat::Anthropic => {
                let url = format!("{}/messages", self.request_api_base);
                http.post(&url)
                    .header("x-api-key", &self.api_key)
                    .header("anthropic-version", ANTHROPIC_VERSION)
            }
        };
        if let Some(auth) = &self.endpoint_auth {
            request = request.header(auth.name.clone(), auth.value.clone());
        }
        let canonical_openrouter = is_canonical_openrouter_base(&self.request_decorations.api_base);
        if canonical_openrouter {
            request = request.header("X-OpenRouter-Metadata", "enabled");
        }
        if let Some(route) = review_route {
            request = request
                .header("X-Postil-Review-Route", route.as_str())
                .header("X-Postil-Review-Call-Phase", call_phase.as_str());
        }
        let mut response = request.json(body).send().await?;
        let status = response.status();
        let retry_after = retry_after_duration(response.headers());
        let request_id = safe_request_id(response.headers(), canonical_openrouter);
        let failure_source = safe_postil_failure_source(response.headers());
        let failure_reason = safe_postil_failure_reason(response.headers());
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                bytes.len().saturating_add(chunk.len()) <= MAX_MODEL_RESPONSE_BYTES,
                "model response exceeded the {MAX_MODEL_RESPONSE_BYTES} byte hard cap"
            );
            bytes.extend_from_slice(&chunk);
        }
        let text = String::from_utf8(bytes).context("model endpoint returned non-UTF-8 body")?;
        Ok(ModelHttpResponse {
            status,
            text,
            retry_after,
            request_id,
            failure_source,
            failure_reason,
        })
    }

    fn reserve_provider_attempt(&self, body: &serde_json::Value) -> Result<()> {
        let input_bytes = serialized_provider_request_bytes(
            body,
            "serializing model request immediately before provider contact",
        )?;
        let output_tokens = body
            .get("max_tokens")
            .or_else(|| body.get("max_completion_tokens"))
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .ok_or_else(|| anyhow!("model request is missing a bounded output token limit"))?;
        let projected_cost_micros = if let Some(bounds) =
            &self.request_decorations.hosted_price_bounds
        {
            let model = body
                .get("model")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow!("hosted model request is missing its model identifier"))?;
            let bound = bounds
                .get(model)
                .ok_or_else(|| anyhow!("hosted model {model:?} has no admitted price bound"))?;
            projected_request_cost_micros(input_bytes, output_tokens, bound)?
        } else {
            0
        };
        // Every input token consumes at least one byte of serialized request
        // content, so the byte count is a conservative upper bound on input
        // tokens. Keep the byte and output-token counters separate for their
        // individual caps, and combine only this explicit token upper bound for
        // the aggregate spend cap. Reserving before the network call means
        // retries, repairs, scorer calls, and concurrent consensus calls cannot
        // cross any cap between check/use.
        let token_exposure_upper_bound = input_bytes
            .checked_add(output_tokens)
            .ok_or_else(|| anyhow!("model request token exposure overflowed"))?;
        let mut admission = self
            .admission
            .lock()
            .map_err(|_| anyhow!("model admission lock is poisoned"))?;
        let attempts = admission
            .attempts
            .checked_add(1)
            .ok_or_else(|| anyhow!("model provider attempt count overflowed"))?;
        let total_input = admission
            .input_bytes
            .checked_add(input_bytes)
            .ok_or_else(|| anyhow!("model provider input byte count overflowed"))?;
        let total_output = admission
            .output_token_exposure
            .checked_add(output_tokens)
            .ok_or_else(|| anyhow!("model provider output exposure overflowed"))?;
        let total_token_exposure = admission
            .token_exposure_upper_bound
            .checked_add(token_exposure_upper_bound)
            .ok_or_else(|| anyhow!("model provider spend exposure overflowed"))?;
        let total_projected_cost = admission
            .projected_cost_exposure_micros
            .max(admission.reported_cost_micros)
            .checked_add(projected_cost_micros)
            .ok_or_else(|| anyhow!("model provider projected cost exposure overflowed"))?;
        if self.request_decorations.hosted_price_bounds.is_some() {
            ensure!(
                admission.reported_token_spend < MAX_REPORTED_TOKEN_SPEND,
                "model token spend exhausted the {MAX_REPORTED_TOKEN_SPEND} token hard cap"
            );
            ensure!(
                attempts <= MAX_PROVIDER_ATTEMPTS,
                "model provider attempt hard cap ({MAX_PROVIDER_ATTEMPTS}) exceeded"
            );
            ensure!(
                total_input <= MAX_PROVIDER_INPUT_BYTES,
                "model provider input hard cap ({MAX_PROVIDER_INPUT_BYTES} bytes) exceeded"
            );
            ensure!(
                total_output <= MAX_PROVIDER_OUTPUT_TOKEN_EXPOSURE,
                "model provider output exposure hard cap ({MAX_PROVIDER_OUTPUT_TOKEN_EXPOSURE} tokens) exceeded"
            );
            ensure!(
                total_token_exposure <= MAX_PROVIDER_TOKEN_EXPOSURE,
                "model token exposure exceeded the {MAX_PROVIDER_TOKEN_EXPOSURE} token hard cap"
            );
            ensure!(
                total_projected_cost <= HOSTED_OPERATION_COST_CAP_MICROS,
                "model provider projected cost exposure exceeded the {HOSTED_OPERATION_COST_CAP_MICROS} micro-dollar hosted operation cap"
            );
        }
        admission.attempts = attempts;
        admission.input_bytes = total_input;
        admission.output_token_exposure = total_output;
        admission.token_exposure_upper_bound = total_token_exposure;
        admission.projected_cost_exposure_micros = total_projected_cost;
        Ok(())
    }

    fn record_reported_usage(&self, usage: Usage) -> Result<()> {
        let tokens = usage
            .prompt_tokens
            .checked_add(usage.completion_tokens)
            .and_then(|value| usize::try_from(value).ok())
            .ok_or_else(|| anyhow!("model provider reported token count overflowed"))?;
        let mut admission = self
            .admission
            .lock()
            .map_err(|_| anyhow!("model admission lock is poisoned"))?;
        let total_tokens = admission
            .reported_token_spend
            .checked_add(tokens)
            .ok_or_else(|| anyhow!("model provider reported token spend overflowed"))?;
        let total_cost = admission
            .reported_cost_micros
            .checked_add(
                usage
                    .provider_cost
                    .and_then(ProviderCost::micros_ceiling)
                    .unwrap_or(0),
            )
            .ok_or_else(|| anyhow!("model provider reported cost overflowed"))?;
        if self.request_decorations.hosted_price_bounds.is_some() {
            ensure!(
                total_tokens <= MAX_REPORTED_TOKEN_SPEND,
                "model token spend exceeded the {MAX_REPORTED_TOKEN_SPEND} token hard cap"
            );
            ensure!(
                total_cost <= HOSTED_OPERATION_COST_CAP_MICROS,
                "model provider cost exceeded the {} micro-dollar hard cap",
                HOSTED_OPERATION_COST_CAP_MICROS
            );
        }
        admission.reported_token_spend = total_tokens;
        admission.reported_cost_micros = total_cost;
        Ok(())
    }

    fn http_client(&self) -> Result<reqwest::Client> {
        let mut client = self
            .http
            .lock()
            .map_err(|_| anyhow!("model provider HTTP client lock is poisoned"))?;
        if let Some(client) = client.as_ref() {
            return Ok(client.clone());
        }
        let built = secure_http_client(&self.request_api_base)?;
        *client = Some(built.clone());
        Ok(built)
    }

    fn for_review_model_operation(&self) -> Self {
        let mut client = self.clone();
        client.review_model_deadline = self
            .scheduled_review_model_slot()
            .and_then(|timeout| Instant::now().checked_add(timeout));
        client
    }

    /// The slot one model operation may run for.
    ///
    /// Preflight divides the remaining phase budget across the admitted waves.
    /// Each operation shares its slot with retries and correction calls.
    /// Before preflight, the configured default slot applies.
    fn scheduled_review_model_slot(&self) -> Option<Duration> {
        let base = self.review_model_timeout?;
        match self.review_model_slot_secs.load(Ordering::Relaxed) {
            0 => Some(base),
            seconds => Some(Duration::from_secs(seconds)),
        }
    }

    fn ensure_hosted_review_schedule(
        &self,
        cfg: &Config,
        batch_count: usize,
        planner: bool,
        batch_concurrency: usize,
    ) -> Result<()> {
        let Some(slot) = self.review_model_timeout else {
            return Ok(());
        };
        ensure!(
            batch_concurrency > 0,
            "hosted review concurrency must be positive"
        );
        let model_count = planned_review_models(cfg).len();
        ensure!(model_count > 0, "hosted review has no admitted model");
        let sequential_models = if cfg.consensus > 1 { 1 } else { model_count };
        let waves = batch_count.div_ceil(batch_concurrency);
        let review_model_operations = waves
            .checked_mul(sequential_models)
            .and_then(|value| value.checked_add(if planner { model_count } else { 0 }))
            .context("hosted review schedule operation count overflowed")?;
        let operations = u32::try_from(review_model_operations)
            .context("hosted review schedule operation count exceeds duration range")?;
        ensure!(
            operations > 0,
            "hosted review schedule has no model operations"
        );
        let minimum_slot = slot.min(RETRY_ATTEMPT_RESERVE);
        let required = minimum_slot
            .checked_mul(operations)
            .context("hosted review schedule duration overflowed")?;
        let remaining = self
            .review_deadline
            .and_then(|deadline| deadline.checked_duration_since(Instant::now()))
            .context("hosted review phase deadline has already elapsed")?;
        let available = remaining
            .checked_sub(Duration::from_secs(
                crate::review::HOSTED_REVIEW_SCHEDULING_RESERVE_SECS,
            ))
            .context("hosted review phase has no scheduling reserve")?;
        ensure!(
            required <= available,
            "hosted review schedule needs {} across {review_model_operations} sequential model operations and {waves} batch waves at concurrency {batch_concurrency}, but only {} remains before the review deadline after its scheduling reserve; no provider request was made",
            elapsed_text(required),
            elapsed_text(available),
        );
        let scheduled = Duration::from_secs(available.as_secs() / u64::from(operations))
            .min(self.request_timeout);
        self.review_model_slot_secs
            .store(scheduled.as_secs(), Ordering::Relaxed);
        Ok(())
    }

    fn remaining_budget(&self, phase: LlmPhase) -> Result<Option<Duration>> {
        let phase_deadline = match phase {
            LlmPhase::Planner | LlmPhase::Review => self.review_deadline,
            LlmPhase::Resolution
            | LlmPhase::Brevity
            | LlmPhase::Scorer { .. }
            | LlmPhase::Adjudication
            | LlmPhase::Attribution => self.scorer_deadline.or(self.total_deadline),
            LlmPhase::Total => self.total_deadline,
        };
        let deadline = if matches!(phase, LlmPhase::Planner | LlmPhase::Review) {
            match (phase_deadline, self.review_model_deadline) {
                (Some(phase), Some(model)) => Some(phase.min(model)),
                (deadline, None) | (None, deadline) => deadline,
            }
        } else {
            phase_deadline
        };
        let Some(deadline) = deadline else {
            return Ok(None);
        };
        deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .map(Some)
            .ok_or_else(|| self.expired_budget_error(phase))
    }

    fn expired_budget_error(&self, phase: LlmPhase) -> anyhow::Error {
        if matches!(phase, LlmPhase::Planner | LlmPhase::Review)
            && self
                .review_model_deadline
                .is_some_and(|model| self.review_deadline.is_none_or(|review| model < review))
        {
            RequestTimedOut.into()
        } else {
            DeadlineExceeded(phase).into()
        }
    }

    async fn sleep_with_budget(&self, phase: LlmPhase, duration: Duration) -> Result<()> {
        let remaining = self.remaining_budget(phase)?;
        self.sleep_with_captured_budget(phase, duration, remaining)
            .await
    }

    async fn sleep_with_captured_budget(
        &self,
        phase: LlmPhase,
        duration: Duration,
        remaining: Option<Duration>,
    ) -> Result<()> {
        let Some(remaining) = remaining else {
            tokio::time::sleep(duration).await;
            return Ok(());
        };
        if remaining <= duration {
            return Err(self.expired_budget_error(phase));
        }
        tokio::time::sleep(duration).await;
        Ok(())
    }
}

fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

fn qualification_request_api_base(canonical_api_base: &str) -> Result<String> {
    let qualification_candidate = {
        #[cfg(feature = "qualification-candidate")]
        {
            crate::config::qualification_candidate_mode()
        }
        #[cfg(not(feature = "qualification-candidate"))]
        {
            false
        }
    };
    let release_screen = is_canonical_openrouter_base(canonical_api_base)
        && std::env::var_os("POSTIL_BENCH_SCREEN_PROFILE").is_some()
        && env_flag("POSTIL_BENCH_REQUIRE_HOSTED_PROVIDER_PRIVACY");
    if (qualification_candidate || release_screen)
        && let Some(raw) = std::env::var_os(QUALIFICATION_CAPTURE_API_BASE_ENV)
    {
        let raw = raw
            .into_string()
            .map_err(|_| anyhow!("benchmark capture API base must be UTF-8"))?;
        let url = reqwest::Url::parse(&raw)
            .context("benchmark capture API base must be an absolute URL")?;
        let loopback = url
            .host_str()
            .and_then(|host| host.parse::<std::net::IpAddr>().ok())
            .is_some_and(|address| address.is_loopback());
        ensure!(
            url.scheme() == "http"
                && loopback
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "benchmark capture API base must be an HTTP loopback URL without credentials, query, or fragment"
        );
        return Ok(raw.trim_end_matches('/').to_string());
    }
    Ok(canonical_api_base.trim_end_matches('/').to_string())
}

fn consensus_is_incomplete(hosted: bool, completed: usize, required: usize) -> bool {
    hosted && completed != required
}

fn apply_openrouter_privacy(body: &mut serde_json::Value, required: bool) {
    if required {
        body["provider"] = json!({
            "data_collection": "deny",
            "zdr": true,
            "allow_fallbacks": true,
        });
    }
}

fn apply_openrouter_provider_pin(body: &mut serde_json::Value, expected_provider: &str) {
    let provider = body
        .as_object_mut()
        .expect("model request body is an object")
        .entry("provider")
        .or_insert_with(|| json!({}));
    let provider = provider
        .as_object_mut()
        .expect("provider routing configuration is an object");
    provider.insert("order".to_string(), json!([expected_provider]));
    provider.insert("allow_fallbacks".to_string(), json!(false));
}

fn apply_openrouter_price_ceiling(body: &mut serde_json::Value, bound: &ModelPriceBound) {
    let provider = body
        .as_object_mut()
        .expect("model request body is an object")
        .entry("provider")
        .or_insert_with(|| json!({}));
    let provider = provider
        .as_object_mut()
        .expect("provider routing configuration is an object");
    provider.insert(
        "max_price".to_string(),
        json!({
            "prompt": bound.input_micros_per_million_tokens as f64 / 1_000_000.0,
            "completion": bound.output_micros_per_million_tokens as f64 / 1_000_000.0,
        }),
    );
}

fn apply_openrouter_reasoning(body: &mut serde_json::Value, effort: ReasoningEffort) {
    body["reasoning"] = json!({ "effort": effort.as_str() });
}

fn apply_anthropic_reasoning(body: &mut serde_json::Value, effort: ReasoningEffort) {
    match effort {
        ReasoningEffort::None => {
            body["thinking"] = json!({ "type": "disabled" });
        }
        ReasoningEffort::Minimal => {
            unreachable!("Anthropic minimal effort is rejected while resolving request settings")
        }
        _ => {
            if body
                .get("temperature")
                .and_then(serde_json::Value::as_f64)
                .is_some_and(|temperature| temperature != 1.0)
            {
                body.as_object_mut()
                    .expect("Anthropic request body is an object")
                    .remove("temperature");
            }
            body["output_config"] = json!({ "effort": effort.as_str() });
        }
    }
}

fn apply_openrouter_scorer_contract(
    body: &mut serde_json::Value,
    expected_len: usize,
    pinned_provider: Option<&str>,
) {
    debug_assert!(expected_len <= SCORER_MAX_FINDINGS);
    // Strict scorer routing requires every request parameter to be supported
    // by the selected endpoint. Reasoning endpoints expose their output limit
    // through `reasoning.effort`. Azure names the output limit
    // `max_completion_tokens`; portable OpenRouter routes and OpenAI use
    // `max_tokens`. Only rewrite the field for an explicitly pinned Azure
    // route, because `require_parameters` otherwise removes endpoints that
    // correctly advertise only the portable parameter.
    // A redundant temperature would disqualify both endpoint families.
    apply_openrouter_strict_output_limit(body, "scorer", pinned_provider);
    let provider = body
        .as_object_mut()
        .expect("model request body is an object")
        .entry("provider")
        .or_insert_with(|| json!({}));
    provider
        .as_object_mut()
        .expect("provider routing configuration is an object")
        .insert("require_parameters".to_string(), json!(true));
    // A disabled reasoning request has no reasoning payload to exclude. Keep
    // that provider contract minimal instead of sending redundant controls.
    if body["reasoning"]["effort"] != "none" {
        body["reasoning"]["exclude"] = json!(true);
    }
    body["response_format"] = json!({
        "type": "json_schema",
        "json_schema": {
            "name": "postil_finding_scores",
            "strict": true,
            "schema": {
                "type": "object",
                "properties": {
                    "scores": {
                        "type": "array",
                        "minItems": expected_len,
                        "maxItems": expected_len,
                        "items": {
                            "type": "object",
                            "properties": {
                                "confidence": {
                                    "type": "number",
                                    "minimum": 0,
                                    "maximum": 1,
                                },
                                "kind": {
                                    "type": "string",
                                    "enum": [
                                        "risk",
                                        "humanEscalation",
                                        "guardrail",
                                        "uncertainty",
                                        "contentPolicy",
                                    ],
                                },
                                "reason": {
                                    "type": "string",
                                    "minLength": 1,
                                    "maxLength": SCORER_REASON_SCHEMA_MAX_CHARS,
                                    "pattern": SCORER_REASON_JSON_PATTERN,
                                },
                            },
                            "required": ["confidence", "kind", "reason"],
                            "additionalProperties": false,
                        },
                    },
                },
                "required": ["scores"],
                "additionalProperties": false,
            },
        },
    });
}

fn apply_openrouter_adjudication_contract(
    body: &mut serde_json::Value,
    pinned_provider: Option<&str>,
) {
    apply_openrouter_strict_output_limit(body, "adjudication", pinned_provider);
    let provider = body
        .as_object_mut()
        .expect("model request body is an object")
        .entry("provider")
        .or_insert_with(|| json!({}));
    provider
        .as_object_mut()
        .expect("provider routing configuration is an object")
        .insert("require_parameters".to_string(), json!(true));
    if body["reasoning"]["effort"] != "none" {
        body["reasoning"]["exclude"] = json!(true);
    }
}

fn apply_openrouter_strict_output_limit(
    body: &mut serde_json::Value,
    phase: &str,
    pinned_provider: Option<&str>,
) {
    let request = body
        .as_object_mut()
        .expect("model request body is an object");
    request.remove("temperature");
    if pinned_provider == Some("Azure") {
        let max_tokens = request.remove("max_tokens").unwrap_or_else(|| {
            panic!("OpenRouter {phase} request has a bounded output token limit")
        });
        request.insert("max_completion_tokens".to_string(), max_tokens);
    }
}

#[cfg(feature = "qualification-candidate")]
fn apply_openrouter_atomic_attribution_contract(body: &mut serde_json::Value) {
    let provider = body
        .as_object_mut()
        .expect("model request body is an object")
        .entry("provider")
        .or_insert_with(|| json!({}));
    let provider = provider
        .as_object_mut()
        .expect("provider routing configuration is an object");
    provider.insert("require_parameters".to_string(), json!(true));
    body["reasoning"]["exclude"] = json!(true);
    body["response_format"] = json!({
        "type": "json_schema",
        "json_schema": {
            "name": "postil_atomic_attribution",
            "strict": true,
            "schema": {
                "type": "object",
                "properties": {
                    "sameDefect": { "type": "boolean" },
                    "reason": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": SCORER_REASON_SCHEMA_MAX_CHARS,
                        "pattern": SCORER_REASON_JSON_PATTERN,
                    },
                },
                "required": ["sameDefect", "reason"],
                "additionalProperties": false,
            },
        },
    });
}

#[cfg(feature = "qualification-candidate")]
fn require_attribution_identity(
    success: &ChatSuccess,
    expected_model: &str,
    expected_provider: &str,
) -> Result<AtomicAttributionResponseIdentity> {
    let returned_model = success
        .returned_model
        .as_deref()
        .ok_or_else(|| anyhow::Error::new(AtomicAttributionIdentityFailure::Missing))?;
    let returned_provider = success
        .provider
        .as_deref()
        .ok_or_else(|| anyhow::Error::new(AtomicAttributionIdentityFailure::Missing))?;
    if returned_model != expected_model || returned_provider != expected_provider {
        return Err(anyhow::Error::new(
            AtomicAttributionIdentityFailure::Mismatch,
        ));
    }
    Ok(AtomicAttributionResponseIdentity {
        model: returned_model.to_string(),
        provider: returned_provider.to_string(),
    })
}

fn is_canonical_openrouter_base(api_base: &str) -> bool {
    reqwest::Url::parse(api_base).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str() == Some("openrouter.ai")
            && url.port().is_none_or(|port| port == 443)
            && url.path().trim_end_matches('/') == "/api/v1"
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

fn ensure_hosted_provider_contract(api_format: ApiFormat, api_base: &str) -> Result<()> {
    ensure!(
        api_format == ApiFormat::OpenaiCompatible && is_canonical_openrouter_base(api_base),
        "hosted inference requires the canonical OpenRouter OpenAI-compatible endpoint so admitted price and privacy ceilings are enforceable"
    );
    Ok(())
}

fn retry_after_duration(headers: &HeaderMap) -> Option<Duration> {
    retry_after_duration_at(headers, std::time::SystemTime::now())
}

fn retry_after_duration_at(headers: &HeaderMap, now: std::time::SystemTime) -> Option<Duration> {
    let value = headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)?;

    let duration = if let Ok(seconds) = value.parse::<u64>() {
        Duration::from_secs(seconds)
    } else {
        httpdate::parse_http_date(value)
            .ok()?
            .duration_since(now)
            .unwrap_or_default()
    };

    Some(duration)
}

fn safe_header_value(value: Option<&HeaderValue>) -> Option<String> {
    value
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            let value = value.trim();
            if value.is_empty() {
                return None;
            }
            Some(opaque_identifier(value))
        })
}

fn safe_request_id(headers: &HeaderMap, expose_identifier: bool) -> Option<String> {
    let value = headers
        .get("x-request-id")
        .or_else(|| headers.get("x-openrouter-request-id"))
        .or_else(|| headers.get("x-generation-id"));
    if expose_identifier {
        safe_header_value(value)
    } else {
        value.map(|_| "present".to_string())
    }
}

fn safe_postil_failure_source(headers: &HeaderMap) -> Option<&'static str> {
    match headers
        .get("x-postil-failure-source")
        .and_then(|value| value.to_str().ok())
    {
        Some("postil-preflight") => Some("postil-preflight"),
        Some("router") => Some("router"),
        Some("upstream") => Some("upstream"),
        _ => None,
    }
}

fn safe_postil_failure_reason(headers: &HeaderMap) -> Option<&'static str> {
    match headers
        .get("x-postil-failure-reason")
        .and_then(|value| value.to_str().ok())
    {
        Some("release-dark") => Some("release-dark"),
        Some("misconfigured") => Some("misconfigured"),
        Some("credential-missing") => Some("credential-missing"),
        Some("roster-empty") => Some("roster-empty"),
        _ => None,
    }
}

fn safe_response_identifier(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    Some(opaque_identifier(value))
}

fn actual_response_identity(text: &str) -> (Option<String>, Option<String>) {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return (None, None);
    };
    let identifier = |key: &str| {
        value
            .get(key)
            .and_then(serde_json::Value::as_str)
            .and_then(|raw| {
                let trimmed = raw.trim();
                (!trimmed.is_empty()
                    && trimmed.len() <= 256
                    && !trimmed.chars().any(char::is_control))
                .then(|| trimmed.to_string())
            })
    };
    (identifier("model"), identifier("provider"))
}

fn validate_routed_response_identity(
    identity: Option<&(Option<String>, Option<String>)>,
    expected_model: &str,
    expected_provider: &str,
) -> Result<()> {
    let returned_model = identity
        .and_then(|value| value.0.as_deref())
        .ok_or_else(|| anyhow::Error::new(AtomicAttributionIdentityFailure::Missing))?;
    let returned_provider = identity
        .and_then(|value| value.1.as_deref())
        .ok_or_else(|| anyhow::Error::new(AtomicAttributionIdentityFailure::Missing))?;
    ensure!(
        returned_model == expected_model && returned_provider == expected_provider,
        AtomicAttributionIdentityFailure::Mismatch
    );
    Ok(())
}

fn opaque_identifier(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    format!(
        "sha256:{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
    )
}

fn safe_error_category(value: &str) -> &'static str {
    match value.trim().to_ascii_lowercase().as_str() {
        "api_error" => "api_error",
        "authentication_error" => "authentication_error",
        "authorization_error" => "authorization_error",
        "billing_error" => "billing_error",
        "credits_exhausted" => "credits_exhausted",
        "insufficient_credits" => "insufficient_credits",
        "insufficient_quota" => "insufficient_quota",
        "invalid_request_error" => "invalid_request_error",
        "key_limit_exceeded" => "key_limit_exceeded",
        "not_found_error" => "not_found_error",
        "overloaded_error" => "overloaded_error",
        "permission_error" => "permission_error",
        "provider_error" => "provider_error",
        "rate_limit_error" => "rate_limit_error",
        "server_error" => "server_error",
        "timeout_error" => "timeout_error",
        _ => "reported",
    }
}

fn safe_finish_reason(value: &str) -> &'static str {
    match value {
        "stop" => "stop",
        "length" | "max_tokens" => "length",
        "tool_calls" => "tool_calls",
        "content_filter" => "content_filter",
        "error" => "error",
        _ => "reported",
    }
}

fn provider_http_status_detail(
    status: reqwest::StatusCode,
    summary: &SafeResponseSummary,
    request_id: Option<&str>,
) -> String {
    let category = summary.error_type.as_deref().unwrap_or("unclassified");
    let mut detail = match request_id {
        Some(request_id) => {
            format!(
                "model endpoint returned {status} (category {category}, request id {request_id})"
            )
        }
        None => format!("model endpoint returned {status} (category {category})"),
    };
    if let Some(source) = summary.failure_source {
        detail.push_str(&format!(" [failure source {source}]"));
    }
    if let Some(reason) = summary.failure_reason {
        detail.push_str(&format!(" [failure reason {reason}]"));
    }
    detail
}

fn safe_response_summary(
    text: &str,
    api_format: ApiFormat,
    expose_identifiers: bool,
) -> SafeResponseSummary {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return SafeResponseSummary::default();
    };
    let raw_string_at = |path: &[&str]| -> Option<&str> {
        path.iter()
            .try_fold(&value, |current, key| {
                key.parse::<usize>()
                    .ok()
                    .and_then(|index| current.get(index))
                    .or_else(|| current.get(*key))
            })?
            .as_str()
    };
    let string_at = |path: &[&str]| -> Option<String> {
        raw_string_at(path).and_then(|value| {
            if expose_identifiers {
                safe_response_identifier(value)
            } else {
                Some("present".to_string())
            }
        })
    };
    let usage_value = value.get("usage").filter(|usage| usage.is_object());
    let exact_cost = serde_json::from_str::<UsageResponse>(text)
        .ok()
        .and_then(|response| response.usage)
        .and_then(|usage| usage.cost)
        .and_then(|raw| ProviderCost::parse(raw.get()));
    let usage = match api_format {
        ApiFormat::OpenaiCompatible => usage_value.map(|usage| Usage {
            prompt_tokens: usage
                .get("prompt_tokens")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            completion_tokens: usage
                .get("completion_tokens")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            cost_micros: exact_cost.and_then(ProviderCost::micros_rounded),
            provider_cost: exact_cost,
        }),
        ApiFormat::Anthropic => usage_value.map(|usage| Usage {
            prompt_tokens: usage
                .get("input_tokens")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            completion_tokens: usage
                .get("output_tokens")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            cost_micros: None,
            provider_cost: None,
        }),
    };
    SafeResponseSummary {
        response_id: string_at(&["id"]),
        returned_model: string_at(&["model"]),
        provider: string_at(&["provider"]),
        finish_reason: raw_string_at(&["choices", "0", "finish_reason"])
            .or_else(|| raw_string_at(&["stop_reason"]))
            .map(safe_finish_reason)
            .map(str::to_string),
        reasoning_tokens: usage_value
            .and_then(|usage| usage.get("completion_tokens_details"))
            .and_then(|details| details.get("reasoning_tokens"))
            .and_then(serde_json::Value::as_u64),
        error_type: raw_string_at(&["error", "metadata", "error_type"])
            .or_else(|| raw_string_at(&["error", "error_type"]))
            .map(safe_error_category)
            .map(str::to_string),
        choices: value
            .get("choices")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        usage,
        failure_source: None,
        failure_reason: None,
    }
}

fn successful_response_usage_issue(usage: Option<Usage>) -> Option<&'static str> {
    match usage {
        None => Some("missing"),
        Some(usage) if usage.prompt_tokens == 0 || usage.completion_tokens == 0 => {
            Some("nonpositive")
        }
        Some(_) => None,
    }
}

impl LlmTimeouts {
    fn from_env(request_default_secs: u64, total_default_secs: Option<u64>) -> Result<Self> {
        let request = duration_from_env(REQUEST_TIMEOUT_ENV, Some(request_default_secs))?
            .expect("default request timeout is always set");
        let total = duration_from_env(TOTAL_TIMEOUT_ENV, total_default_secs)?;
        Ok(Self { request, total })
    }
}

async fn resolve_api_key(api_base: &str) -> Result<String> {
    // Checked first, and independently of the credentials-path lookup below,
    // so an explicit key still works in a minimal environment with no HOME
    // or XDG_CONFIG_HOME -- exactly what worked before login existed.
    let explicit_key = api_key::resolve_from_process_env();
    let stored_login = async {
        let credentials_path = crate::credentials::default_path()
            .context("resolving the postil login credentials path")?;
        crate::login::resolve_stored_token(&credentials_path, api_base).await
    };
    match api_key::resolve_explicit_or_stored(explicit_key, stored_login).await? {
        Some(key) => Ok(key),
        None => Err(anyhow!(
            "no API key: {}. Postil never proxies your inference without one of these.",
            api_key::credential_help()
        )),
    }
}

fn duration_from_env(name: &str, default_secs: Option<u64>) -> Result<Option<Duration>> {
    let Some(raw) = std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
    else {
        return Ok(default_secs.map(Duration::from_secs));
    };
    let seconds = raw
        .parse::<u64>()
        .with_context(|| format!("{name} must be a positive integer number of seconds"))?;
    if seconds == 0 {
        return Err(anyhow!("{name} must be greater than zero"));
    }
    Ok(Some(Duration::from_secs(seconds)))
}

#[derive(Debug, Deserialize)]
struct UsageResponse {
    usage: Option<ChatUsage>,
}

#[derive(Debug, Deserialize)]
struct ChatResponse {
    #[serde(default)]
    choices: Vec<Choice>,
    usage: Option<ChatUsage>,
}

#[derive(Debug, Deserialize)]
struct Choice {
    message: Message,
    finish_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Message {
    content: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ChatUsage {
    prompt_tokens: Option<u64>,
    completion_tokens: Option<u64>,
    cost: Option<Box<serde_json::value::RawValue>>,
}

#[derive(Debug, Deserialize)]
struct AnthropicResponse {
    #[serde(default)]
    content: Vec<AnthropicContentBlock>,
    usage: Option<AnthropicUsage>,
    stop_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AnthropicContentBlock {
    #[serde(rename = "type")]
    kind: String,
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AnthropicUsage {
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
}

pub(crate) fn secure_http_client(api_base: &str) -> Result<reqwest::Client> {
    let (hostname, addresses) = resolve_api_endpoint(api_base)?;
    build_secure_http_client(&hostname, &addresses)
}

/// Builds the same DNS-pinned client through Hickory's asynchronous resolver.
/// Alert streams and renewable-login operations use this path so cancellation
/// and their outer deadlines are not defeated by libc `getaddrinfo`.
pub(crate) async fn secure_http_client_async(api_base: &str) -> Result<reqwest::Client> {
    let (url, hostname, port) = parse_api_endpoint(api_base)?;
    let addresses = if let Ok(address) = hostname.parse::<IpAddr>() {
        vec![SocketAddr::new(address, port)]
    } else {
        let resolver = Resolver::builder_tokio()
            .context("reading system DNS configuration")?
            .build()
            .context("building asynchronous DNS resolver")?;
        resolver
            .lookup_ip(hostname.as_str())
            .await
            .with_context(|| format!("model API hostname {hostname:?} could not be resolved"))?
            .iter()
            .map(|address| SocketAddr::new(address, port))
            .collect()
    };
    validate_api_endpoint_addresses(&url, &hostname, &addresses)?;
    build_secure_http_client(&hostname, &addresses)
}

fn build_secure_http_client(hostname: &str, addresses: &[SocketAddr]) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        // A system proxy resolves the destination itself and would bypass the
        // validated, pinned DNS result below while carrying provider secrets.
        .no_proxy()
        // Provider credentials and prompts must never follow an endpoint's
        // redirect to another origin or into an internal network.
        .redirect(reqwest::redirect::Policy::none())
        // Connect only to the addresses approved by the single resolution
        // above. Reqwest retains the URL hostname for TLS SNI/certificate
        // verification while replacing DNS lookup results with this set.
        .resolve_to_addrs(hostname, addresses)
        .build()
        .context("build model provider HTTP client")
}

fn resolve_api_endpoint(api_base: &str) -> Result<(String, Vec<SocketAddr>)> {
    resolve_api_endpoint_with(api_base, |hostname, port| {
        (hostname, port)
            .to_socket_addrs()
            .map(|items| items.collect())
    })
}

fn resolve_api_endpoint_with<F>(api_base: &str, resolver: F) -> Result<(String, Vec<SocketAddr>)>
where
    F: FnOnce(&str, u16) -> std::io::Result<Vec<SocketAddr>>,
{
    let (url, hostname, port) = parse_api_endpoint(api_base)?;
    let addresses = resolver(&hostname, port)
        .with_context(|| format!("model API hostname {hostname:?} could not be resolved"))?;
    validate_api_endpoint_addresses(&url, &hostname, &addresses)?;
    Ok((hostname, addresses))
}

fn parse_api_endpoint(api_base: &str) -> Result<(reqwest::Url, String, u16)> {
    let url = reqwest::Url::parse(api_base).context("model API base must be an absolute URL")?;
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https"),
        "model API base must use HTTP or HTTPS"
    );
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none(),
        "model API base must not contain credentials"
    );
    let hostname = url
        .host_str()
        .filter(|hostname| !hostname.is_empty())
        .context("model API base must include a hostname")?
        .to_string();
    let port = url
        .port_or_known_default()
        .context("model API base must include a port for its URL scheme")?;
    Ok((url, hostname, port))
}

fn validate_api_endpoint_addresses(
    url: &reqwest::Url,
    hostname: &str,
    addresses: &[SocketAddr],
) -> Result<()> {
    anyhow::ensure!(
        !addresses.is_empty(),
        "model API hostname {hostname:?} did not resolve to any addresses"
    );
    let allow_private = std::env::var(ALLOW_PRIVATE_API_BASE_ENV)
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if url.scheme() == "http" {
        anyhow::ensure!(
            allow_private && addresses.iter().all(|address| !is_public_ip(address.ip())),
            "plain HTTP model APIs are allowed only for explicitly opted-in private or loopback endpoints"
        );
    }
    if !allow_private {
        for address in addresses {
            anyhow::ensure!(
                is_public_ip(address.ip()),
                "model API hostname {hostname:?} resolved to a private, loopback, link-local, or non-public address"
            );
        }
    }
    Ok(())
}

fn is_public_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_ipv4(address),
        IpAddr::V6(address) => is_public_ipv6(address),
    }
}

fn is_public_ipv4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224)
}

fn is_public_ipv6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let segments = address.segments();
    // Deprecated IPv4-compatible addresses retain the embedded IPv4's
    // reachability semantics even though they are not `::ffff:` mapped.
    if segments[..6].iter().all(|segment| *segment == 0) {
        return false;
    }
    // The well-known NAT64 prefix embeds the destination IPv4 in the final
    // 32 bits. Reject it when it would translate to a non-public destination.
    if segments[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return is_public_ipv4(Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            segments[6] as u8,
            (segments[7] >> 8) as u8,
            segments[7] as u8,
        ));
    }
    !(address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || (segments[0] & 0xfe00) == 0xfc00
        || (segments[0] & 0xffc0) == 0xfe80
        || (segments[0] & 0xffc0) == 0xfec0
        || (segments[0] == 0x2001 && segments[1] == 0x0db8))
}

fn endpoint_auth_from_env(api_format: ApiFormat) -> Result<Option<EndpointAuth>> {
    let header = std::env::var(ENDPOINT_AUTH_HEADER_ENV)
        .ok()
        .filter(|value| !value.trim().is_empty());
    let value = std::env::var(ENDPOINT_AUTH_VALUE_ENV)
        .ok()
        .filter(|value| !value.is_empty());
    match (header, value) {
        (None, None) => Ok(None),
        (Some(_), None) => Err(anyhow!(
            "{ENDPOINT_AUTH_VALUE_ENV} must be set when {ENDPOINT_AUTH_HEADER_ENV} is set"
        )),
        (None, Some(_)) => Err(anyhow!(
            "{ENDPOINT_AUTH_HEADER_ENV} must be set when {ENDPOINT_AUTH_VALUE_ENV} is set"
        )),
        (Some(header), Some(secret)) => {
            let normalized = header.trim().to_ascii_lowercase();
            anyhow::ensure!(
                !(ALWAYS_MANAGED_HEADERS.contains(&normalized.as_str())
                    || (api_format == ApiFormat::OpenaiCompatible
                        && normalized == "authorization")),
                "{ENDPOINT_AUTH_HEADER_ENV} cannot override provider-managed header {header:?}"
            );
            let name = HeaderName::from_bytes(header.trim().as_bytes()).with_context(|| {
                format!("{ENDPOINT_AUTH_HEADER_ENV} is not a valid HTTP header name")
            })?;
            let mut value = HeaderValue::from_bytes(secret.as_bytes()).with_context(|| {
                format!("{ENDPOINT_AUTH_VALUE_ENV} is not a valid HTTP header value")
            })?;
            value.set_sensitive(true);
            Ok(Some(EndpointAuth { name, value }))
        }
    }
}

/// Extract and validate the review JSON from model text. Tolerates code fences
/// and leading/trailing prose, nothing else.
fn parse_review(content: &str) -> Result<RawReview, String> {
    let json_str = extract_json_object(content).ok_or("no JSON object found")?;
    serde_json::from_str::<RawReview>(json_str).map_err(|e| e.to_string())
}

fn safe_review_output_shape(content: &str) -> String {
    fn value_kind(value: Option<&serde_json::Value>) -> &'static str {
        match value {
            None => "missing",
            Some(serde_json::Value::Null) => "null",
            Some(serde_json::Value::Bool(_)) => "boolean",
            Some(serde_json::Value::Number(_)) => "number",
            Some(serde_json::Value::String(_)) => "string",
            Some(serde_json::Value::Array(_)) => "array",
            Some(serde_json::Value::Object(_)) => "object",
        }
    }

    let Some(json) = extract_json_object(content) else {
        let status = if content.contains('{') {
            "incomplete"
        } else {
            "missing"
        };
        return format!("bytes={} jsonObject={status}", content.len());
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(json) else {
        return format!("bytes={} jsonObject=malformed", content.len());
    };
    let summary = value_kind(value.get("summary"));
    let findings = value.get("findings");
    let finding_count = findings
        .and_then(serde_json::Value::as_array)
        .map_or_else(|| "unknown".to_string(), |items| items.len().to_string());
    let invalid_finding_shapes = findings
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter(|item| {
                    let Some(item) = item.as_object() else {
                        return true;
                    };
                    !matches!(item.get("path"), Some(serde_json::Value::String(_)))
                        || !matches!(item.get("line"), Some(serde_json::Value::Number(_)))
                        || !matches!(item.get("severity"), Some(serde_json::Value::String(_)))
                        || !matches!(item.get("body"), Some(serde_json::Value::String(_)))
                })
                .count()
        })
        .unwrap_or_default();
    format!(
        "bytes={} jsonObject=complete summary={summary} findings={}:{} invalidFindingShapes={invalid_finding_shapes}",
        content.len(),
        value_kind(findings),
        finding_count,
    )
}

fn parse_scores(content: &str, expected_len: usize) -> Result<Vec<FindingScore>, String> {
    let json_str = extract_json_object(content).ok_or("no JSON object found")?;
    let raw = serde_json::from_str::<RawScores>(json_str)
        .map_err(|e| e.to_string())?
        .scores;
    if raw.len() != expected_len {
        return Err(format!(
            "expected {expected_len} score(s), got {}",
            raw.len()
        ));
    }
    raw
        .into_iter()
        .enumerate()
        .map(|(index, score)| {
            if !score.confidence.is_finite() || !(0.0..=1.0).contains(&score.confidence) {
                return Err(format!(
                    "score confidence must be a finite number from 0 through 1 (got {:?})",
                    score.confidence
                ));
            }
            let kind = Kind::parse(&score.kind).ok_or_else(|| {
                format!(
                    "invalid score kind {:?} (risk|humanEscalation|guardrail|uncertainty|contentPolicy)",
                    score.kind
                )
            })?;
            let reason = validate_scorer_reason(&score.reason)?;
            Ok(FindingScore {
                index,
                confidence: score.confidence,
                kind,
                reason,
            })
        })
        .collect::<Result<Vec<_>, String>>()
}

// This wire object has fixed keys and finite values only. Null means unavailable;
// counts saturate independently of the authoritative parser and retries. The
// call is the adjudication logical call (1 initial, 2 correction), scoped to
// one operation; attempt remains the per-call transport attempt counter.
fn adjudication_record(
    event: &'static str,
    stage: &'static str,
    code: &'static str,
) -> serde_json::Value {
    json!({"version":1,"phase":"adjudication","event":event,"stage":stage,"code":code,
        "call":1,"attempt":null,"expected":null,"observed":null,"field":null,"finish":null})
}

fn adjudication_chat_record(
    error: &anyhow::Error,
    event: &'static str,
    stage: &'static str,
    attempt: Option<u32>,
) -> serde_json::Value {
    let code = if error.downcast_ref::<DeadlineExceeded>().is_some() {
        "deadline"
    } else if error.downcast_ref::<ReviewContextExceeded>().is_some() {
        "contextExceeded"
    } else if let Some(identity) = error.downcast_ref::<AtomicAttributionIdentityFailure>() {
        match identity {
            AtomicAttributionIdentityFailure::Missing => "identityMissing",
            AtomicAttributionIdentityFailure::Mismatch => "identityMismatch",
        }
    } else if let Some(content) = error.downcast_ref::<ModelContentFailure>() {
        match content {
            ModelContentFailure::Empty => "emptyContent",
            ModelContentFailure::Malformed => "endpointMalformed",
            ModelContentFailure::MissingChoices => "missingChoices",
            ModelContentFailure::NonTerminal { .. } => "nonterminalStop",
        }
    } else if error.chain().any(|cause| {
        cause.downcast_ref::<RequestTimedOut>().is_some()
            || cause
                .downcast_ref::<reqwest::Error>()
                .is_some_and(reqwest::Error::is_timeout)
            || cause
                .downcast_ref::<ProviderHttpFailure>()
                .is_some_and(|failure| timeout_status(failure.0.as_u16()))
    }) {
        "timeout"
    } else if error.downcast_ref::<ProviderError>().is_some() {
        "providerFailure"
    } else {
        "otherChatFailure"
    };
    let mut record = adjudication_record(event, stage, code);
    record["attempt"] = json!(attempt.filter(|value| (1..=13).contains(value)));
    if let Some(ModelContentFailure::NonTerminal { reason }) =
        error.downcast_ref::<ModelContentFailure>()
    {
        record["finish"] = json!(match reason.as_str() {
            "missing finish_reason" => "absent",
            "end_turn" => "end_turn",
            "stop_sequence" => "stop_sequence",
            value => safe_finish_reason(value),
        });
    }
    record
}

const ADJUDICATION_FIELDS: &[&str] = &[
    "candidateId",
    "status",
    "revisedTitle",
    "revisedBody",
    "evidence",
    "duplicateOf",
    "scope",
    "disposition",
    "cause",
    "reason",
    "path",
    "side",
    "line",
    "byteOffset",
    "diffLine",
    "corpusSha256",
];

fn adjudication_json_class(error: &serde_json::Error) -> (&'static str, &'static str) {
    use serde_json::error::Category;
    match error.classify() {
        Category::Syntax => return ("jsonSyntax", "other"),
        Category::Eof => return ("jsonEof", "other"),
        Category::Io => return ("unexpectedIo", "other"),
        Category::Data => {}
    }
    // Only serde's Data errors enter template refinement. Match the complete
    // pinned template, including its generated location suffix; never scan an
    // arbitrary provider string or expose the message/key/enum value.
    let detail = error.to_string();
    let suffix = format!(" at line {} column {}", error.line(), error.column());
    let Some(message) = detail.strip_suffix(&suffix) else {
        return ("otherData", "other");
    };
    for &field in ADJUDICATION_FIELDS {
        if message == format!("missing field `{field}`") {
            return ("missingKnownField", field);
        }
        if message == format!("duplicate field `{field}`") {
            return ("duplicateKnownField", field);
        }
    }
    let quoted_atom = |prefix: &str, suffix: &str| {
        message
            .strip_prefix(prefix)
            .and_then(|text| text.strip_suffix(suffix))
            .is_some_and(|atom| {
                !atom.is_empty()
                    && atom.len() <= 128
                    && !atom.chars().any(|c| c == '`' || c.is_control())
            })
    };
    if quoted_atom(
        "unknown field `",
        "`, expected one of `candidateId`, `status`, `revisedTitle`, `revisedBody`, `evidence`, `duplicateOf`, `scope`",
    ) {
        return ("unknownField", "other");
    }
    if quoted_atom(
        "unknown variant `",
        "`, expected one of `confirmed`, `refuted`, `unresolved`",
    ) {
        return ("invalidEnum", "status");
    }
    if [
        "invalid type: null, expected a string",
        "invalid type: null, expected a sequence",
        "invalid type: boolean `true`, expected a string",
        "invalid type: boolean `false`, expected a string",
    ]
    .contains(&message)
    {
        return ("wrongType", "other");
    }
    ("otherData", "other")
}

fn adjudication_count(value: usize) -> serde_json::Value {
    if value <= 20 {
        json!(value)
    } else {
        json!("overflow")
    }
}

fn adjudication_semantic_feedback(violation: crate::adjudication::AdjudicationViolation) -> String {
    use crate::adjudication::AdjudicationViolation;
    let field = match violation {
        AdjudicationViolation::UnknownCandidateIdentity => "candidateId",
        AdjudicationViolation::ContradictoryRefutation => "evidence",
        AdjudicationViolation::MissingCausalReference => "scope.cause",
    };
    format!("Validation: {violation}; location=results[].{field} (candidate index unavailable).")
}

// Feedback is constructed only from validator-owned categories, schema field
// names and numeric locations. Never pass provider text or serde error messages.
fn adjudication_correction_user(user: &str, feedback: &str) -> Result<String> {
    ensure!(
        feedback.len().saturating_add(2) <= crate::adjudication::MAX_ADJUDICATION_FEEDBACK_BYTES,
        "finding adjudication correction feedback exceeds its admitted bound"
    );
    ensure!(
        user.len()
            .saturating_add(feedback.len())
            .saturating_add(2)
            .saturating_add(ADJUDICATION_CORRECTION_SUFFIX.len())
            <= crate::adjudication::MAX_ADJUDICATION_PROMPT_BYTES,
        "finding adjudication correction exceeds its admitted input bound"
    );
    Ok(format!(
        "{user}\n\n{feedback}{ADJUDICATION_CORRECTION_SUFFIX}"
    ))
}

fn parse_adjudication_results(
    content: &str,
    expected_len: usize,
    call_phase: Option<LlmCallPhase>,
) -> Result<Vec<AdjudicationResult>, String> {
    let emit = |mut record: serde_json::Value| {
        record["expected"] = adjudication_count(expected_len);
        if let Some(phase) = call_phase {
            LlmClient::adjudication_trace_for_call(record, phase);
        }
    };
    let json = extract_json_array(content).ok_or_else(|| {
        emit(adjudication_record(
            "parserRejected",
            "arrayExtraction",
            if content.contains('[') {
                "unclosedArray"
            } else {
                "noArray"
            },
        ));
        format!(
            "Validation: {}; location=response (JSON array required).",
            if content.contains('[') {
                "unclosedArray"
            } else {
                "noArray"
            },
        )
    })?;
    let results = serde_json::from_str::<Vec<AdjudicationResult>>(json).map_err(|error| {
        let (code, field) = adjudication_json_class(&error);
        let mut record = adjudication_record("parserRejected", "resultDeserialization", code);
        record["field"] = json!(field);
        emit(record);
        format!(
            "Validation: {code}; field={field}; location=JSON array line {} column {}.",
            error.line(),
            error.column(),
        )
    })?;
    let mut record = adjudication_record(
        if results.len() == expected_len {
            "parsed"
        } else {
            "parserRejected"
        },
        "resultCount",
        if results.len() == expected_len {
            "accepted"
        } else {
            "resultCountMismatch"
        },
    );
    record["observed"] = adjudication_count(results.len());
    emit(record);
    if results.len() != expected_len {
        return Err(format!(
            "Validation: resultCountMismatch; location=results; expected={expected_len}; observed={}.",
            results.len()
        ));
    }
    Ok(results)
}

fn parse_uncertainty_resolution(content: &str) -> Result<RawUncertaintyResolution, String> {
    let json = extract_json_object(content).ok_or("no JSON object found")?;
    serde_json::from_str(json).map_err(|error| error.to_string())
}

fn parse_finding_compression(content: &str) -> Result<RawFindingCompression, String> {
    serde_json::from_str(content.trim()).map_err(|error| error.to_string())
}

#[cfg(feature = "qualification-candidate")]
fn parse_atomic_attribution(content: &str) -> Result<RawAtomicAttribution, String> {
    let json = extract_json_object(content).ok_or("no JSON object found")?;
    let mut verdict =
        serde_json::from_str::<RawAtomicAttribution>(json).map_err(|error| error.to_string())?;
    verdict.reason = validate_scorer_reason(&verdict.reason)?;
    Ok(verdict)
}

fn validate_scorer_reason(value: &str) -> Result<String, String> {
    if value.chars().next().is_some_and(is_json_schema_whitespace)
        || value.chars().last().is_some_and(is_json_schema_whitespace)
    {
        return Err("score reason must not have leading or trailing whitespace".to_string());
    }
    let reason = value;
    if reason.is_empty() {
        return Err("score reason must not be empty".to_string());
    }
    if reason
        .chars()
        .any(|character| character.is_control() || matches!(character, '\u{2028}' | '\u{2029}'))
    {
        return Err(
            "score reason must not contain control characters or line separators".to_string(),
        );
    }
    let byte_count = reason.len();
    if byte_count > SCORER_REASON_MAX_BYTES {
        return Err(format!(
            "score reason exceeds {SCORER_REASON_MAX_BYTES} UTF-8 bytes (got {byte_count})"
        ));
    }
    let is_terminator = |character: char| {
        matches!(
            character,
            '.' | '!' | '?' | '\u{3002}' | '\u{ff01}' | '\u{ff1f}'
        )
    };
    if !reason.chars().last().is_some_and(is_terminator) {
        return Err("score reason must end with sentence punctuation".to_string());
    }
    Ok(reason.to_string())
}

fn is_json_schema_whitespace(character: char) -> bool {
    matches!(
        character,
        '\u{0009}'
            ..='\u{000d}'
                | '\u{0020}'
                | '\u{00a0}'
                | '\u{1680}'
                | '\u{2000}'..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

fn extract_json_object(text: &str) -> Option<&str> {
    let start = text.find('{')?;
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    for (i, &b) in bytes.iter().enumerate().skip(start) {
        if in_str {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&text[start..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_json_array(text: &str) -> Option<&str> {
    let start = text.find('[')?;
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    for (i, &b) in bytes.iter().enumerate().skip(start) {
        if in_str {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&text[start..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

fn into_review(raw: RawReview, model: &str, usage: Usage) -> ModelReview {
    use crate::envelope::{Kind, Severity};
    let findings = raw
        .findings
        .into_iter()
        .map(|f| {
            // Fail toward surfacing: an unrecognized severity label must never
            // erase the whole finding (path/line/body), or a real high-severity
            // issue the model called "major"/"P0"/"moderate" would vanish before
            // grounding, the gate, and the user ever see it. Default unknown
            // labels to Warn. This is conservative (non-silent, without over-gating the
            // way an Error default would).
            let severity = Severity::parse(&f.severity).unwrap_or(Severity::Warn);
            let kind = match f.kind.as_deref() {
                Some("humanEscalation") | Some("human_escalation") => Kind::HumanEscalation,
                Some("guardrail") => Kind::Guardrail,
                Some("uncertainty") => Kind::Uncertainty,
                Some("contentPolicy") | Some("content_policy") => Kind::ContentPolicy,
                _ => Kind::Risk,
            };
            let repository_claim = match f.repository_context.claim {
                RawRepositoryClaimKind::None => None,
                RawRepositoryClaimKind::Absence | RawRepositoryClaimKind::Mismatch => {
                    Some(crate::envelope::RepositoryClaim {
                        kind: match f.repository_context.claim {
                            RawRepositoryClaimKind::Absence => {
                                crate::envelope::RepositoryClaimKind::Absence
                            }
                            RawRepositoryClaimKind::Mismatch => {
                                crate::envelope::RepositoryClaimKind::Mismatch
                            }
                            RawRepositoryClaimKind::None => unreachable!(),
                        },
                        resources: f.repository_context.resources,
                        values: f.repository_context.values,
                        versions: f.repository_context.versions,
                        paths: f.repository_context.paths,
                        identifiers: f.repository_context.identifiers,
                    })
                }
            };
            let mut finding = Finding {
                path: f.path.trim_start_matches("./").to_string(),
                line: f.line,
                end_line: f.end_line.filter(|e| *e >= f.line),
                severity,
                kind,
                confidence: f.confidence.clamp(0.0, 1.0),
                generator_confidence: None,
                scorer_confidence: None,
                generator_kind: None,
                scorer_kind: None,
                scorer_reason: None,
                repository_claim,
                machine_claim: f.machine_claim,
                machine_claim_deferred: false,
                title: f.title,
                body: f.body,
                evidence: f.evidence,
                id: None,
            };
            crate::envelope::normalize_finding_publication(&mut finding);
            finding
        })
        .collect();
    ModelReview {
        summary: raw.summary.trim().to_string(),
        findings,
        model_used: model.to_string(),
        usage,
        model_usage: vec![],
        model_incidents: vec![],
        usage_accounting_complete: true,
    }
}

/// Keep findings at least two models agree on (same path, lines within 5).
/// Agreement is symmetric: a finding two secondary models report is kept even
/// if the primary missed it. The earliest run's wording represents a cluster
/// (so the primary's phrasing wins when it participates); confidence becomes
/// the max among agreeing reports.
fn consensus_merge(runs: Vec<ModelReview>) -> ModelReview {
    let total_usage = Usage {
        prompt_tokens: runs.iter().map(|r| r.usage.prompt_tokens).sum(),
        completion_tokens: runs.iter().map(|r| r.usage.completion_tokens).sum(),
        cost_micros: runs
            .iter()
            .try_fold(0u64, |sum, run| sum.checked_add(run.usage.cost_micros?)),
        provider_cost: runs.iter().try_fold(
            ProviderCost::parse("0").expect("zero provider cost parses"),
            |sum, run| sum.checked_add(run.usage.provider_cost?),
        ),
    };
    let models: Vec<String> = runs.iter().map(|r| r.model_used.clone()).collect();
    let model_usage = runs.iter().flat_map(|r| r.model_usage.clone()).collect();
    let model_incidents = runs
        .iter()
        .flat_map(|r| r.model_incidents.clone())
        .collect();
    let usage_accounting_complete = runs.iter().all(|r| r.usage_accounting_complete);
    let summary = runs[0].summary.clone();
    // Flatten in run order; greedy clustering then anchors each cluster on its
    // earliest report.
    let tagged: Vec<(usize, Finding)> = runs
        .into_iter()
        .enumerate()
        .flat_map(|(i, r)| r.findings.into_iter().map(move |f| (i, f)))
        .collect();
    let mut consumed = vec![false; tagged.len()];
    let mut kept: Vec<Finding> = Vec::new();
    for i in 0..tagged.len() {
        if consumed[i] {
            continue;
        }
        let (anchor_run, anchor) = &tagged[i];
        let mut runs_agreeing = std::collections::HashSet::from([*anchor_run]);
        let mut max_conf = anchor.confidence;
        let mut members = vec![i];
        for (j, (run, f)) in tagged.iter().enumerate().skip(i + 1) {
            if consumed[j] || f.path != anchor.path || f.line.abs_diff(anchor.line) > 5 {
                continue;
            }
            runs_agreeing.insert(*run);
            max_conf = max_conf.max(f.confidence);
            members.push(j);
        }
        for &j in &members {
            consumed[j] = true;
        }
        if runs_agreeing.len() >= 2 {
            kept.push(Finding {
                confidence: max_conf,
                ..anchor.clone()
            });
        }
    }
    ModelReview {
        summary,
        findings: kept,
        model_used: format!("consensus({})", models.join(", ")),
        usage: total_usage,
        model_usage,
        model_incidents,
        usage_accounting_complete,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trusted_date() -> Date {
        Date::from_calendar_date(2026, time::Month::August, 10).unwrap()
    }

    #[test]
    fn brevity_parser_requires_one_strict_json_object() {
        assert!(parse_finding_compression(r#"{"body":"short"}"#).is_ok());
        assert!(parse_finding_compression("prefix\n{\"body\":\"short\"}").is_err());
        assert!(parse_finding_compression("{\"body\":\"short\"}\nsuffix").is_err());
        assert!(parse_finding_compression("```json\n{\"body\":\"short\"}\n```").is_err());
    }

    #[test]
    fn validation_retry_includes_the_response_and_failure_to_repair() {
        let prompt = review_validation_retry_user(
            "review input",
            r#"{"summary":"","findings":[{"path":"wrong.rs"}]}"#,
            "finding at wrong.rs:7 is not grounded",
        );

        assert!(prompt.contains("[Your previous response]"));
        assert!(prompt.contains(r#"{"summary":"","findings":[{"path":"wrong.rs"}]}"#));
        assert!(prompt.contains("finding at wrong.rs:7 is not grounded"));
        assert!(prompt.contains("Correct every listed contract failure"));
    }

    #[test]
    fn fixed_review_date_survives_generator_scorer_and_repair_prompts() {
        let date = trusted_date();
        let expected = "UTC date 2026-08-10; later=future.";
        let generator = crate::prompt::system_prompt(&Config::default(), date);
        let scorer = crate::prompt::scorer_system_prompt(&Config::default(), date);
        let generator_schema_repair = review_schema_repair_system(&generator);
        let scorer_schema_repair = scorer_repair_system(&scorer);
        let (resolver, _) = crate::resolve::maximum_resolution_prompt(date);
        let resolver_schema_repair = uncertainty_resolution_repair_system(&resolver);
        let (brevity, _) = crate::brevity::maximum_compression_prompt(date);
        let planner = planner_system_prompt(date);
        let planner_schema_repair = planner_repair_system(&planner);

        for system in [
            generator.as_str(),
            scorer.as_str(),
            generator_schema_repair.as_str(),
            scorer_schema_repair.as_str(),
            resolver.as_str(),
            resolver_schema_repair.as_str(),
            brevity.as_str(),
            planner.as_str(),
            planner_schema_repair.as_str(),
        ] {
            assert_eq!(system.matches(expected).count(), 1);
        }
    }

    #[test]
    fn bounded_review_corrections_leave_room_for_the_largest_output_retry() {
        let config = Config {
            model: "example/unknown-context".into(),
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        let user = "u".repeat(12_000);
        let previous = "\0".repeat(MAX_REVIEW_RETRY_PREVIOUS_BYTES);
        let reason = "\0".repeat(MAX_REVIEW_RETRY_REASON_BYTES);
        let semantic = client
            .bounded_semantic_retry_user(
                &config.model,
                "system",
                &user,
                &previous,
                REVIEW_MAX_TOKENS,
            )
            .unwrap();
        let validation = client
            .bounded_validation_retry_user(
                &config.model,
                "system",
                &user,
                &previous,
                &reason,
                REVIEW_MAX_TOKENS,
            )
            .unwrap();
        let schema = client
            .bounded_schema_repair_user(
                &config.model,
                "system",
                &previous,
                &reason,
                REVIEW_MAX_TOKENS,
            )
            .unwrap();
        let schema_system = review_schema_repair_system("system");
        for (retry_system, retry_user) in [
            ("system", &semantic),
            ("system", &validation),
            (schema_system.as_str(), &schema),
        ] {
            let body = client.request_body(
                &config.model,
                retry_system,
                retry_user,
                REVIEW_MAX_OUTPUT_TOKENS,
                0.1,
                LlmPhase::Review,
            );
            let (required, limit) = client
                .review_request_context_usage(&config.model, &body, REVIEW_MAX_OUTPUT_TOKENS)
                .unwrap();
            assert!(required <= limit, "required={required} limit={limit}");
        }
        assert!(semantic.contains("[Correction]"));
        assert!(validation.contains("[Correction]"));
        assert!(semantic.starts_with(&user));
        assert!(validation.starts_with(&user));
        assert!(schema.contains("corrected JSON object"));
        assert!(semantic.matches('\0').count() < MAX_REVIEW_RETRY_PREVIOUS_BYTES);
        assert!(
            validation.matches('\0').count()
                < MAX_REVIEW_RETRY_PREVIOUS_BYTES + MAX_REVIEW_RETRY_REASON_BYTES
        );
        assert!(
            schema.matches('\0').count() < MAX_REVIEW_RETRY_PREVIOUS_BYTES + REPAIR_ERROR_MAX_BYTES
        );
    }

    #[test]
    fn bounded_review_corrections_honor_the_serialized_request_cap() {
        let config = Config {
            model: "openai/gpt-5-mini".into(),
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        let user = "\0".repeat(crate::review::MAX_REVIEW_BATCH_BYTES / 6);
        let previous = "\0".repeat(MAX_REVIEW_RETRY_PREVIOUS_BYTES);
        let reason = "\0".repeat(MAX_REVIEW_RETRY_REASON_BYTES);
        let validation = client
            .bounded_validation_retry_user(
                &config.model,
                "system",
                &user,
                &previous,
                &reason,
                REVIEW_MAX_TOKENS,
            )
            .unwrap();
        let body = client.request_body(
            &config.model,
            "system",
            &validation,
            REVIEW_MAX_OUTPUT_TOKENS,
            0.1,
            LlmPhase::Review,
        );
        let input_bytes = serde_json::to_vec(&body).unwrap().len();
        let (required, context_limit) = client
            .review_request_context_usage(&config.model, &body, REVIEW_MAX_OUTPUT_TOKENS)
            .unwrap();

        assert!(input_bytes <= MAX_PROVIDER_REQUEST_BYTES);
        assert!(required <= context_limit);
        assert!(validation.starts_with(&user));
        assert!(
            validation.matches('\0').count()
                < user.matches('\0').count()
                    + MAX_REVIEW_RETRY_PREVIOUS_BYTES
                    + MAX_REVIEW_RETRY_REASON_BYTES
        );
    }

    #[test]
    fn known_exact_models_use_their_conservative_published_context_floor() {
        assert_eq!(conservative_context_tokens("z-ai/glm-5.2"), 128_000);
        assert_eq!(
            conservative_context_tokens("moonshotai/kimi-k2.7-code"),
            128_000
        );
        assert_eq!(conservative_context_tokens("openai/gpt-5-mini"), 128_000);
        assert_eq!(conservative_context_tokens("openai/gpt-6-luna"), 128_000);
        assert_eq!(conservative_context_tokens(" OPENAI/GPT-6-LUNA "), 128_000);
        assert_eq!(
            conservative_context_tokens("openai/gpt-6-luna-spoof"),
            32_000
        );
        assert_eq!(
            conservative_context_tokens("mistralai/mistral-small-3.2-24b-instruct"),
            128_000
        );
        assert_eq!(conservative_context_tokens(" Z-AI/GLM-5.2 "), 128_000);
        assert_eq!(
            conservative_context_tokens(" GOOGLE/GEMINI-3.8-FLASH "),
            128_000
        );
        assert_eq!(
            conservative_context_tokens("google/gemini-3.8-flash-spoof"),
            32_000
        );
        assert_eq!(
            conservative_context_tokens("example/gemini-3.8-flash"),
            32_000
        );
        assert_eq!(conservative_context_tokens("example/glm-5.2"), 32_000);
        assert_eq!(conservative_context_tokens("z-ai/glm-5.2-spoof"), 32_000);
        assert_eq!(
            conservative_context_tokens("example/unknown-context"),
            32_000
        );
    }

    #[test]
    fn pinned_local_review_cascade_has_explicit_context_metadata() {
        for model in [
            "z-ai/glm-5.2",
            "google/gemini-3.8-flash",
            "moonshotai/kimi-k2.7-code",
        ] {
            assert_eq!(conservative_context_tokens(model), 128_000, "{model}");
        }
    }

    #[test]
    fn review_preflight_admits_unknown_model_only_when_the_largest_retry_fits() {
        let config = Config {
            model: "example/unknown-context".into(),
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        let fitting_user = "x".repeat(15_000);
        let (input_bytes, output_tokens) = client
            .planned_review_request_exposure(
                &config.model,
                "system",
                &fitting_user,
                REVIEW_MAX_TOKENS,
            )
            .unwrap();
        let required = input_bytes + output_tokens;
        assert_eq!(output_tokens, REVIEW_MAX_OUTPUT_TOKENS as usize);
        assert!(required <= conservative_context_tokens(&config.model));
        assert!(required > 30_000, "required={required}");

        let rejected_user = "x".repeat(16_500);
        let initial_body = client.request_body(
            &config.model,
            "system",
            &rejected_user,
            REVIEW_MAX_TOKENS,
            0.1,
            LlmPhase::Review,
        );
        client
            .ensure_review_request_fits_context(&config.model, &initial_body, REVIEW_MAX_TOKENS)
            .unwrap();
        let error = client
            .planned_review_request_exposure(
                &config.model,
                "system",
                &rejected_user,
                REVIEW_MAX_TOKENS,
            )
            .unwrap_err();
        assert!(error.downcast_ref::<ReviewContextExceeded>().is_some());
    }

    #[tokio::test]
    async fn slow_scorer_leaves_time_for_configured_fallback_without_changing_route() {
        let server = MockServer::start().await;
        let config = Config {
            api_base: server.uri(),
            api_format: ApiFormat::OpenaiCompatible,
            scorer_enabled: true,
            scorer: "provider/primary".into(),
            scorer_fallback: "provider/backup".into(),
            ..Config::default()
        };
        let mut client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(10),
            None,
            None,
        )
        .unwrap();
        *client.http.lock().unwrap() = Some(reqwest::Client::new());
        client.request_decorations.pinned_upstream_provider_route = Some("azure/eu".into());
        for (model, delay) in [("provider/primary", 5000), ("provider/backup", 0)] {
            Mock::given(method("POST"))
                .and(path("/chat/completions"))
                .and(wiremock::matchers::body_partial_json(json!({"model": model})))
                .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(delay)).set_body_json(json!({
                    "choices": [{"finish_reason":"stop","message":{"content": r#"{"scores":[{"confidence":0.7,"kind":"risk","reason":"The retry can repeat the debit."}]}"#}}],
                    "usage":{"prompt_tokens":10,"completion_tokens":3}
                })))
                .expect(1).mount(&server).await;
        }
        let scored = client
            .score_findings(&config, "system", "user", 1, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(scored.model_used, "provider/backup");
        assert_eq!(scored.model_usage.len(), 2);
        assert!(!scored.usage_accounting_complete);
        assert!(
            scored
                .model_incidents
                .iter()
                .any(|i| i.recovered && i.recovery == Some(ModelIncidentRecovery::Fallback))
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        for request in requests {
            let body = request.body_json::<serde_json::Value>().unwrap();
            assert_eq!(body["provider"]["order"], json!(["azure/eu"]));
            assert_eq!(body["provider"]["allow_fallbacks"], false);
        }
    }

    #[test]
    fn provider_retry_delay_uses_bounded_equal_jitter() {
        assert_eq!(
            provider_retry_delay_with_sample(1, 0),
            Duration::from_secs(1)
        );
        assert_eq!(
            provider_retry_delay_with_sample(1, 1_000),
            Duration::from_secs(2)
        );
        assert_eq!(
            provider_retry_delay_with_sample(2, 0),
            Duration::from_secs(2)
        );
        assert_eq!(
            provider_retry_delay_with_sample(2, 2_000),
            Duration::from_secs(4)
        );
    }

    #[test]
    fn retry_attempt_limits_are_phase_specific() {
        let fixed_phases = [
            LlmPhase::Planner,
            LlmPhase::Resolution,
            LlmPhase::Brevity,
            LlmPhase::Scorer { expected_len: 1 },
            LlmPhase::Adjudication,
            LlmPhase::Attribution,
        ];
        for phase in fixed_phases {
            assert_eq!(max_transport_attempts(phase), 3, "phase={phase:?}");
        }
        assert_eq!(max_transport_attempts(LlmPhase::Review), 13);
    }

    #[test]
    fn budgeted_waits_have_a_floor_and_provider_hints_remain_authoritative() {
        assert_eq!(
            budgeted_retry_wait(Some(Duration::ZERO), TRANSIENT_RETRIES + 1),
            MIN_BUDGETED_RETRY_WAIT
        );
        assert_eq!(
            budgeted_retry_wait(Some(Duration::from_secs(37)), TRANSIENT_RETRIES + 1),
            Duration::from_secs(37)
        );
        assert_eq!(
            provider_retry_delay_with_sample(MAX_BUDGETED_TRANSIENT_RETRIES, 10_000),
            MAX_SYNTHESIZED_RETRY_BACKOFF
        );
    }

    #[test]
    fn budgeted_retry_reserves_the_next_attempt_and_unbudgeted_review_stops_at_three() {
        let phase = LlmPhase::Review;
        assert!(transient_retry_affordable(
            phase,
            TRANSIENT_RETRIES,
            Duration::from_secs(1),
            Some(RETRY_ATTEMPT_RESERVE + Duration::from_secs(1)),
        ));
        assert!(!transient_retry_affordable(
            phase,
            TRANSIENT_RETRIES,
            Duration::from_secs(2),
            Some(RETRY_ATTEMPT_RESERVE + Duration::from_secs(1)),
        ));
        assert!(!transient_retry_affordable(
            phase,
            TRANSIENT_RETRIES,
            Duration::from_secs(1),
            None,
        ));
        assert!(!transient_retry_affordable(
            phase,
            MAX_BUDGETED_TRANSIENT_RETRIES,
            Duration::from_secs(1),
            Some(Duration::from_secs(86_400)),
        ));

        assert!(provider_retry_after_affordable(
            Duration::from_secs(37),
            None,
        ));
        assert!(!provider_retry_after_affordable(
            Duration::from_secs(999),
            None,
        ));
        assert!(!provider_retry_after_affordable(
            Duration::from_secs(37),
            Some(Duration::from_secs(40)),
        ));
        assert!(provider_retry_after_affordable(
            Duration::from_secs(37),
            Some(Duration::from_secs(52)),
        ));
    }

    #[test]
    fn hosted_exposure_prices_review_and_non_review_phases() {
        let config = Config {
            model: "provider/model".into(),
            scorer_enabled: false,
            uncertainty_resolution: false,
            concise_findings: false,
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        let price = ModelPriceBound {
            model: config.model.clone(),
            input_micros_per_million_tokens: 1,
            output_micros_per_million_tokens: 1,
        };
        let review = client
            .planned_review_request_paths(&config.model, "system", "user", REVIEW_MAX_TOKENS)
            .unwrap();
        let resolution = client
            .planned_request_path(
                &config.model,
                "system",
                "user",
                1_024,
                0.0,
                LlmPhase::Resolution,
            )
            .unwrap();
        assert_eq!(
            request_paths_exposure(&review, &price).unwrap().attempts,
            26
        );
        assert_eq!(resolution.attempts.len(), 3);
    }
    use crate::config::Config;
    use crate::envelope::{Kind, Severity};
    use crate::test_env_lock as env_lock;
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct EnvRestore {
        saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl EnvRestore {
        fn capture(names: &[&'static str]) -> Self {
            Self {
                saved: names
                    .iter()
                    .map(|name| (*name, std::env::var_os(name)))
                    .collect(),
            }
        }

        fn remove(name: &str) {
            unsafe {
                std::env::remove_var(name);
            }
        }

        fn set(name: &str, value: &str) {
            unsafe {
                std::env::set_var(name, value);
            }
        }
    }

    #[test]
    fn every_model_content_failure_is_operational_and_never_advisory_bypassable() {
        let failures = [
            ModelContentFailure::Empty,
            ModelContentFailure::Malformed,
            ModelContentFailure::MissingChoices,
            ModelContentFailure::NonTerminal {
                reason: "length".to_string(),
            },
        ];
        for failure in failures {
            let error = ModelError::new(
                classify_chat_error(anyhow::Error::new(failure)),
                Usage::default(),
                false,
            );
            assert!(!error.is_provider());
            assert_eq!(safe_model_error_category(&error), "invalid-output");
        }

        let provider = ModelError::new(
            classify_chat_error(anyhow!("provider transport failed")),
            Usage::default(),
            false,
        );
        assert!(provider.is_provider());
        assert_eq!(safe_model_error_category(&provider), "provider");
    }

    #[test]
    fn log_text_escapes_line_and_terminal_controls() {
        assert_eq!(
            log_text("model\nnext\r\t\u{1b}[31m"),
            r"model\nnext\r\t\u{1b}[31m"
        );
    }

    #[test]
    fn endpoint_auth_rejects_headers_managed_by_each_api_format() {
        let _lock = env_lock().lock().unwrap();
        let _env = EnvRestore::capture(&[ENDPOINT_AUTH_HEADER_ENV, ENDPOINT_AUTH_VALUE_ENV]);
        EnvRestore::set(ENDPOINT_AUTH_VALUE_ENV, "secret-value");
        for name in [
            "X-API-Key",
            "Anthropic-Version",
            "Content-Type",
            "X-Postil-Review-Route",
            "X-Postil-Review-Call-Phase",
        ] {
            EnvRestore::set(ENDPOINT_AUTH_HEADER_ENV, name);
            for format in [ApiFormat::OpenaiCompatible, ApiFormat::Anthropic] {
                let error = endpoint_auth_from_env(format)
                    .err()
                    .expect("collision rejected");
                assert!(error.to_string().contains("provider-managed header"));
                assert!(!error.to_string().contains("secret-value"));
            }
        }

        EnvRestore::set(ENDPOINT_AUTH_HEADER_ENV, "Authorization");
        let openai_error = endpoint_auth_from_env(ApiFormat::OpenaiCompatible)
            .err()
            .expect("OpenAI-compatible Authorization collision rejected");
        assert!(openai_error.to_string().contains("provider-managed header"));
        assert!(!openai_error.to_string().contains("secret-value"));

        let anthropic = endpoint_auth_from_env(ApiFormat::Anthropic)
            .unwrap()
            .expect("Anthropic additional Authorization accepted");
        assert_eq!(anthropic.name, reqwest::header::AUTHORIZATION);
        assert_eq!(anthropic.value, "secret-value");
    }

    #[test]
    fn api_endpoint_resolution_rejects_any_non_public_result() {
        let _lock = env_lock().lock().unwrap();
        let _env = EnvRestore::capture(&[ALLOW_PRIVATE_API_BASE_ENV]);
        EnvRestore::remove(ALLOW_PRIVATE_API_BASE_ENV);
        let error = resolve_api_endpoint_with("https://models.example/v1", |hostname, port| {
            assert_eq!(hostname, "models.example");
            assert_eq!(port, 443);
            Ok(vec![
                "8.8.8.8:443".parse().unwrap(),
                "169.254.169.254:443".parse().unwrap(),
            ])
        })
        .expect_err("a mixed public/private DNS answer must fail closed");
        assert!(error.to_string().contains("non-public address"));
    }

    #[test]
    fn release_screen_capture_preserves_canonical_identity_and_requires_loopback() {
        let _lock = env_lock().lock().unwrap();
        let _env = EnvRestore::capture(&[
            QUALIFICATION_CAPTURE_API_BASE_ENV,
            "POSTIL_BENCH_SCREEN_PROFILE",
            "POSTIL_BENCH_REQUIRE_HOSTED_PROVIDER_PRIVACY",
        ]);
        EnvRestore::set("POSTIL_BENCH_SCREEN_PROFILE", "/tmp/profile.json");
        EnvRestore::set("POSTIL_BENCH_REQUIRE_HOSTED_PROVIDER_PRIVACY", "1");
        EnvRestore::set(QUALIFICATION_CAPTURE_API_BASE_ENV, "http://127.0.0.1:4321");
        assert_eq!(
            qualification_request_api_base(crate::config::MANAGED_OPENROUTER_API_BASE).unwrap(),
            "http://127.0.0.1:4321"
        );
        assert_eq!(
            qualification_request_api_base("https://models.example/v1").unwrap(),
            "https://models.example/v1"
        );

        EnvRestore::set(
            QUALIFICATION_CAPTURE_API_BASE_ENV,
            "https://models.example/v1",
        );
        let error = qualification_request_api_base(crate::config::MANAGED_OPENROUTER_API_BASE)
            .expect_err("non-loopback capture must fail closed");
        assert!(error.to_string().contains("HTTP loopback URL"));
    }

    #[test]
    fn api_endpoint_resolution_preserves_public_addresses_for_pinning() {
        let _lock = env_lock().lock().unwrap();
        let _env = EnvRestore::capture(&[ALLOW_PRIVATE_API_BASE_ENV]);
        EnvRestore::remove(ALLOW_PRIVATE_API_BASE_ENV);
        let expected = vec![
            "8.8.8.8:8443".parse().unwrap(),
            "[2606:4700:4700::1111]:8443".parse().unwrap(),
        ];
        let (hostname, addresses) = resolve_api_endpoint_with(
            "https://models.example:8443/v1",
            |_, _| Ok(expected.clone()),
        )
        .unwrap();
        assert_eq!(hostname, "models.example");
        assert_eq!(addresses, expected);
    }

    #[test]
    fn api_endpoint_rejects_ipv4_mapped_compatible_and_nat64_private_targets() {
        for address in [
            "::ffff:127.0.0.1",
            "::a00:1",
            "64:ff9b::a9fe:a9fe",
            "fec0::1",
        ] {
            assert!(
                !is_public_ip(address.parse().unwrap()),
                "accepted {address}"
            );
        }
        assert!(is_public_ip("64:ff9b::808:808".parse().unwrap()));
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            for (name, value) in &self.saved {
                match value {
                    Some(value) => unsafe {
                        std::env::set_var(name, value);
                    },
                    None => unsafe {
                        std::env::remove_var(name);
                    },
                }
            }
        }
    }

    #[test]
    fn provider_error_downcast_survives_additional_context() {
        // review.rs's fail-open/fail-closed classifier does
        // `e.downcast_ref::<ProviderError>().is_some()` on the error returned by
        // the LLM client. That error picks up further `.context(...)` layers
        // between here and there (e.g. review.rs wrapping client calls); this
        // pins that anyhow's downcast_ref still finds the marker underneath any
        // number of additional context layers, so the marker is never masked by
        // later wrapping.
        let base: anyhow::Error =
            anyhow::Error::new(std::io::Error::other("boom")).context(ProviderError);
        let wrapped = base
            .context("fetching diff")
            .context("running review")
            .context("one more layer for good measure");
        assert!(
            wrapped.downcast_ref::<ProviderError>().is_some(),
            "ProviderError marker must survive additional context wrapping"
        );
    }

    #[test]
    fn remote_budget_start_sets_default_total_deadline_when_env_is_unset() {
        let _lock = env_lock().lock().unwrap();
        let _env = EnvRestore::capture(&[
            REQUEST_TIMEOUT_ENV,
            TOTAL_TIMEOUT_ENV,
            "POSTIL_API_KEY",
            "POSTIL_HOSTED_MODE",
        ]);
        EnvRestore::remove(REQUEST_TIMEOUT_ENV);
        EnvRestore::remove(TOTAL_TIMEOUT_ENV);
        EnvRestore::set("POSTIL_API_KEY", "test-key");
        EnvRestore::set("POSTIL_HOSTED_MODE", "0");

        let client = futures::executor::block_on(LlmClient::from_env_for_remote_review(
            &Config::default(),
            Instant::now(),
            Duration::from_secs(crate::review::HOSTED_LLM_REQUEST_TIMEOUT_SECS),
            Duration::from_secs(crate::review::HOSTED_LLM_REVIEW_TIMEOUT_SECS),
            Duration::from_secs(crate::review::HOSTED_LLM_TOTAL_TIMEOUT_SECS),
        ))
        .unwrap();
        assert_eq!(
            client.review_model_timeout,
            Some(Duration::from_secs(
                crate::review::HOSTED_LLM_REQUEST_TIMEOUT_SECS
            ))
        );
        let remaining = client.remaining_budget(LlmPhase::Total).unwrap().unwrap();

        assert!(remaining <= Duration::from_secs(crate::review::HOSTED_LLM_TOTAL_TIMEOUT_SECS));
        assert!(remaining > Duration::from_secs(crate::review::HOSTED_LLM_TOTAL_TIMEOUT_SECS - 5));
    }

    #[test]
    fn remote_byok_operation_uses_the_configured_request_budget() {
        let _lock = env_lock().lock().unwrap();
        let _env = EnvRestore::capture(&[
            REQUEST_TIMEOUT_ENV,
            TOTAL_TIMEOUT_ENV,
            "POSTIL_API_KEY",
            "POSTIL_HOSTED_MODE",
        ]);
        EnvRestore::set(REQUEST_TIMEOUT_ENV, "120");
        EnvRestore::set(TOTAL_TIMEOUT_ENV, "300");
        EnvRestore::set("POSTIL_API_KEY", "test-key");
        EnvRestore::set("POSTIL_HOSTED_MODE", "0");
        let started = Instant::now();
        let client = futures::executor::block_on(LlmClient::from_env_for_remote_review(
            &Config::default(),
            started,
            Duration::from_secs(240),
            Duration::from_secs(360),
            Duration::from_secs(540),
        ))
        .unwrap();
        let operation = client.for_review_model_operation();
        let remaining = operation
            .remaining_budget(LlmPhase::Review)
            .unwrap()
            .unwrap();
        assert!(remaining > Duration::from_secs(115));
        assert!(remaining <= Duration::from_secs(120));
        assert!(operation.total_deadline.unwrap() <= started + Duration::from_secs(300));
    }

    #[test]
    fn remote_byok_operation_stays_inside_the_review_and_total_deadlines() {
        let _lock = env_lock().lock().unwrap();
        let _env = EnvRestore::capture(&[
            REQUEST_TIMEOUT_ENV,
            TOTAL_TIMEOUT_ENV,
            "POSTIL_API_KEY",
            "POSTIL_HOSTED_MODE",
        ]);
        EnvRestore::set(REQUEST_TIMEOUT_ENV, "120");
        EnvRestore::set("POSTIL_API_KEY", "test-key");
        EnvRestore::set("POSTIL_HOSTED_MODE", "0");
        for (total, review, expected) in [(45, 360, 45), (300, 30, 30)] {
            EnvRestore::set(TOTAL_TIMEOUT_ENV, &total.to_string());
            let client = futures::executor::block_on(LlmClient::from_env_for_remote_review(
                &Config::default(),
                Instant::now(),
                Duration::from_secs(240),
                Duration::from_secs(review),
                Duration::from_secs(540),
            ))
            .unwrap();
            let operation = client.for_review_model_operation();
            let remaining = operation
                .remaining_budget(LlmPhase::Review)
                .unwrap()
                .unwrap();
            assert!(remaining <= Duration::from_secs(expected));
            assert!(remaining > Duration::from_secs(expected - 5));
        }
    }

    /// Preflight prices a plan against the wave slot and then hands each
    /// operation what the phase actually leaves it. A one-operation schedule
    /// held to the wave slot spends a quarter of its phase and reports the rest
    /// as a provider failure; a many-operation schedule still has to fit.
    #[test]
    fn the_scheduled_slot_follows_the_operations_the_plan_admitted() {
        let _lock = env_lock().lock().unwrap();
        let _env = EnvRestore::capture(&[REQUEST_TIMEOUT_ENV, TOTAL_TIMEOUT_ENV, "POSTIL_API_KEY"]);
        EnvRestore::remove(TOTAL_TIMEOUT_ENV);
        EnvRestore::set("POSTIL_API_KEY", "test-key");
        // The hosted worker raises the request timeout above the per-review
        // default, so the widened slot must still respect the phase.
        EnvRestore::set(REQUEST_TIMEOUT_ENV, "420");

        let config = Config {
            model: "z-ai/glm-5.2".into(),
            scorer_enabled: false,
            ..Config::default()
        };
        let review_budget = crate::review::hosted_review_timeout_secs(&config);
        let reserve = crate::review::HOSTED_REVIEW_SCHEDULING_RESERVE_SECS;
        let wave_slot = Duration::from_secs(crate::review::LARGE_DIFF_LLM_REQUEST_TIMEOUT_SECS);

        let build = || {
            let mut client = futures::executor::block_on(LlmClient::from_env_for_remote_review(
                &config,
                Instant::now(),
                Duration::from_secs(crate::review::HOSTED_LLM_REQUEST_TIMEOUT_SECS),
                Duration::from_secs(review_budget),
                Duration::from_secs(crate::review::HOSTED_LLM_TOTAL_TIMEOUT_SECS),
            ))
            .unwrap();
            // Exercise the hosted pricing floor without requiring a managed
            // provider profile in this deadline arithmetic fixture.
            client.review_model_timeout = Some(wave_slot);
            client
        };

        // Before preflight the priced wave slot stands, so a client that never
        // schedules cannot widen itself by accident.
        let unscheduled = build();
        assert_eq!(unscheduled.scheduled_review_model_slot(), Some(wave_slot));

        let single = build();
        single
            .ensure_hosted_review_schedule(&config, 1, false, 1)
            .expect("a one-batch review must schedule");
        let single_slot = single.scheduled_review_model_slot().unwrap();
        assert!(
            single_slot > wave_slot,
            "a one-operation schedule must not be held to one wave's slot, got {single_slot:?}"
        );
        assert!(
            single_slot <= Duration::from_secs(review_budget - reserve),
            "the slot must stay inside the phase less its reserve, got {single_slot:?}"
        );

        // The regression this guards: widening a multi-wave schedule by the
        // same amount makes `required` outgrow the phase, and every such review
        // is refused before a provider is contacted.
        let many = build();
        many.ensure_hosted_review_schedule(&config, 4, false, 1)
            .expect("a four-batch review must schedule");
        let many_slot = many.scheduled_review_model_slot().unwrap();
        assert!(
            many_slot >= RETRY_ATTEMPT_RESERVE,
            "a scheduled slot must leave time for one bounded attempt"
        );
        assert!(
            many_slot
                .checked_mul(4)
                .is_some_and(|total| total <= Duration::from_secs(review_budget - reserve)),
            "four operations at {many_slot:?} must still fit the phase"
        );
        assert!(
            many_slot < single_slot,
            "more operations must divide the phase further, not less"
        );

        // Batches run concurrently, so a four-batch review is one wave and its
        // slot is the one-operation slot, not a quarter of it. Running them one
        // at a time is what put each batch under a slot the review model's tail
        // latency does not fit.
        let concurrent = build();
        concurrent
            .ensure_hosted_review_schedule(&config, 4, false, 4)
            .expect("four batches at concurrency four must schedule");
        assert_eq!(
            concurrent.scheduled_review_model_slot(),
            Some(single_slot),
            "one wave of four batches must get the same slot as one batch"
        );

        // The slot only matters if the operation actually runs under it, so
        // check the deadline the review path builds, not just the derivation.
        let operation = single.for_review_model_operation();
        let deadline = operation
            .review_model_deadline
            .expect("a hosted review operation must carry a deadline");
        assert!(
            deadline.saturating_duration_since(Instant::now()) > wave_slot,
            "the operation must run under the scheduled slot, not the priced wave slot"
        );
    }

    #[test]
    fn complete_hosted_source_schedule_shares_the_existing_phase_budget() {
        let _lock = env_lock().lock().unwrap();
        let config = Config {
            scorer_enabled: true,
            scorer: "openai/gpt-5.6-luna".into(),
            ..Config::default()
        };
        let budget = crate::review::hosted_review_timeout_secs(&config);
        assert_eq!(budget, 240);
        let mut client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(420),
            Some(Instant::now() + Duration::from_secs(budget)),
            Some(Instant::now() + Duration::from_secs(540)),
        )
        .unwrap();
        client.review_model_timeout = Some(Duration::from_secs(60));
        assert!(max_hosted_review_batches(&config, false).unwrap() >= 14);
        client
            .ensure_hosted_review_schedule(&config, 14, false, 4)
            .expect("four source waves must share the existing generation budget");
        let slot = client.scheduled_review_model_slot().unwrap();
        assert!(slot < Duration::from_secs(60));
        assert!(slot >= RETRY_ATTEMPT_RESERVE);
        assert!(slot * 4 <= Duration::from_secs(budget - 30));
        let operation = client.for_review_model_operation();
        assert!(
            operation
                .remaining_budget(LlmPhase::Review)
                .unwrap()
                .unwrap()
                <= slot
        );
        client.review_deadline = Some(Instant::now() + Duration::from_secs(45));
        assert!(
            client
                .ensure_hosted_review_schedule(&config, 14, false, 4)
                .is_err()
        );
    }

    #[test]
    fn local_from_env_keeps_the_original_480s_request_timeout() {
        let _lock = env_lock().lock().unwrap();
        let _env = EnvRestore::capture(&[REQUEST_TIMEOUT_ENV, TOTAL_TIMEOUT_ENV]);
        EnvRestore::remove(REQUEST_TIMEOUT_ENV);
        EnvRestore::remove(TOTAL_TIMEOUT_ENV);

        // The hosted path uses a shorter per-request timeout (240s) so a timeout
        // retry and fallback fit before its review deadline. Local runs have
        // no total budget by default and must keep the original, more generous
        // request timeout rather than inherit the hosted-tuned value.
        let timeouts = LlmTimeouts::from_env(DEFAULT_REQUEST_TIMEOUT_SECS, None).unwrap();

        assert_eq!(timeouts.request, Duration::from_secs(480));
        assert_ne!(
            timeouts.request,
            Duration::from_secs(crate::review::HOSTED_LLM_REQUEST_TIMEOUT_SECS)
        );
    }

    #[test]
    fn hosted_provider_contract_requires_canonical_openrouter_openai() {
        assert!(
            ensure_hosted_provider_contract(
                ApiFormat::OpenaiCompatible,
                "https://openrouter.ai/api/v1/"
            )
            .is_ok()
        );
        assert!(
            ensure_hosted_provider_contract(ApiFormat::Anthropic, "https://api.anthropic.com/v1")
                .is_err()
        );
        assert!(
            ensure_hosted_provider_contract(
                ApiFormat::OpenaiCompatible,
                "https://private.example/v1"
            )
            .is_err()
        );
    }

    #[test]
    fn review_admission_sizes_the_decorated_runtime_request() {
        let config = Config {
            model: "example/unknown-context".into(),
            ..Config::default()
        };
        let mut client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        client.request_decorations.require_openrouter_privacy = true;
        client.request_decorations.pinned_upstream_provider = Some("p".repeat(12_000));
        client.request_decorations.pinned_upstream_provider_route = Some("p".repeat(12_000));
        client.request_decorations.hosted_price_bounds = Some(Arc::new(HashMap::from([(
            config.model.clone(),
            ModelPriceBound {
                model: config.model.clone(),
                input_micros_per_million_tokens: 1,
                output_micros_per_million_tokens: 1,
            },
        )])));

        let user = "x".repeat(6_000);
        let undecorated = base_request_body(
            config.api_format,
            &config.model,
            "system",
            &user,
            REVIEW_MAX_OUTPUT_TOKENS,
            0.1,
        );
        let undecorated_required =
            serde_json::to_vec(&undecorated).unwrap().len() + REVIEW_MAX_OUTPUT_TOKENS as usize;
        assert!(undecorated_required <= conservative_context_tokens(&config.model));

        let runtime = client.request_body(
            &config.model,
            "system",
            &user,
            REVIEW_MAX_OUTPUT_TOKENS,
            0.1,
            LlmPhase::Review,
        );
        let runtime_bytes = serde_json::to_vec(&runtime).unwrap().len();
        assert!(runtime["provider"]["data_collection"] == "deny");
        assert!(runtime["provider"]["order"][0].as_str().unwrap().len() == 12_000);
        assert!(runtime["provider"].get("max_price").is_some());
        assert!(
            runtime_bytes + REVIEW_MAX_OUTPUT_TOKENS as usize
                > conservative_context_tokens(&config.model)
        );

        let error = client
            .planned_review_request_exposure(&config.model, "system", &user, REVIEW_MAX_TOKENS)
            .unwrap_err();
        assert!(error.downcast_ref::<ReviewContextExceeded>().is_some());
    }

    #[test]
    fn review_batch_admission_reserves_the_fixed_correction_wrapper() {
        let config = Config {
            model: "example/unknown-context".into(),
            ..Config::default()
        };
        let decorations = RequestDecorations::from_config(&config).unwrap();
        let user = "x".repeat(6_000);
        let initial = serialized_provider_request_bytes(
            &decorations.request_body(
                &config.model,
                "system",
                &user,
                REVIEW_MAX_OUTPUT_TOKENS,
                0.1,
                LlmPhase::Review,
                None,
            ),
            "serializing initial review request",
        )
        .unwrap();
        let admitted = serialized_review_request_bytes(
            &config,
            &config.model,
            "system",
            &user,
            REVIEW_MAX_OUTPUT_TOKENS,
        )
        .unwrap();

        assert!(admitted > initial);
        assert!(
            conservative_context_tokens(&config.model)
                .saturating_sub(REVIEW_MAX_OUTPUT_TOKENS as usize)
                .saturating_sub(admitted)
                < conservative_context_tokens(&config.model)
                    .saturating_sub(REVIEW_MAX_OUTPUT_TOKENS as usize)
                    .saturating_sub(initial)
        );
    }

    #[test]
    fn planner_selection_is_exact_unique_bounded_and_grounded() {
        let allowed = BTreeSet::from([2usize, 4, 8]);
        assert_eq!(
            validate_batch_selection(r#"{"batchIds":[8,2]}"#, &allowed, 2).unwrap(),
            vec![2, 8]
        );
        assert!(validate_batch_selection(r#"{"batchIds":[2,2]}"#, &allowed, 2).is_err());
        assert!(validate_batch_selection(r#"{"batchIds":[3]}"#, &allowed, 2).is_err());
        assert!(validate_batch_selection(r#"{"batchIds":[2,4,8]}"#, &allowed, 2).is_err());
        assert!(validate_batch_selection(r#"{"batchIds":[2],"extra":true}"#, &allowed, 2).is_err());
    }

    #[tokio::test]
    async fn planner_initial_and_schema_repair_share_the_injected_review_date() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .and(body_string_contains(
                "previous response violated the batch-selection schema",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{"finish_reason": "stop", "message": {"content": "{\"batchIds\":[2]}"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2}
            })))
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{"finish_reason": "stop", "message": {"content": "invalid"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2}
            })))
            .with_priority(2)
            .expect(1)
            .mount(&server)
            .await;
        let config = Config {
            api_base: server.uri(),
            api_format: ApiFormat::OpenaiCompatible,
            model: "provider/model".into(),
            scorer_enabled: false,
            uncertainty_resolution: false,
            concise_findings: false,
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        *client.http.lock().unwrap() = Some(reqwest::Client::new());

        client
            .plan_review_batches(
                &config,
                trusted_date(),
                "Batch 2 risk=1 kind=source\nchange",
                &BTreeSet::from([2usize]),
                1,
            )
            .await
            .unwrap();

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        for request in requests {
            let body = String::from_utf8_lossy(&request.body);
            assert_eq!(
                body.matches("UTC date 2026-08-10; later=future.").count(),
                1
            );
            assert!(!body.contains("UTC date 2026-08-11; later=future."));
        }
    }

    #[tokio::test]
    async fn zero_capacity_planner_has_no_preflight_exposure_or_provider_call() {
        let server = MockServer::start().await;
        let config = Config {
            api_base: server.uri(),
            api_format: ApiFormat::OpenaiCompatible,
            model: "openai/gpt-5-mini".into(),
            scorer_enabled: false,
            uncertainty_resolution: false,
            concise_findings: false,
            ..Config::default()
        };
        let mut client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        client.request_decorations.hosted_price_bounds = Some(Arc::new(HashMap::from([(
            "openai/gpt-5-mini".into(),
            ModelPriceBound {
                model: "openai/gpt-5-mini".into(),
                input_micros_per_million_tokens: 1,
                output_micros_per_million_tokens: 1,
            },
        )])));

        let users = ["candidate".to_string()];
        let output_tokens = [REVIEW_MAX_TOKENS];
        let admission = client
            .preflight_review_plan_with_output_limits(
                &config,
                1,
                "system",
                ReviewPreflightPrompts {
                    first_users: &users,
                    later_users: &users,
                    output_tokens: &output_tokens,
                    scorer_system: "scorer system",
                    current_utc_date: trusted_date(),
                },
                ReviewPlanSchedule {
                    planner: Some(("hostile planner manifest", 0)),
                    batch_concurrency: 1,
                },
            )
            .unwrap();
        assert_eq!(
            admission.output_tokens,
            (u64::from(REVIEW_MAX_TOKENS)
                + (MAX_REVIEW_TRANSPORT_ATTEMPTS_PER_CALL as u64 - 1)
                    * u64::from(REVIEW_MAX_OUTPUT_TOKENS))
                * MAX_LOGICAL_CALLS_PER_REVIEW_MODEL as u64
                + u64::from(MAX_ADJUDICATION_OUTPUT_TOKENS)
                    * MAX_TRANSPORT_ATTEMPTS_PER_CALL as u64
                    * MAX_LOGICAL_CALLS_PER_ADJUDICATION as u64
        );
        assert_eq!(admission.provider_attempts, 32);
        let plan = client
            .plan_review_batches(
                &config,
                trusted_date(),
                "hostile planner manifest",
                &BTreeSet::from([2usize]),
                0,
            )
            .await
            .unwrap();
        assert!(plan.batch_ids.is_empty());
        assert!(plan.model_usage.is_empty());
        assert_eq!(plan.usage.prompt_tokens, 0);
        assert_eq!(plan.usage.completion_tokens, 0);
        assert!(plan.usage.provider_cost.is_none());
        assert_eq!(client.admission.lock().unwrap().attempts, 0);
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn planner_failure_falls_back_and_preserves_usage_cost_and_incidents() {
        let server = MockServer::start().await;
        for (model, prompt_tokens, completion_tokens, cost) in [
            ("provider/primary", 10, 2, "0.000010"),
            ("provider/fallback", 20, 3, "0.000020"),
        ] {
            Mock::given(method("POST"))
                .and(path("/chat/completions"))
                .and(body_string_contains(model))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "choices": [{"finish_reason": "stop", "message": {"content": "not valid planner json"}}],
                    "usage": {
                        "prompt_tokens": prompt_tokens,
                        "completion_tokens": completion_tokens,
                        "cost": serde_json::from_str::<serde_json::Value>(cost).unwrap()
                    }
                })))
                .expect(2)
                .mount(&server)
                .await;
        }
        let config = Config {
            api_base: server.uri(),
            api_format: ApiFormat::OpenaiCompatible,
            model: "provider/primary".into(),
            cascade: vec!["provider/fallback".into()],
            scorer_enabled: false,
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        *client.http.lock().unwrap() = Some(reqwest::Client::new());

        let result = client
            .plan_review_batches(
                &config,
                trusted_date(),
                "Batch 2 risk=1 kind=source\nchange",
                &BTreeSet::from([2usize]),
                1,
            )
            .await
            .unwrap();

        assert!(result.fallback_used);
        assert!(result.batch_ids.is_empty());
        assert_eq!(result.usage.prompt_tokens, 60);
        assert_eq!(result.usage.completion_tokens, 10);
        assert_eq!(result.usage.provider_cost.unwrap().to_string(), "0.00006");
        assert_eq!(result.model_usage.len(), 4);
        assert!(
            result
                .model_usage
                .iter()
                .all(|usage| usage.role == Some(ModelUsageRole::ReviewPlanner))
        );
        assert_eq!(result.model_incidents.len(), 4);
        assert!(result.model_incidents.iter().all(|incident| {
            incident.phase == ModelIncidentPhase::Planner
                && incident.category == ModelIncidentCategory::InvalidOutput
                && incident.recovered
                && incident.recovery == Some(ModelIncidentRecovery::Fallback)
        }));
        assert!(result.usage_accounting_complete);
    }

    #[tokio::test]
    async fn planner_schema_repair_preserves_usage_cost_and_recovery_incident() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .and(body_string_contains("The previous response was invalid"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{"finish_reason": "stop", "message": {"content": "{\"batchIds\":[2]}"}}],
                "usage": {
                    "prompt_tokens": 20,
                    "completion_tokens": 3,
                    "cost": serde_json::from_str::<serde_json::Value>("0.000020").unwrap()
                }
            })))
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{"finish_reason": "stop", "message": {"content": "not valid planner json"}}],
                "usage": {
                    "prompt_tokens": 10,
                    "completion_tokens": 2,
                    "cost": serde_json::from_str::<serde_json::Value>("0.000010").unwrap()
                }
            })))
            .with_priority(2)
            .expect(1)
            .mount(&server)
            .await;
        let config = Config {
            api_base: server.uri(),
            api_format: ApiFormat::OpenaiCompatible,
            model: "provider/model".into(),
            scorer_enabled: false,
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        *client.http.lock().unwrap() = Some(reqwest::Client::new());

        let result = client
            .plan_review_batches(
                &config,
                trusted_date(),
                "Batch 2 risk=1 kind=source\nchange",
                &BTreeSet::from([2usize]),
                1,
            )
            .await
            .unwrap();

        assert!(!result.fallback_used);
        assert_eq!(result.batch_ids, vec![2]);
        assert_eq!(result.usage.prompt_tokens, 30);
        assert_eq!(result.usage.completion_tokens, 5);
        assert_eq!(result.usage.provider_cost.unwrap().to_string(), "0.00003");
        assert_eq!(result.model_usage.len(), 2);
        assert_eq!(result.model_incidents.len(), 1);
        let incident = &result.model_incidents[0];
        assert_eq!(incident.phase, ModelIncidentPhase::Planner);
        assert_eq!(incident.category, ModelIncidentCategory::InvalidOutput);
        assert!(incident.recovered);
        assert_eq!(incident.recovery, Some(ModelIncidentRecovery::Repair));
        assert!(result.usage_accounting_complete);
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        let request_bodies = requests
            .iter()
            .map(|request| String::from_utf8_lossy(&request.body))
            .collect::<Vec<_>>();
        assert!(
            request_bodies
                .iter()
                .all(|body| { body.matches("UTC date 2026-08-10; later=future.").count() == 1 })
        );
        assert_eq!(
            request_bodies
                .iter()
                .filter(|body| body.contains("violated the batch-selection schema"))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn output_exhausted_review_retries_complete_request_with_expanded_budget() {
        let server = MockServer::start().await;
        let review = r#"{"summary":"","findings":[]}"#;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .and(body_string_contains("\"max_tokens\":16000"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{"finish_reason": "stop", "message": {"content": review}}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 3}
            })))
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .and(body_string_contains("\"max_tokens\":8000"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{"finish_reason": "length", "message": {"content": "{\"summary\":\"partial"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 8000}
            })))
            .with_priority(2)
            .expect(1)
            .mount(&server)
            .await;
        let config = Config {
            api_base: server.uri(),
            api_format: ApiFormat::OpenaiCompatible,
            model: "provider/model".into(),
            scorer_enabled: false,
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        *client.http.lock().unwrap() = Some(reqwest::Client::new());

        let result = client.review(&config, "system", "user").await.unwrap();
        assert!(result.findings.is_empty());
        assert_eq!(result.model_usage.len(), 2);
        assert!(result.model_incidents.is_empty());
        assert_eq!(result.usage.prompt_tokens, 30);
        assert_eq!(result.usage.completion_tokens, 8_003);
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|request| {
            let body = String::from_utf8_lossy(&request.body);
            body.contains("\"content\":\"user\"")
                && !body.contains("You repair malformed JSON")
                && request
                    .headers
                    .get("x-postil-review-route")
                    .and_then(|value| value.to_str().ok())
                    == Some("source")
                && request
                    .headers
                    .get("x-postil-review-call-phase")
                    .and_then(|value| value.to_str().ok())
                    == Some("initial")
        }));
    }

    #[tokio::test]
    async fn review_route_metadata_survives_each_expanded_output_budget() {
        for (route, route_name, initial_tokens, expanded_tokens) in [
            (
                ReviewRequestRoute::Synthesis,
                "synthesis",
                4_000_u32,
                8_000_u32,
            ),
            (ReviewRequestRoute::Source, "source", 6_000_u32, 12_000_u32),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/chat/completions"))
                .and(body_string_contains(format!(
                    "\"max_tokens\":{expanded_tokens}"
                )))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "choices": [{"finish_reason": "stop", "message": {"content": "{\"summary\":\"\",\"findings\":[]}"}}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 3}
                })))
                .with_priority(1)
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path("/chat/completions"))
                .and(body_string_contains(format!("\"max_tokens\":{initial_tokens}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "choices": [{"finish_reason": "length", "message": {"content": "{\"summary\":\"partial"}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": initial_tokens}
                })))
                .with_priority(2)
                .expect(1)
                .mount(&server)
                .await;
            let config = Config {
                api_base: server.uri(),
                api_format: ApiFormat::OpenaiCompatible,
                model: "provider/model".into(),
                scorer_enabled: false,
                ..Config::default()
            };
            let client = LlmClient::build(
                &config,
                "test-key".into(),
                Duration::from_secs(2),
                None,
                None,
            )
            .unwrap();
            *client.http.lock().unwrap() = Some(reqwest::Client::new());
            let system = crate::prompt::system_prompt(
                &config,
                time::Date::from_calendar_date(2026, time::Month::August, 10).unwrap(),
            );

            let result = client
                .review_validated_with_safe_output_limit(
                    &config,
                    &system,
                    "user",
                    initial_tokens,
                    route,
                    |_| Ok(()),
                )
                .await
                .unwrap();
            assert!(result.findings.is_empty());
            let requests = server.received_requests().await.unwrap();
            assert_eq!(requests.len(), 2);
            assert_eq!(
                requests
                    .iter()
                    .map(
                        |request| request.body_json::<serde_json::Value>().unwrap()["max_tokens"]
                            .as_u64()
                            .unwrap()
                    )
                    .collect::<Vec<_>>(),
                vec![u64::from(initial_tokens), u64::from(expanded_tokens)]
            );
            assert!(requests.iter().all(|request| {
                String::from_utf8_lossy(&request.body)
                    .contains("UTC date 2026-08-10; later=future.")
                    && request
                        .headers
                        .get("x-postil-review-route")
                        .and_then(|value| value.to_str().ok())
                        == Some(route_name)
                    && request
                        .headers
                        .get("x-postil-review-call-phase")
                        .and_then(|value| value.to_str().ok())
                        == Some("initial")
            }));
        }
    }

    #[tokio::test]
    async fn stored_login_schema_repair_reports_each_returned_model() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .and(body_string_contains("You repair malformed JSON"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "model": "cloud/repair-model",
                "choices": [{"finish_reason": "stop", "message": {"content": "{\"summary\":\"\",\"findings\":[]}"}}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 3}
            })))
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "model": "cloud/initial-model",
                "choices": [{"finish_reason": "stop", "message": {"content": "malformed"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2}
            })))
            .with_priority(2)
            .expect(1)
            .mount(&server)
            .await;
        let config = Config {
            api_base: server.uri(),
            model: "stored/stale-model".into(),
            stored_login_authority: true,
            scorer_enabled: false,
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        *client.http.lock().unwrap() = Some(reqwest::Client::new());
        let result = client
            .review_validated_with_safe_output_limit(
                &config,
                "system",
                "user",
                4_000,
                ReviewRequestRoute::Source,
                |_| Ok(()),
            )
            .await
            .unwrap();
        assert_eq!(result.model_used, "cloud/repair-model");
        assert_eq!(result.model_usage.len(), 2);
        assert_eq!(result.model_usage[0].model, "cloud/initial-model");
        assert_eq!(result.model_usage[1].model, "cloud/repair-model");
        assert_eq!(result.usage.prompt_tokens, 30);
        assert_eq!(result.usage.completion_tokens, 5);
    }

    #[tokio::test]
    async fn synthesis_schema_repair_keeps_explicit_route_metadata() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .and(body_string_contains("You repair malformed JSON"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{"finish_reason": "stop", "message": {"content": "{\"summary\":\"\",\"findings\":[]}"}}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 3}
            })))
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{"finish_reason": "stop", "message": {"content": "malformed"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2}
            })))
            .with_priority(2)
            .expect(1)
            .mount(&server)
            .await;
        let config = Config {
            api_base: server.uri(),
            api_format: ApiFormat::OpenaiCompatible,
            model: "provider/model".into(),
            scorer_enabled: false,
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        *client.http.lock().unwrap() = Some(reqwest::Client::new());
        let system = crate::prompt::system_prompt(
            &config,
            time::Date::from_calendar_date(2026, time::Month::August, 10).unwrap(),
        );

        let result = client
            .review_validated_with_safe_output_limit(
                &config,
                &system,
                "user",
                4_000,
                ReviewRequestRoute::Synthesis,
                |_| Ok(()),
            )
            .await
            .unwrap();
        assert!(result.findings.is_empty());
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|request| {
            String::from_utf8_lossy(&request.body).contains("UTC date 2026-08-10; later=future.")
        }));
        assert_eq!(
            requests
                .iter()
                .map(|request| {
                    (
                        request
                            .headers
                            .get("x-postil-review-route")
                            .and_then(|value| value.to_str().ok()),
                        request
                            .headers
                            .get("x-postil-review-call-phase")
                            .and_then(|value| value.to_str().ok()),
                    )
                })
                .collect::<Vec<_>>(),
            vec![
                (Some("synthesis"), Some("initial")),
                (Some("synthesis"), Some("schema-repair")),
            ]
        );
    }

    #[tokio::test]
    async fn review_rejects_before_contact_when_only_the_initial_output_budget_fits() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let config = Config {
            api_base: server.uri(),
            api_format: ApiFormat::OpenaiCompatible,
            model: "example/unknown-context".into(),
            scorer_enabled: false,
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        *client.http.lock().unwrap() = Some(reqwest::Client::new());

        let error = client
            .review(&config, "system", &"x".repeat(16_500))
            .await
            .unwrap_err();

        assert!(!error.is_provider());
        assert!(
            error
                .error
                .chain()
                .any(|cause| cause.downcast_ref::<ReviewContextExceeded>().is_some())
        );
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn repeated_output_exhaustion_fails_without_repairing_partial_content() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{"finish_reason": "length", "message": {"content": "{\"summary\":\"partial"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 8000}
            })))
            .expect(2)
            .mount(&server)
            .await;
        let config = Config {
            api_base: server.uri(),
            api_format: ApiFormat::OpenaiCompatible,
            model: "provider/model".into(),
            scorer_enabled: false,
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        *client.http.lock().unwrap() = Some(reqwest::Client::new());

        let _error = client.review(&config, "system", "user").await.unwrap_err();
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|request| {
            !String::from_utf8_lossy(&request.body).contains("You repair malformed JSON")
        }));
    }

    #[tokio::test]
    async fn over_limit_finding_fails_after_one_bounded_semantic_repair() {
        let server = MockServer::start().await;
        let body = format!("{}.", "word ".repeat(250));
        let review = serde_json::json!({
            "summary": "A merge-relevant issue.",
            "findings": [{
                "path": "src/lib.rs",
                "line": 1,
                "severity": "warn",
                "kind": "risk",
                "confidence": 0.9,
                "repositoryContext": {"claim": "none"},
                "title": "Keep the complete finding",
                "body": body,
                "evidence": "changed();"
            }]
        })
        .to_string();
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{"finish_reason": "stop", "message": {"content": review}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2}
            })))
            .expect(2)
            .mount(&server)
            .await;
        let config = Config {
            api_base: server.uri(),
            api_format: ApiFormat::OpenaiCompatible,
            model: "provider/model".into(),
            scorer_enabled: false,
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        *client.http.lock().unwrap() = Some(reqwest::Client::new());

        let error = client
            .review_validated(&config, "system", "user", |review| {
                review
                    .findings
                    .iter()
                    .try_for_each(crate::envelope::validate_finding_publication)
            })
            .await
            .unwrap_err();
        let detail = format!("{error:#}");
        assert!(detail.contains("validation categories: callerValidation=1"));
        assert!(!detail.contains("word word"));
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests
                .iter()
                .map(|request| {
                    (
                        request
                            .headers
                            .get("x-postil-review-route")
                            .and_then(|value| value.to_str().ok()),
                        request
                            .headers
                            .get("x-postil-review-call-phase")
                            .and_then(|value| value.to_str().ok()),
                    )
                })
                .collect::<Vec<_>>(),
            vec![
                (Some("source"), Some("initial")),
                (Some("source"), Some("semantic-retry")),
            ]
        );
    }

    #[test]
    fn review_output_shape_reports_structure_without_model_text() {
        let missing = safe_review_output_shape("model prose without JSON");
        assert_eq!(missing, "bytes=24 jsonObject=missing");

        let malformed = safe_review_output_shape(r#"prefix {"summary":"private text""#);
        assert!(malformed.contains("jsonObject=incomplete"));
        assert!(!malformed.contains("private text"));

        let wrong_shape = safe_review_output_shape(
            r#"{"summary":false,"findings":[{"path":"private.rs","line":"7","severity":"warn"}]}"#,
        );
        assert!(wrong_shape.contains("summary=boolean"));
        assert!(wrong_shape.contains("findings=array:1"));
        assert!(wrong_shape.contains("invalidFindingShapes=1"));
        assert!(!wrong_shape.contains("private.rs"));
    }

    #[tokio::test]
    async fn planner_model_cascade_marks_fallback_and_preserves_incidents() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .and(body_string_contains("provider/primary"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{"finish_reason": "stop", "message": {"content": "invalid"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2}
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .and(body_string_contains("provider/fallback"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{"finish_reason": "stop", "message": {"content": "{\"batchIds\":[2]}"}}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 3}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let config = Config {
            api_base: server.uri(),
            api_format: ApiFormat::OpenaiCompatible,
            model: "provider/primary".into(),
            cascade: vec!["provider/fallback".into()],
            scorer_enabled: false,
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        *client.http.lock().unwrap() = Some(reqwest::Client::new());

        let result = client
            .plan_review_batches(
                &config,
                trusted_date(),
                "Batch 2 risk=1 kind=source\nchange",
                &BTreeSet::from([2usize]),
                1,
            )
            .await
            .unwrap();

        assert!(result.fallback_used);
        assert_eq!(result.batch_ids, vec![2]);
        assert_eq!(result.usage.prompt_tokens, 40);
        assert_eq!(result.usage.completion_tokens, 7);
        assert_eq!(result.model_usage.len(), 3);
        assert_eq!(result.model_incidents.len(), 2);
        assert!(result.model_incidents.iter().all(|incident| {
            incident.phase == ModelIncidentPhase::Planner
                && incident.category == ModelIncidentCategory::InvalidOutput
                && incident.recovered
                && incident.recovery == Some(ModelIncidentRecovery::Fallback)
        }));
    }

    #[test]
    fn exhausted_output_retry_ceiling_is_phase_aware() {
        assert_eq!(
            LlmPhase::Review.exhausted_output_retry_max_tokens("provider/model", REVIEW_MAX_TOKENS),
            EXHAUSTED_OUTPUT_RETRY_MAX_TOKENS
        );
        assert_eq!(
            LlmPhase::Planner
                .exhausted_output_retry_max_tokens("provider/model", PLANNER_MAX_TOKENS),
            PLANNER_MAX_TOKENS * 2
        );
        let scorer_tokens = scorer_max_tokens(SCORER_MAX_FINDINGS).unwrap();
        assert_eq!(
            LlmPhase::Scorer {
                expected_len: SCORER_MAX_FINDINGS,
            }
            .exhausted_output_retry_max_tokens("provider/model", scorer_tokens),
            scorer_tokens
        );
        assert_eq!(
            LlmPhase::Attribution.exhausted_output_retry_max_tokens("provider/model", 1_000),
            1_000
        );
        assert_eq!(
            LlmPhase::Review.exhausted_output_retry_max_tokens(
                "provider/model",
                EXHAUSTED_OUTPUT_RETRY_MAX_TOKENS + 1
            ),
            EXHAUSTED_OUTPUT_RETRY_MAX_TOKENS + 1
        );
    }

    #[test]
    fn glm_output_retry_admission_reserves_each_confirmed_route() {
        let client = LlmClient::build(
            &Config::default(),
            "test-key".into(),
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        for (initial, expanded) in [(4_000, 16_000), (8_000, 32_000)] {
            let path = client
                .planned_request_path(
                    "z-ai/glm-5.2",
                    "system",
                    "user",
                    initial,
                    0.1,
                    LlmPhase::Review,
                )
                .unwrap();
            assert_eq!(path.attempts[0].1, initial as usize);
            assert!(
                path.attempts[1..]
                    .iter()
                    .all(|attempt| attempt.1 == expanded)
            );
            assert_eq!(
                LlmPhase::Review.exhausted_output_retry_max_tokens("z-ai/glm-5.2", initial),
                expanded as u32
            );
        }
        assert_eq!(review_max_output_tokens("z-ai/glm-5.2"), 32_000);
        assert_eq!(review_max_output_tokens("provider/model"), 16_000);
        for model in ["provider/model", "z-ai/glm-5.2-other"] {
            assert_eq!(
                LlmPhase::Review.exhausted_output_retry_max_tokens(model, 8_000),
                16_000
            );
        }
        assert_eq!(
            LlmPhase::Review.exhausted_output_retry_max_tokens("z-ai/glm-5.2", 6_000),
            12_000
        );
        assert_eq!(
            LlmPhase::Planner.exhausted_output_retry_max_tokens("z-ai/glm-5.2", 8_000),
            16_000
        );
        assert_eq!(
            LlmPhase::Scorer { expected_len: 1 }
                .exhausted_output_retry_max_tokens("z-ai/glm-5.2", 8_000),
            8_000
        );
        let user = "x".repeat(100_000);
        assert!(
            client
                .planned_request_path(
                    "z-ai/glm-5.2",
                    "system",
                    &user,
                    8_000,
                    0.1,
                    LlmPhase::Review
                )
                .is_err()
        );
        assert!(
            client
                .planned_request_path(
                    "openai/gpt-6-luna",
                    "system",
                    &user,
                    8_000,
                    0.1,
                    LlmPhase::Review
                )
                .is_ok()
        );
    }

    #[tokio::test]
    async fn glm_output_retry_preserves_usage_and_stops_after_one_expansion() {
        for (initial, expanded, route) in [
            (4_000, 16_000, ReviewRequestRoute::Synthesis),
            (8_000, 32_000, ReviewRequestRoute::Source),
        ] {
            for first_usage in [true, false] {
                for retry_exhausted in [true, false] {
                    let server = MockServer::start().await;
                    let mut first = json!({"model":"z-ai/glm-5.2","provider":"Fireworks","choices":[{"finish_reason":"length","message":{"content":null,"reasoning":"budget exhausted"}}]});
                    if first_usage {
                        first["usage"] = json!({"prompt_tokens":10,"completion_tokens":initial,"cost":0.000003,"completion_tokens_details":{"reasoning_tokens":initial}});
                    }
                    Mock::given(method("POST"))
                        .respond_with(ResponseTemplate::new(200).set_body_json(first))
                        .up_to_n_times(1)
                        .with_priority(1)
                        .expect(1)
                        .mount(&server)
                        .await;
                    let second = if retry_exhausted {
                        json!({"finish_reason":"length","message":{"content":null,"reasoning":"budget exhausted"}})
                    } else {
                        json!({"finish_reason":"stop","message":{"content":"{\"findings\":[],\"gate\":{\"blocking\":false,\"reason\":\"clean\"}}"}})
                    };
                    Mock::given(method("POST")).respond_with(ResponseTemplate::new(200).set_body_json(json!({"model":"z-ai/glm-5.2","provider":"Fireworks","choices":[second],"usage":{"prompt_tokens":12,"completion_tokens":50,"cost":0.000004}}))).with_priority(2).expect(1).mount(&server).await;
                    let client = pinned_route_client(&server);
                    let mut usage = Usage::default();
                    let mut calls = Vec::new();
                    let mut complete = true;
                    let result = client
                        .chat_inner(
                            "z-ai/glm-5.2",
                            None,
                            "system",
                            "user",
                            &mut usage,
                            &mut calls,
                            &mut complete,
                            initial,
                            0.1,
                            LlmPhase::Review,
                            LlmCallPhase::Initial,
                            Some(route),
                        )
                        .await;
                    assert_eq!(result.is_err(), retry_exhausted);
                    if let Ok(success) = result {
                        let review: serde_json::Value =
                            serde_json::from_str(&success.content).unwrap();
                        assert_eq!(review["gate"]["blocking"], false);
                    }
                    let requests = server.received_requests().await.unwrap();
                    assert_eq!(requests.len(), 2);
                    assert_eq!(
                        requests
                            .iter()
                            .map(
                                |r| r.body_json::<serde_json::Value>().unwrap()["max_tokens"]
                                    .as_u64()
                                    .unwrap()
                            )
                            .collect::<Vec<_>>(),
                        vec![initial as u64, expanded]
                    );
                    assert_eq!(calls.len(), 2);
                    assert_eq!(complete, first_usage);
                    assert_eq!(usage.prompt_tokens, if first_usage { 22 } else { 12 });
                    assert_eq!(
                        usage.completion_tokens,
                        if first_usage { initial as u64 + 50 } else { 50 }
                    );
                    assert_eq!(usage.cost_micros, Some(if first_usage { 7 } else { 4 }));
                }
            }
        }
    }

    #[tokio::test]
    async fn glm_initial_capacity_avoids_a_retry_that_exceeds_the_review_slot() {
        // A tenth-scale mock of the observed 34s first response and 60s slot.
        // Restarting a 27s generation after an exhausted 8k response cannot fit.
        let slot = Duration::from_secs(6);
        let first_delay = Duration::from_millis(3_400);
        let restarted_delay = Duration::from_millis(2_700);
        let single_delay = Duration::from_millis(5_400);
        assert!(first_delay + restarted_delay > slot);
        assert!(single_delay < slot);

        let old_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains("\"max_tokens\":8000"))
            .respond_with(ResponseTemplate::new(200).set_delay(first_delay).set_body_json(json!({
                "model":"z-ai/glm-5.2", "provider":"Fireworks",
                "choices":[{"finish_reason":"length","message":{"content":null,"reasoning":"budget exhausted"}}],
                "usage":{"prompt_tokens":10,"completion_tokens":8000,"cost":0.000003}
            })))
            .expect(1)
            .mount(&old_server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains("\"max_tokens\":32000"))
            .respond_with(ResponseTemplate::new(200).set_delay(restarted_delay).set_body_json(json!({
                "model":"z-ai/glm-5.2", "provider":"Fireworks",
                "choices":[{"finish_reason":"stop","message":{"content":"{\"summary\":\"\",\"findings\":[]}"}}],
                "usage":{"prompt_tokens":12,"completion_tokens":50,"cost":0.000004}
            })))
            .expect(1)
            .mount(&old_server)
            .await;
        let mut old_client = pinned_route_client(&old_server);
        old_client.request_timeout = slot;
        old_client.review_model_timeout = Some(slot);
        let old_operation = old_client.for_review_model_operation();
        let mut old_usage = Usage::default();
        let mut old_calls = Vec::new();
        let mut old_accounting_complete = true;
        let old_result = old_operation
            .chat_inner(
                "z-ai/glm-5.2",
                None,
                "system",
                "user",
                &mut old_usage,
                &mut old_calls,
                &mut old_accounting_complete,
                8_000,
                0.1,
                LlmPhase::Review,
                LlmCallPhase::Initial,
                Some(ReviewRequestRoute::Source),
            )
            .await;
        assert!(old_result.is_err());
        assert_eq!(old_server.received_requests().await.unwrap().len(), 2);
        assert_eq!(old_usage.cost_micros, Some(3));

        let new_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains("\"max_tokens\":32000"))
            .respond_with(ResponseTemplate::new(200).set_delay(single_delay).set_body_json(json!({
                "model":"z-ai/glm-5.2", "provider":"Fireworks",
                "choices":[{"finish_reason":"stop","message":{"content":"{\"summary\":\"\",\"findings\":[]}"}}],
                "usage":{"prompt_tokens":12,"completion_tokens":50,"cost":0.000004}
            })))
            .expect(1)
            .mount(&new_server)
            .await;
        let config = Config {
            model: "z-ai/glm-5.2".into(),
            scorer_enabled: false,
            ..Config::default()
        };
        let mut client = pinned_route_client(&new_server);
        client.request_timeout = slot;
        client.review_model_timeout = Some(slot);
        let review = client
            .review_validated_with_safe_output_limit(
                &config,
                "system",
                "user",
                8_000,
                ReviewRequestRoute::Source,
                |_| Ok(()),
            )
            .await
            .unwrap();
        assert!(review.findings.is_empty());
        assert_eq!(new_server.received_requests().await.unwrap().len(), 1);
        assert_eq!(review.usage.cost_micros, Some(4));
        assert!(review.usage_accounting_complete);
        for (requested, expected) in [(4_000, 16_000), (8_000, 32_000)] {
            let path = client
                .planned_review_request_paths("z-ai/glm-5.2", "system", "user", requested)
                .unwrap();
            assert!(
                path.iter()
                    .all(|call| call.attempts.iter().all(|attempt| attempt.1 == expected))
            );
            assert_eq!(
                initial_review_output_tokens("provider/model", requested),
                requested
            );
        }
        assert_eq!(initial_review_output_tokens("z-ai/glm-5.2", 6_000), 6_000);
    }

    #[test]
    fn hosted_review_preflight_accounts_for_every_executable_request_path() {
        let config = Config {
            model: "provider/generator-primary".into(),
            cascade: vec!["provider/generator-fallback".into()],
            scorer: "openai/gpt-5-mini".into(),
            scorer_fallback: "provider/scorer-fallback".into(),
            scorer_enabled: true,
            ..Config::default()
        };
        let mut client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        client.request_decorations.hosted_price_bounds = Some(Arc::new(HashMap::from([
            (
                "provider/generator-primary".into(),
                ModelPriceBound {
                    model: "provider/generator-primary".into(),
                    input_micros_per_million_tokens: 1,
                    output_micros_per_million_tokens: 1,
                },
            ),
            (
                "provider/generator-fallback".into(),
                ModelPriceBound {
                    model: "provider/generator-fallback".into(),
                    input_micros_per_million_tokens: 1,
                    output_micros_per_million_tokens: 1,
                },
            ),
            (
                "openai/gpt-5-mini".into(),
                ModelPriceBound {
                    model: "openai/gpt-5-mini".into(),
                    input_micros_per_million_tokens: 1,
                    output_micros_per_million_tokens: 1,
                },
            ),
            (
                "provider/scorer-fallback".into(),
                ModelPriceBound {
                    model: "provider/scorer-fallback".into(),
                    input_micros_per_million_tokens: 1,
                    output_micros_per_million_tokens: 1,
                },
            ),
        ])));

        let users = ["candidate".to_string()];
        let output_tokens = [REVIEW_MAX_TOKENS];
        let admission = client
            .preflight_review_plan_with_output_limits(
                &config,
                1,
                "system",
                ReviewPreflightPrompts {
                    first_users: &users,
                    later_users: &users,
                    output_tokens: &output_tokens,
                    scorer_system: "scorer system",
                    current_utc_date: trusted_date(),
                },
                ReviewPlanSchedule {
                    planner: None,
                    batch_concurrency: 1,
                },
            )
            .unwrap();
        let review_per_model = (u64::from(REVIEW_MAX_TOKENS)
            + (MAX_REVIEW_TRANSPORT_ATTEMPTS_PER_CALL as u64 - 1)
                * u64::from(REVIEW_MAX_OUTPUT_TOKENS))
            * MAX_LOGICAL_CALLS_PER_REVIEW_MODEL as u64;
        let scorer_per_model = u64::from(scorer_max_tokens(SCORER_MAX_FINDINGS).unwrap())
            * MAX_TRANSPORT_ATTEMPTS_PER_CALL as u64
            * MAX_LOGICAL_CALLS_PER_SCORER_MODEL as u64;
        let resolution_per_model = 1_024_u64
            * MAX_TRANSPORT_ATTEMPTS_PER_CALL as u64
            * MAX_LOGICAL_CALLS_PER_RESOLUTION_MODEL as u64
            * crate::resolve::MAX_FINDINGS as u64;
        let compression_per_model = 512_u64
            * MAX_TRANSPORT_ATTEMPTS_PER_CALL as u64
            * MAX_LOGICAL_CALLS_PER_BREVITY_MODEL as u64
            * crate::brevity::MAX_COMPRESSIONS as u64;
        assert_eq!(
            admission.output_tokens,
            2 * (review_per_model
                + scorer_per_model
                + resolution_per_model
                + compression_per_model)
                + u64::from(MAX_ADJUDICATION_OUTPUT_TOKENS)
                    * MAX_TRANSPORT_ATTEMPTS_PER_CALL as u64
                    * MAX_LOGICAL_CALLS_PER_ADJUDICATION as u64
        );
        assert_eq!(admission.provider_attempts, 160);
        assert_eq!(admission.projected_cost_micros, 320);
    }

    #[test]
    fn hosted_review_admission_prices_output_heavy_candidates_independently_of_input_size() {
        let config = Config {
            model: "openai/gpt-5-mini".into(),
            scorer_enabled: false,
            uncertainty_resolution: false,
            concise_findings: false,
            ..Config::default()
        };
        let mut client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        client.request_decorations.hosted_price_bounds = Some(Arc::new(HashMap::from([(
            "openai/gpt-5-mini".into(),
            ModelPriceBound {
                model: "openai/gpt-5-mini".into(),
                input_micros_per_million_tokens: 1,
                output_micros_per_million_tokens: 1,
            },
        )])));
        let users = ["x".repeat(10_000), "small".to_string()];
        let output_tokens = [REVIEW_MAX_TOKENS, REVIEW_MAX_OUTPUT_TOKENS];

        let admission = client
            .preflight_review_plan_with_output_limits(
                &config,
                1,
                "system",
                ReviewPreflightPrompts {
                    first_users: &users,
                    later_users: &users,
                    output_tokens: &output_tokens,
                    scorer_system: "unused scorer system",
                    current_utc_date: trusted_date(),
                },
                ReviewPlanSchedule {
                    planner: None,
                    batch_concurrency: 1,
                },
            )
            .unwrap();

        assert_eq!(
            admission.output_tokens,
            u64::from(REVIEW_MAX_OUTPUT_TOKENS)
                * MAX_REVIEW_TRANSPORT_ATTEMPTS_PER_CALL as u64
                * MAX_LOGICAL_CALLS_PER_REVIEW_MODEL as u64
                + u64::from(MAX_ADJUDICATION_OUTPUT_TOKENS)
                    * MAX_TRANSPORT_ATTEMPTS_PER_CALL as u64
                    * MAX_LOGICAL_CALLS_PER_ADJUDICATION as u64
        );
        assert_eq!(admission.provider_attempts, 32);
    }

    #[test]
    fn scorer_repair_preflight_covers_surviving_json_expansion() {
        let config = Config {
            scorer_enabled: true,
            scorer: "provider/scorer".into(),
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        let system = crate::prompt::scorer_system_prompt(&config, trusted_date());
        let user = "candidate";
        let max_tokens = scorer_max_tokens(SCORER_MAX_FINDINGS).unwrap();
        let (planned_bytes, _) = client
            .planned_scorer_request_exposure(
                &config.scorer,
                &system,
                user,
                max_tokens,
                SCORER_MAX_FINDINGS,
            )
            .unwrap();
        let invalid = "\\".repeat(max_tokens as usize * SCORER_REPAIR_BYTES_PER_OUTPUT_TOKEN);
        let repair_body = client.request_body(
            &config.scorer,
            &scorer_repair_system(&system),
            &scorer_repair_user(user, &invalid),
            max_tokens,
            0.0,
            LlmPhase::Scorer {
                expected_len: SCORER_MAX_FINDINGS,
            },
        );
        let runtime_bytes = serialized_provider_request_bytes(
            &repair_body,
            "serializing scorer repair regression shape",
        )
        .unwrap();
        assert!(planned_bytes >= runtime_bytes);
    }

    #[test]
    fn hosted_review_plan_admits_bounded_selection_independent_of_raw_batch_count() {
        let config = Config {
            model: "openai/gpt-5-mini".into(),
            scorer_enabled: false,
            ..Config::default()
        };
        let mut client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        client.request_decorations.hosted_price_bounds = Some(Arc::new(HashMap::from([(
            "openai/gpt-5-mini".into(),
            ModelPriceBound {
                model: "openai/gpt-5-mini".into(),
                input_micros_per_million_tokens: 1,
                output_micros_per_million_tokens: 1,
            },
        )])));
        let users = vec![
            "\"".repeat(crate::review::MAX_HOSTED_REVIEW_BATCH_BYTES);
            crate::review::MAX_HOSTED_SELECTED_BATCHES
        ];
        let output_tokens = vec![REVIEW_MAX_TOKENS; crate::review::MAX_HOSTED_SELECTED_BATCHES];
        let manifest = "m".repeat(96_000);
        let admission = client
            .preflight_review_plan_with_output_limits(
                &config,
                crate::review::MAX_HOSTED_SELECTED_BATCHES,
                "system",
                ReviewPreflightPrompts {
                    first_users: &users,
                    later_users: &users,
                    output_tokens: &output_tokens,
                    scorer_system: "scorer system",
                    current_utc_date: trusted_date(),
                },
                ReviewPlanSchedule {
                    planner: Some((&manifest, 1)),
                    batch_concurrency: 1,
                },
            )
            .unwrap();
        assert_eq!(
            admission.output_tokens,
            (u64::from(REVIEW_MAX_TOKENS)
                + (MAX_REVIEW_TRANSPORT_ATTEMPTS_PER_CALL as u64 - 1)
                    * u64::from(REVIEW_MAX_OUTPUT_TOKENS))
                * MAX_LOGICAL_CALLS_PER_REVIEW_MODEL as u64
                * crate::review::MAX_HOSTED_SELECTED_BATCHES as u64
                + u64::from(PLANNER_MAX_TOKENS + 2 * PLANNER_MAX_TOKENS * 2)
                    * MAX_LOGICAL_CALLS_PER_REVIEW_MODEL as u64
                + 1_024_u64
                    * MAX_TRANSPORT_ATTEMPTS_PER_CALL as u64
                    * MAX_LOGICAL_CALLS_PER_RESOLUTION_MODEL as u64
                    * crate::resolve::MAX_FINDINGS as u64
                + 512_u64
                    * MAX_TRANSPORT_ATTEMPTS_PER_CALL as u64
                    * MAX_LOGICAL_CALLS_PER_BREVITY_MODEL as u64
                    * crate::brevity::MAX_COMPRESSIONS as u64
                + u64::from(MAX_ADJUDICATION_OUTPUT_TOKENS)
                    * MAX_TRANSPORT_ATTEMPTS_PER_CALL as u64
                    * MAX_LOGICAL_CALLS_PER_ADJUDICATION as u64
        );
        assert_eq!(admission.provider_attempts, 187);
        assert_eq!(client.admission.lock().unwrap().attempts, 0);
    }

    /// The shipped provisional hosted profile must actually clear the operation
    /// cost cap. The neighbouring plan test prices every token at one micro per
    /// million, so it cannot observe the cap at all; this one uses the real
    /// admitted price bounds, which is the only way a cap that rejects every
    /// production review shows up as a test failure rather than an outage.
    #[test]
    fn hosted_review_plan_is_admitted_at_shipped_price_bounds() {
        let profile: crate::config::QualificationCandidateProfile =
            serde_json::from_str(include_str!("../provisional-models.json")).unwrap();
        let config = Config {
            model: profile.generator_chain[0].clone(),
            cascade: profile.generator_chain[1..].to_vec(),
            consensus: profile.consensus,
            scorer_enabled: !profile.scorer_chain.is_empty(),
            scorer: profile.scorer_chain.first().cloned().unwrap_or_default(),
            scorer_fallback: profile.scorer_chain.get(1).cloned().unwrap_or_default(),
            api_base: profile.api_base,
            api_format: profile.api_format,
            ..Config::default()
        };
        let mut client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        client.request_decorations.hosted_price_bounds = Some(Arc::new(
            profile
                .model_price_bounds
                .into_iter()
                .map(|bound| (bound.model.clone(), bound))
                .collect(),
        ));
        let users = vec![
            "\"".repeat(crate::review::MAX_HOSTED_REVIEW_BATCH_BYTES);
            crate::review::MAX_HOSTED_SELECTED_BATCHES
        ];
        let output_tokens = vec![REVIEW_MAX_TOKENS; crate::review::MAX_HOSTED_SELECTED_BATCHES];
        let manifest = "m".repeat(96_000);
        let admission = client
            .preflight_review_plan_with_output_limits(
                &config,
                crate::review::MAX_HOSTED_SELECTED_BATCHES,
                "system",
                ReviewPreflightPrompts {
                    first_users: &users,
                    later_users: &users,
                    output_tokens: &output_tokens,
                    scorer_system: "scorer system",
                    current_utc_date: trusted_date(),
                },
                ReviewPlanSchedule {
                    planner: Some((&manifest, 1)),
                    batch_concurrency: 1,
                },
            )
            .expect("the shipped hosted profile must be admissible");
        assert!(
            admission.projected_cost_micros <= HOSTED_ADMISSION_PROJECTION_CAP_MICROS,
            "projected {} exceeds the {} admission cap",
            admission.projected_cost_micros,
            HOSTED_ADMISSION_PROJECTION_CAP_MICROS
        );
        assert!(
            admission.serialized_input_bytes + admission.output_tokens
                > MAX_REPORTED_TOKEN_SPEND as u64,
            "the regression fixture must exercise projection above the exact usage cap"
        );
    }

    #[test]
    fn maximum_hosted_plan_matches_watchdog_and_transport_arithmetic() {
        let config = Config {
            model: "provider/primary".into(),
            cascade: vec!["provider/secondary".into()],
            scorer: "provider/scorer".into(),
            scorer_fallback: "provider/scorer-fallback".into(),
            scorer_enabled: true,
            uncertainty_resolution: false,
            concise_findings: false,
            ..Config::default()
        };
        let capacity = max_hosted_review_batches(&config, true).unwrap();
        assert_eq!(capacity, 13);
        let review_model_count = planned_review_models(&config).len();
        let review_calls = capacity * review_model_count * MAX_LOGICAL_CALLS_PER_REVIEW_MODEL;
        let planner_calls = review_model_count * MAX_LOGICAL_CALLS_PER_REVIEW_MODEL;
        let scorer_calls = 2 * MAX_LOGICAL_CALLS_PER_SCORER_MODEL;
        let postprocessing_calls = planned_postprocessing_calls(&config).unwrap();
        assert_eq!(postprocessing_calls, MAX_LOGICAL_CALLS_PER_ADJUDICATION);
        let logical_calls = review_calls + planner_calls + scorer_calls + postprocessing_calls;

        assert!(logical_calls <= MAX_HOSTED_PLANNED_CALLS_BY_WATCHDOG);
        assert!(logical_calls * MAX_TRANSPORT_ATTEMPTS_PER_CALL <= MAX_PROVIDER_ATTEMPTS);
        assert_eq!(
            MAX_HOSTED_PLANNED_CALLS_BY_WATCHDOG * MAX_REVIEW_TRANSPORT_ATTEMPTS_PER_CALL,
            MAX_PROVIDER_ATTEMPTS
        );
    }

    #[test]
    fn deterministic_large_review_capacity_uses_the_resolved_model_fan_out() {
        let config = |generator_count: usize, scorer_count: usize| Config {
            model: "provider/generator-1".into(),
            cascade: (2..=generator_count)
                .map(|index| format!("provider/generator-{index}"))
                .collect(),
            scorer: if scorer_count > 0 {
                "provider/scorer-1".into()
            } else {
                String::new()
            },
            scorer_fallback: if scorer_count > 1 {
                "provider/scorer-2".into()
            } else {
                String::new()
            },
            scorer_enabled: scorer_count > 0,
            consensus: generator_count,
            ..Config::default()
        };
        for (generator_count, scorer_count, without_planner, with_planner) in [
            (1, 0, Some(23), Some(22)),
            (1, 1, Some(22), Some(21)),
            (1, 2, Some(21), Some(20)),
            (2, 0, Some(8), Some(7)),
            (2, 1, Some(7), Some(6)),
            (2, 2, Some(7), Some(6)),
            (3, 0, Some(2), Some(1)),
            (3, 1, Some(2), Some(1)),
            (3, 2, Some(2), Some(1)),
        ] {
            let config = config(generator_count, scorer_count);
            assert_eq!(
                max_hosted_review_batches(&config, false).ok(),
                without_planner,
                "generator_count={generator_count} scorer_count={scorer_count}"
            );
            assert_eq!(
                max_hosted_review_batches(&config, true).ok(),
                with_planner,
                "generator_count={generator_count} scorer_count={scorer_count}"
            );
        }
    }

    #[test]
    fn deterministic_large_review_capacity_prices_sequential_cascade_models() {
        let config = Config {
            model: "provider/primary".into(),
            cascade: vec!["provider/secondary".into(), "provider/tertiary".into()],
            consensus: 1,
            scorer_enabled: false,
            uncertainty_resolution: false,
            concise_findings: false,
            ..Config::default()
        };

        assert_eq!(max_hosted_review_batches(&config, false).unwrap(), 10);
        assert_eq!(max_hosted_review_batches(&config, true).unwrap(), 9);
    }

    #[tokio::test]
    async fn deterministic_hosted_rejection_contacts_no_provider() {
        let server = wiremock::MockServer::start().await;
        let config = Config {
            api_base: server.uri(),
            model: "provider/model".into(),
            scorer_enabled: false,
            ..Config::default()
        };
        let mut client = {
            let _lock = env_lock().lock().unwrap();
            let _env = EnvRestore::capture(&[ENDPOINT_AUTH_HEADER_ENV, ENDPOINT_AUTH_VALUE_ENV]);
            EnvRestore::remove(ENDPOINT_AUTH_HEADER_ENV);
            EnvRestore::remove(ENDPOINT_AUTH_VALUE_ENV);
            LlmClient::build(
                &config,
                "test-key".into(),
                Duration::from_secs(1),
                None,
                None,
            )
            .unwrap()
        };
        client.request_decorations.hosted_price_bounds = Some(Arc::new(HashMap::from([(
            "provider/model".into(),
            ModelPriceBound {
                model: "provider/model".into(),
                input_micros_per_million_tokens: 1_000_000,
                output_micros_per_million_tokens: 1_000_000,
            },
        )])));

        let users = vec![hostile_json_text(400_000); crate::review::MAX_HOSTED_SELECTED_BATCHES];
        let output_tokens = vec![REVIEW_MAX_TOKENS; crate::review::MAX_HOSTED_SELECTED_BATCHES];
        let error = client
            .preflight_review_plan_with_output_limits(
                &config,
                crate::review::MAX_HOSTED_SELECTED_BATCHES,
                "system",
                ReviewPreflightPrompts {
                    first_users: &users,
                    later_users: &users,
                    output_tokens: &output_tokens,
                    scorer_system: "scorer system",
                    current_utc_date: trusted_date(),
                },
                ReviewPlanSchedule {
                    planner: Some(("manifest", 1)),
                    batch_concurrency: 1,
                },
            )
            .unwrap_err();

        assert!(error.to_string().contains("per-request cap"));
        assert_eq!(client.admission.lock().unwrap().attempts, 0);
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn hosted_schedule_rejects_a_wave_without_one_attempt_budget_before_provider_contact() {
        let server = wiremock::MockServer::start().await;
        let config = Config {
            api_base: server.uri(),
            model: "openai/gpt-5-mini".into(),
            scorer_enabled: false,
            uncertainty_resolution: false,
            concise_findings: false,
            ..Config::default()
        };
        let deadline = Instant::now()
            + Duration::from_secs(crate::review::HOSTED_REVIEW_SCHEDULING_RESERVE_SECS + 91);
        let mut client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(crate::review::LARGE_DIFF_LLM_REQUEST_TIMEOUT_SECS),
            Some(deadline),
            Some(deadline),
        )
        .unwrap();
        client.review_model_timeout = Some(Duration::from_secs(
            crate::review::LARGE_DIFF_LLM_REQUEST_TIMEOUT_SECS,
        ));
        client.request_decorations.hosted_price_bounds = Some(Arc::new(HashMap::from([(
            "openai/gpt-5-mini".into(),
            ModelPriceBound {
                model: "openai/gpt-5-mini".into(),
                input_micros_per_million_tokens: 1,
                output_micros_per_million_tokens: 1,
            },
        )])));
        let prompts = vec!["candidate".to_string(); 7];
        let output_tokens = vec![REVIEW_MAX_TOKENS; prompts.len()];

        client
            .preflight_review_plan_with_output_limits(
                &config,
                6,
                "system",
                ReviewPreflightPrompts {
                    first_users: &prompts,
                    later_users: &prompts,
                    output_tokens: &output_tokens,
                    scorer_system: "unused scorer system",
                    current_utc_date: trusted_date(),
                },
                ReviewPlanSchedule {
                    planner: None,
                    batch_concurrency: 1,
                },
            )
            .unwrap();
        let error = client
            .preflight_review_plan_with_output_limits(
                &config,
                7,
                "system",
                ReviewPreflightPrompts {
                    first_users: &prompts,
                    later_users: &prompts,
                    output_tokens: &output_tokens,
                    scorer_system: "unused scorer system",
                    current_utc_date: trusted_date(),
                },
                ReviewPlanSchedule {
                    planner: None,
                    batch_concurrency: 1,
                },
            )
            .unwrap_err();

        assert!(error.to_string().contains("7 batch waves"));
        assert!(error.to_string().contains("no provider request was made"));
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn hosted_preflight_cost_error_reports_exposure_dimensions() {
        let client = LlmClient::build(
            &Config::default(),
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        let error = client
            .validate_hosted_exposure(
                "review",
                &PlannedExposure {
                    attempts: 6,
                    input_bytes: 12_345,
                    output_tokens: 678,
                    projected_cost_micros: HOSTED_ADMISSION_PROJECTION_CAP_MICROS + 1,
                    model_costs_micros: BTreeMap::from([(
                        "provider/model".to_string(),
                        HOSTED_ADMISSION_PROJECTION_CAP_MICROS + 1,
                    )]),
                },
            )
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("provider exposure across 6 attempts"));
        assert!(message.contains("12345 serialized input bytes"));
        assert!(message.contains("678 output tokens"));
        assert!(message.contains(&format!(
            r#""provider/model"={}"#,
            HOSTED_ADMISSION_PROJECTION_CAP_MICROS + 1
        )));
    }

    #[test]
    fn hosted_token_projection_is_distinct_from_reported_usage() {
        let mut client = LlmClient::build(
            &Config::default(),
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        client.request_decorations.hosted_price_bounds = Some(Arc::new(HashMap::new()));

        let planned = PlannedExposure {
            attempts: 190,
            input_bytes: 17_961_194,
            output_tokens: 2_091_456,
            projected_cost_micros: 0,
            model_costs_micros: BTreeMap::new(),
        };
        let admission = client
            .validate_hosted_exposure("review", &planned)
            .expect("the bounded hosted schedule must clear projection admission");
        assert_eq!(admission.provider_attempts, 190);
        assert_eq!(admission.serialized_input_bytes, 17_961_194);
        assert_eq!(admission.output_tokens, 2_091_456);
        assert!(
            admission.serialized_input_bytes + admission.output_tokens
                > MAX_REPORTED_TOKEN_SPEND as u64
        );

        client
            .record_reported_usage(Usage {
                prompt_tokens: MAX_REPORTED_TOKEN_SPEND as u64,
                ..Usage::default()
            })
            .expect("the exact reported-usage boundary is admitted");
        let error = client
            .record_reported_usage(Usage {
                prompt_tokens: 1,
                ..Usage::default()
            })
            .unwrap_err();
        assert!(error.to_string().contains("token hard cap"));
        assert_eq!(
            client.admission.lock().unwrap().reported_token_spend,
            MAX_REPORTED_TOKEN_SPEND
        );
    }

    #[test]
    fn planned_exposure_aggregates_atomic_per_model_transport_costs() {
        let first = ModelPriceBound {
            model: "provider/first".to_string(),
            input_micros_per_million_tokens: 1_000_000,
            output_micros_per_million_tokens: 2_000_000,
        };
        let second = ModelPriceBound {
            model: "provider/second\u{1b}[2J,=value".to_string(),
            input_micros_per_million_tokens: 2_000_000,
            output_micros_per_million_tokens: 3_000_000,
        };
        let mut exposure = PlannedExposure::default();
        exposure.add_primary_request(100, 10, &first).unwrap();
        assert_eq!(exposure.attempts, 1);
        assert_eq!(exposure.input_bytes, 100);
        assert_eq!(exposure.output_tokens, 10);
        assert_eq!(exposure.projected_cost_micros, 120);

        let mut exposure = PlannedExposure::default();
        exposure.add_request(100, 10, &first).unwrap();
        exposure.add_request(100, 10, &first).unwrap();
        exposure.add_request(50, 4, &second).unwrap();

        assert_eq!(exposure.attempts, 9);
        assert_eq!(exposure.input_bytes, 750);
        assert_eq!(exposure.output_tokens, 72);
        assert_eq!(exposure.model_costs_micros["provider/first"], 720);
        assert_eq!(exposure.model_costs_micros[&second.model], 336);
        assert_eq!(
            exposure.model_costs_micros.values().sum::<u64>(),
            exposure.projected_cost_micros
        );
        assert_eq!(exposure.projected_cost_micros, 1_056);

        exposure.projected_cost_micros = HOSTED_ADMISSION_PROJECTION_CAP_MICROS + 1;
        let error = LlmClient::build(
            &Config::default(),
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap()
        .validate_hosted_exposure("review", &exposure)
        .unwrap_err()
        .to_string();
        assert!(!error.contains('\u{1b}'));
        assert!(error.contains(r#""provider/second\\u{1b}[2J,=value"=336"#));

        let mut overflow = PlannedExposure::default();
        overflow
            .model_costs_micros
            .insert(first.model.clone(), u64::MAX);
        let error = overflow.add_request(1, 1, &first).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("planned model cost exposure overflowed")
        );
        assert_eq!(overflow.attempts, 0);
        assert_eq!(overflow.input_bytes, 0);
        assert_eq!(overflow.output_tokens, 0);
        assert_eq!(overflow.projected_cost_micros, 0);
        assert_eq!(overflow.model_costs_micros[&first.model], u64::MAX);
    }

    #[test]
    fn source_packing_phase_admission_uses_original_deadline() {
        let config = Config {
            scorer_enabled: true,
            scorer: crate::config::default_scorer_model().to_string(),
            ..Config::default()
        };
        let generator = crate::review::hosted_review_timeout_secs(&config);
        let limit = crate::review::MAX_LARGE_DIFF_SELECTED_BATCHES
            .min(max_hosted_review_batches(&config, false).unwrap());
        let concurrency = crate::review::large_diff_batch_concurrency(&config);
        assert_eq!(
            (
                generator,
                limit,
                concurrency,
                planned_review_models(&config).len()
            ),
            (240, 22, 4, 1)
        );
        for elapsed in [0, 70, 119, 121, 240] {
            let started = Instant::now() - Duration::from_secs(elapsed);
            let mut client = LlmClient::build(
                &config,
                format!("fixture-{}", std::process::id()),
                Duration::from_secs(crate::review::HOSTED_LLM_REQUEST_TIMEOUT_SECS),
                Some(started + Duration::from_secs(generator)),
                Some(started + Duration::from_secs(crate::review::HOSTED_LLM_TOTAL_TIMEOUT_SECS)),
            )
            .unwrap();
            client.review_model_timeout = Some(Duration::from_secs(
                crate::review::LARGE_DIFF_LLM_REQUEST_TIMEOUT_SECS,
            ));
            let admitted = client.ensure_hosted_review_schedule(&config, limit, false, concurrency);
            if elapsed < 120 {
                admitted.unwrap();
                let slot = client.scheduled_review_model_slot().unwrap();
                assert!(slot >= RETRY_ATTEMPT_RESERVE);
                assert!(
                    slot.as_secs()
                        <= (generator
                            - elapsed
                            - crate::review::HOSTED_REVIEW_SCHEDULING_RESERVE_SECS)
                            / 6
                );
            } else {
                let error = admitted.unwrap_err();
                assert!(format!("{error:#}").contains(if elapsed == 240 {
                    "deadline has already elapsed"
                } else {
                    "no provider request was made"
                }));
            }
        }
    }

    #[test]
    fn packed_source_bounds_do_not_admit_oversized_decorated_requests() {
        let config = Config {
            model: "openai/gpt-5-mini".into(),
            scorer_enabled: false,
            uncertainty_resolution: false,
            concise_findings: false,
            ..Config::default()
        };
        let mut client = LlmClient::build(
            &config,
            format!("fixture-{}", std::process::id()),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        client.request_decorations.hosted_price_bounds = Some(Arc::new(HashMap::from([(
            config.model.clone(),
            ModelPriceBound {
                model: config.model.clone(),
                input_micros_per_million_tokens: 1,
                output_micros_per_million_tokens: 1,
            },
        )])));
        let title = "Synthetic \"title\" 界";
        let context = crate::prompt::PrContext {
            repo: Some("example/project"),
            title: Some(title),
            body: Some("Synthetic body with \\ and Unicode"),
            incremental: false,
            content_policy: false,
            change_context: None,
        };
        let system = crate::prompt::system_prompt(&config, trusted_date());
        for budget in [4096, 32768] {
            let source = format!(
                "diff --git a/src/payload.rs b/src/payload.rs\n--- a/src/payload.rs\n+++ b/src/payload.rs\n@@ -0,0 +1 @@\n+{}\n",
                "界\0\"\\".repeat(budget / 12)
            );
            let parsed = crate::diff::parse(&source);
            let plan = crate::diff::render_review_batches(&parsed, &[], &[], budget, 1024);
            assert!(!plan.incomplete);
            for batch in plan.batches {
                assert!(serde_json::to_vec(&batch).unwrap().len() - 2 <= budget);
                let user = crate::prompt::user_prompt(&context, &batch, config.max_findings);
                let first = vec![format!(
                    "{user}\nSynthetic feedback: preserve exact citation grounding."
                )];
                let later = vec![format!("{user}\nSynthetic later-request context.")];
                let outputs = [REVIEW_MAX_TOKENS];
                let preflight = |first_users: &[String], later_users: &[String]| {
                    client.preflight_review_plan_with_output_limits(
                        &config,
                        1,
                        &system,
                        ReviewPreflightPrompts {
                            first_users,
                            later_users,
                            output_tokens: &outputs,
                            scorer_system: "unused",
                            current_utc_date: trusted_date(),
                        },
                        ReviewPlanSchedule {
                            planner: None,
                            batch_concurrency: 1,
                        },
                    )
                };
                preflight(&first, &later).unwrap();
                let oversized = vec![format!(
                    "{user}\nSynthetic feedback: {}",
                    "\0".repeat(32768)
                )];
                for (first_users, later_users) in [(&oversized, &later), (&first, &oversized)] {
                    let error = preflight(first_users, later_users).unwrap_err();
                    assert!(
                        error.downcast_ref::<ReviewContextExceeded>().is_some(),
                        "{error:#}"
                    );
                }
                let body = client.request_body(
                    &config.model,
                    &system,
                    &first[0],
                    REVIEW_MAX_TOKENS,
                    0.1,
                    LlmPhase::Review,
                );
                assert_eq!(
                    client
                        .planned_request_bytes(
                            &config.model,
                            &system,
                            &first[0],
                            REVIEW_MAX_TOKENS,
                            0.1,
                            LlmPhase::Review
                        )
                        .unwrap(),
                    serde_json::to_vec(&body).unwrap().len()
                );
                // The independent output-retry expansion remains subject to the same context check.
                let initial_bytes = client
                    .planned_request_bytes(
                        &config.model,
                        &system,
                        &user,
                        REVIEW_MAX_TOKENS,
                        0.1,
                        LlmPhase::Review,
                    )
                    .unwrap();
                let retry_user = format!(
                    "{user}{}",
                    "x".repeat(
                        conservative_context_tokens(&config.model)
                            - REVIEW_MAX_OUTPUT_TOKENS as usize
                            + 1
                            - initial_bytes
                    )
                );
                client
                    .ensure_review_request_fits_context(
                        &config.model,
                        &client.request_body(
                            &config.model,
                            &system,
                            &retry_user,
                            REVIEW_MAX_TOKENS,
                            0.1,
                            LlmPhase::Review,
                        ),
                        REVIEW_MAX_TOKENS,
                    )
                    .unwrap();
                assert!(
                    client
                        .planned_review_request_exposure(
                            &config.model,
                            &system,
                            &retry_user,
                            REVIEW_MAX_TOKENS
                        )
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn hosted_preflight_counts_exact_hostile_json_expansion() {
        let config = Config {
            model: "provider/model".into(),
            scorer_enabled: false,
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        let hostile = "\0".repeat(32 * 1_024);

        let exact = client
            .planned_request_bytes(
                "provider/model",
                "system with \"quotes\" and \\slashes",
                &hostile,
                REVIEW_MAX_TOKENS,
                0.0,
                LlmPhase::Review,
            )
            .unwrap();
        let actual = serde_json::to_vec(&client.request_body(
            "provider/model",
            "system with \"quotes\" and \\slashes",
            &hostile,
            REVIEW_MAX_TOKENS,
            0.0,
            LlmPhase::Review,
        ))
        .unwrap()
        .len();

        assert_eq!(exact, actual);
        assert!(exact > hostile.len() * 5);
    }

    #[test]
    fn openai_and_anthropic_request_shapes_enforce_the_hostile_serialized_limit() {
        for api_format in [ApiFormat::OpenaiCompatible, ApiFormat::Anthropic] {
            let config = Config {
                api_format,
                model: "provider/model".into(),
                ..Config::default()
            };
            let client = LlmClient::build(
                &config,
                "test-key".into(),
                Duration::from_secs(1),
                None,
                None,
            )
            .unwrap();
            let body_for = |hostile_bytes: usize| {
                client.request_body(
                    "provider/model",
                    "system",
                    &hostile_json_text(hostile_bytes),
                    REVIEW_MAX_TOKENS,
                    0.1,
                    LlmPhase::Review,
                )
            };
            let mut low = 0usize;
            let mut high = MAX_PROVIDER_REQUEST_BYTES;
            while low < high {
                let middle = low + (high - low).div_ceil(2);
                if serde_json::to_vec(&body_for(middle)).unwrap().len()
                    <= MAX_PROVIDER_REQUEST_BYTES
                {
                    low = middle;
                } else {
                    high = middle - 1;
                }
            }
            assert!(
                crate::review::MAX_REVIEW_BATCH_BYTES <= low,
                "{api_format:?} cannot carry the configured review batch under the serialized cap"
            );
            let accepted = body_for(low);
            let rejected = body_for(low + 1);
            assert!(
                serialized_provider_request_bytes(&accepted, "hostile request").is_ok(),
                "{api_format:?} rejected its largest fitting hostile request"
            );
            assert!(
                serialized_provider_request_bytes(&rejected, "hostile request").is_err(),
                "{api_format:?} admitted a hostile request over the serialized cap"
            );
        }
    }

    #[test]
    fn default_timeout_profile_sets_no_setup_scorer_window_and_worker_margin() {
        let _lock = env_lock().lock().unwrap();
        let _env = EnvRestore::capture(&[REQUEST_TIMEOUT_ENV, TOTAL_TIMEOUT_ENV]);
        EnvRestore::remove(REQUEST_TIMEOUT_ENV);
        EnvRestore::remove(TOTAL_TIMEOUT_ENV);

        let timeouts = LlmTimeouts::from_env(
            crate::review::HOSTED_LLM_REQUEST_TIMEOUT_SECS,
            Some(crate::review::HOSTED_LLM_TOTAL_TIMEOUT_SECS),
        )
        .unwrap();

        assert_eq!(
            timeouts.request,
            Duration::from_secs(crate::review::HOSTED_LLM_REQUEST_TIMEOUT_SECS)
        );
        assert_eq!(
            timeouts.total,
            Some(Duration::from_secs(
                crate::review::HOSTED_LLM_TOTAL_TIMEOUT_SECS
            ))
        );
        assert_eq!(crate::review::HOSTED_LLM_REVIEW_TIMEOUT_SECS, 420);
        assert_eq!(
            crate::review::HOSTED_LLM_REVIEW_TIMEOUT_SECS
                - crate::review::HOSTED_LLM_REQUEST_TIMEOUT_SECS
                - TIMEOUT_RETRY_CAP_SECS,
            90
        );
        assert_eq!(
            crate::review::HOSTED_LLM_TOTAL_TIMEOUT_SECS
                - crate::review::HOSTED_LLM_REVIEW_TIMEOUT_SECS,
            crate::review::SCORER_TIMEOUT_SECS
        );
        assert_eq!(
            Duration::from_secs(600) - timeouts.total.unwrap(),
            Duration::from_secs(60)
        );
    }

    #[test]
    fn from_env_charges_elapsed_time_against_supplied_budget_start() {
        let _lock = env_lock().lock().unwrap();
        let _env = EnvRestore::capture(&[REQUEST_TIMEOUT_ENV, TOTAL_TIMEOUT_ENV, "POSTIL_API_KEY"]);
        EnvRestore::remove(REQUEST_TIMEOUT_ENV);
        EnvRestore::remove(TOTAL_TIMEOUT_ENV);
        EnvRestore::set("POSTIL_API_KEY", "test-key");

        let elapsed = Duration::from_secs(10);
        let started_at = Instant::now() - elapsed;
        let client = futures::executor::block_on(LlmClient::from_env_for_remote_review(
            &Config::default(),
            started_at,
            Duration::from_secs(crate::review::HOSTED_LLM_REQUEST_TIMEOUT_SECS),
            Duration::from_secs(crate::review::HOSTED_LLM_REVIEW_TIMEOUT_SECS),
            Duration::from_secs(crate::review::HOSTED_LLM_TOTAL_TIMEOUT_SECS),
        ))
        .unwrap();
        let remaining = client.remaining_budget(LlmPhase::Total).unwrap().unwrap();

        assert!(
            remaining
                <= Duration::from_secs(crate::review::HOSTED_LLM_TOTAL_TIMEOUT_SECS) - elapsed
        );
        assert!(
            remaining
                > Duration::from_secs(crate::review::HOSTED_LLM_TOTAL_TIMEOUT_SECS)
                    - elapsed
                    - Duration::from_secs(5)
        );
    }

    #[test]
    fn extracts_json_from_fenced_output() {
        let text = "Here you go:\n```json\n{\"summary\": \"s\", \"findings\": []}\n```";
        let raw = parse_review(text).unwrap();
        assert_eq!(raw.summary, "s");
    }

    #[test]
    fn extracts_adjudication_array_from_fenced_output() {
        let text = "Here you go:\n```json\n[{\"candidateId\":\"candidate\",\"status\":\"unresolved\"}]\n```";
        let results = parse_adjudication_results(text, 1, None).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].candidate_id, "candidate");
    }

    #[test]
    fn adjudication_compact_feedback_has_safe_reason_and_array_location() {
        let hostile = "private-response-marker";
        let cases = [
            (
                format!(r#"[{{"candidateId":"{hostile}","status":"{hostile}"}}]"#),
                "invalidEnum",
                "status",
            ),
            (
                format!(r#"[{{"candidateId":"{hostile}"}}]"#),
                "missingKnownField",
                "status",
            ),
            (
                format!(
                    r#"[{{"candidateId":"{hostile}","status":"unresolved","{hostile}":true}}]"#
                ),
                "unknownField",
                "other",
            ),
            (
                format!(r#"[{{"candidateId":null,"status":"unresolved","evidence":"{hostile}"}}]"#),
                "wrongType",
                "other",
            ),
            (
                format!(r#"[{{"candidateId":"{hostile}",?}}]"#),
                "jsonSyntax",
                "other",
            ),
        ];
        for (input, code, field) in cases {
            let failure = parse_adjudication_results(&input, 1, None).unwrap_err();
            let error = serde_json::from_str::<Vec<AdjudicationResult>>(&input).unwrap_err();
            assert_eq!(
                failure,
                format!(
                    "Validation: {code}; field={field}; location=JSON array line {} column {}.",
                    error.line(),
                    error.column(),
                )
            );
            let correction = adjudication_correction_user("original evidence", &failure).unwrap();
            assert!(!correction.contains(hostile));
            assert!(correction.starts_with("original evidence\n\nValidation: "));
            assert!(correction.ends_with(ADJUDICATION_CORRECTION_SUFFIX));
            assert!(failure.len() + 2 <= crate::adjudication::MAX_ADJUDICATION_FEEDBACK_BYTES);
        }
        assert_eq!(
            parse_adjudication_results("[]", 1, None).unwrap_err(),
            "Validation: resultCountMismatch; location=results; expected=1; observed=0."
        );
        assert!(adjudication_correction_user("evidence", &"x".repeat(255)).is_err());
    }

    #[tokio::test]
    async fn adjudication_compact_schema_feedback_repairs_once_without_raw_response() {
        let fixture = AdjudicationFixture::new(false, 1);
        let hostile = "private-response-marker";
        let invalid = format!(r#"[{{"candidateId":"{hostile}","status":"{hostile}"}}]"#);
        for repaired in [fixture.output(0), invalid.clone()] {
            let server = adjudication_server(vec![invalid.clone(), repaired.clone()]).await;
            let client = adjudication_client(&fixture, &server);
            let result = client
                .adjudicate_findings(
                    &fixture.cfg.model,
                    "system",
                    "original immutable evidence",
                    1,
                    Duration::from_secs(60),
                    |results| fixture.validate(results),
                )
                .await;
            let requests = server.received_requests().await.unwrap();
            assert_eq!(requests.len(), 2);
            let initial: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
            let correction: serde_json::Value = serde_json::from_slice(&requests[1].body).unwrap();
            let feedback = correction["messages"][1]["content"].as_str().unwrap();
            assert!(feedback.contains(
                "Validation: invalidEnum; field=status; location=JSON array line 1 column "
            ));
            assert!(!feedback.contains(hostile));
            let mut expected = initial.clone();
            expected["messages"][1]["content"] = correction["messages"][1]["content"].clone();
            assert_eq!(correction, expected); // Same system, model and route controls.
            assert_eq!(result.is_ok(), repaired != invalid);
            let (usage, events, complete) = match &result {
                Ok(review) => (
                    review.usage,
                    &review.model_usage,
                    review.usage_accounting_complete,
                ),
                Err(error) => {
                    assert!(!format!("{error:#}").contains(hostile));
                    (
                        error.usage(),
                        &error.model_usage,
                        error.usage_accounting_complete,
                    )
                }
            };
            assert_eq!(usage.prompt_tokens, 20);
            assert_eq!(usage.completion_tokens, 4);
            assert_eq!(usage.cost_micros, Some(6));
            assert!(complete);
            assert_eq!(events.len(), 2);
            assert_eq!(events[1].phase, Some(ModelUsagePhase::SchemaRepair));
        }
    }

    #[test]
    fn adjudication_provenance_classifies_only_generated_serde_errors() {
        let hostile = format!(
            "{}{}",
            String::from_utf8(vec![115, 107, 45]).unwrap(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let cases = [
            (json!([{"status":"confirmed"}]).to_string(), ("missingKnownField", "candidateId")),
            (r#"[{"candidateId":"x","candidateId":"y","status":"confirmed"}]"#.to_owned(), ("duplicateKnownField", "candidateId")),
            (json!([{"candidateId":null,"status":"confirmed"}]).to_string(), ("wrongType", "other")),
            (json!([{"candidateId":"x","status":&hostile}]).to_string(), ("invalidEnum", "status")),
            (json!([{"candidateId":"x","status":"confirmed",&hostile:true}]).to_string(), ("unknownField", "other")),
            (json!([{"candidateId":"x","status":"confirmed","scope":{"disposition":"introducedOrWorsened","reason":"x","cause":{"unexpected":&hostile}}}]).to_string(), ("otherData", "other")),
        ];
        for (input, expected) in cases {
            let error = serde_json::from_str::<Vec<AdjudicationResult>>(&input).unwrap_err();
            let actual = adjudication_json_class(&error);
            assert_eq!(actual, expected);
            assert!(
                !json!({"code":actual.0,"field":actual.1})
                    .to_string()
                    .contains(&hostile)
            );
        }
        for (input, expected) in [("[", "jsonEof"), ("[?]", "jsonSyntax")] {
            let error = serde_json::from_str::<Vec<AdjudicationResult>>(input).unwrap_err();
            assert_eq!(adjudication_json_class(&error).0, expected);
        }
        assert_eq!(adjudication_count(20), json!(20));
        assert_eq!(adjudication_count(21), json!("overflow"));
        assert_eq!(adjudication_count(usize::MAX), json!("overflow"));
    }

    struct AdjudicationFixture {
        corpus: &'static str,
        candidates: Vec<Finding>,
        ids: Vec<String>,
        receipt: crate::adjudication::DiffCorpusReceipt,
        valid: AdjudicationResult,
        cfg: Config,
        fresh: usize,
    }

    impl AdjudicationFixture {
        fn new(context: bool, fresh: usize) -> Self {
            let corpus = "diff --git a/src/access.js b/src/access.js\n--- a/src/access.js\n+++ b/src/access.js\n@@ -1,4 +1,4 @@\n function authorized(age) {\n-  const ttl = 10;\n+  const ttl = 100000;\n   return age < ttl;\n }\n";
            let candidate = Finding {
                path: "src/access.js".into(), line: if context { 3 } else { 2 },
                end_line: None, severity: crate::envelope::Severity::Error, kind: Kind::Risk,
                confidence: 0.9, generator_confidence: None, scorer_confidence: None,
                generator_kind: None, scorer_kind: None, scorer_reason: None,
                repository_claim: None, machine_claim: None, machine_claim_deferred: false,
                title: "Bound authorization lifetime".into(),
                body: "The increased lifetime accepts expired access grants. Restore the short lifetime.".into(),
                evidence: Some(if context { "  return age < ttl;" } else { "  const ttl = 100000;" }.into()), id: None,
            };
            let candidates = vec![candidate];
            let ids = crate::adjudication::stable_candidate_ids("test-snapshot", &candidates);
            let receipt = crate::adjudication::build_diff_corpus_receipt(
                "test-snapshot",
                corpus,
                &candidates,
                &ids,
                fresh,
            );
            let valid = AdjudicationResult {
                candidate_id: ids[0].clone(),
                status: crate::adjudication::AdjudicationStatus::Confirmed,
                revised_title: candidates[0].title.clone(),
                revised_body: candidates[0].body.clone(),
                evidence: candidates[0].evidence.clone().unwrap(),
                duplicate_of: None,
                scope: Some(crate::adjudication::ScopeAssessment {
                    disposition: crate::adjudication::ScopeDisposition::IntroducedOrWorsened,
                    cause: Some(crate::adjudication::CausalReference::DiffLine(
                        crate::adjudication::DiffLineReference {
                            diff_line: 7,
                            corpus_sha256: receipt.corpus_sha256.clone(),
                        },
                    )),
                    reason: "The changed lifetime extends authorization validity.".into(),
                }),
            };
            Self {
                corpus,
                candidates,
                ids,
                receipt,
                valid,
                fresh,
                cfg: Config {
                    model: "provider/model".into(),
                    scorer_enabled: false,
                    api_format: ApiFormat::OpenaiCompatible,
                    ..Config::default()
                },
            }
        }

        fn validate(
            &self,
            results: Vec<AdjudicationResult>,
        ) -> Result<crate::adjudication::AdjudicationApplication> {
            crate::review::apply_adjudication_results(
                "test-snapshot",
                &self.candidates,
                &self.ids,
                results,
                self.corpus,
                &self.receipt,
                &crate::envelope::RepositorySearchReceipt::default(),
                self.fresh,
                &self.cfg,
                &crate::diff::DiffIndex::build(&crate::diff::parse(self.corpus)),
            )
        }

        fn output(&self, outcome: usize) -> String {
            let mut result = self.valid.clone();
            match outcome {
                0 => {}
                1 => return "invalid JSON".into(),
                2 => {
                    result.status = crate::adjudication::AdjudicationStatus::Refuted;
                    result.revised_title.clear();
                    result.revised_body.clear();
                    result.evidence = "unsupported evidence".into();
                    result.scope = None;
                }
                3 => result.candidate_id = "unknown-candidate".into(),
                4 => result.scope = None,
                _ => unreachable!(),
            }
            serde_json::to_string(&vec![result]).unwrap()
        }
    }

    async fn adjudication_server(outputs: Vec<String>) -> MockServer {
        let server = MockServer::start().await;
        let calls = Arc::new(AtomicU32::new(0));
        Mock::given(method("POST"))
            .respond_with(move |_: &wiremock::Request| {
                let index = calls.fetch_add(1, Ordering::Relaxed) as usize;
                assert!(index < outputs.len(), "unexpected extra adjudication call");
                ResponseTemplate::new(200).set_body_json(json!({
                    "choices": [{"finish_reason":"stop", "message":{"content": outputs[index]}}],
                    "usage":{"prompt_tokens":10,"completion_tokens":2,"cost":0.000003}
                }))
            })
            .mount(&server)
            .await;
        server
    }

    fn adjudication_client(fixture: &AdjudicationFixture, server: &MockServer) -> LlmClient {
        let cfg = Config {
            api_base: server.uri(),
            ..fixture.cfg.clone()
        };
        let client = LlmClient::build(
            &cfg,
            std::process::id().to_string(),
            Duration::from_secs(30),
            None,
            None,
        )
        .unwrap();
        *client.http.lock().unwrap() = Some(reqwest::Client::new());
        client
    }

    #[test]
    fn adjudication_metrics_timing_preserves_effective_deadline_and_rounding() {
        let start = Instant::now();
        for deadline_ns in [0, 1, 999_999, 1_000_000, 1_000_001, 59_999_999_999] {
            for first_ns in [0, 1, 999_999, 1_000_000, 1_999_999, 60_000_000_000] {
                let first = start + Duration::from_nanos(first_ns);
                let deadline = start + Duration::from_nanos(deadline_ns);
                let [elapsed, budget, first_elapsed, remaining] = adjudication_timing(
                    start,
                    deadline,
                    first,
                    first + Duration::from_nanos(999_999),
                );
                assert!(elapsed >= first_elapsed);
                assert!(remaining <= budget);
                assert!(budget.saturating_sub(first_elapsed).abs_diff(remaining) <= 1);
                assert_eq!(budget, u128::from(deadline_ns / 1_000_000));
            }
        }
        let [_, budget, _, remaining] =
            adjudication_timing(start, start - Duration::from_nanos(1), start, start);
        assert_eq!((budget, remaining), (0, 0));
    }

    #[test]
    fn adjudication_metrics_writer_is_bounded_and_nonpanicking() {
        struct ShortWriter {
            limit: usize,
            bytes: Vec<u8>,
            broken: bool,
        }
        impl std::io::Write for ShortWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.broken {
                    return Err(std::io::ErrorKind::BrokenPipe.into());
                }
                let count = self.limit.min(bytes.len());
                self.bytes.extend_from_slice(&bytes[..count]);
                Ok(count)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                panic!("capture must not flush")
            }
        }
        let nonce = format!("{:032x}", 17);
        assert!(adjudication_metrics_nonce(None).is_none());
        for invalid in [
            String::new(),
            "x".repeat(32),
            "A".repeat(32),
            "0".repeat(31),
            "0".repeat(33),
        ] {
            assert!(adjudication_metrics_nonce(Some(invalid)).is_none());
        }
        assert_eq!(
            adjudication_metrics_nonce(Some(nonce.clone())),
            Some(nonce.clone())
        );
        let record = json!({"version": 1, "phase": "adjudication", "outcome": "failed",
            "callsStarted": 2, "correctionKind": "semanticRetry", "phaseElapsedMs": 503,
            "initialBudgetMs": 60000, "firstCallElapsedMs": 500, "firstCallRemainingMs": 59500,
            "promptTokens": 9007199254740991u64, "completionTokens": 9007199254740991u64,
            "costProviderDecimal": "340282366920938463463.374607431768211455",
            "usageAccountingComplete": false, "incidents": [
                {"phase": "scorer", "category": "invalidOutput", "recovered": false},
                {"phase": "scorer", "category": "deadline", "recovered": false}]});
        let mut full = Vec::new();
        write_adjudication_metrics(&mut full, &nonce, &record);
        assert!(full.len() < ADJUDICATION_METRICS_MAX_BYTES);
        assert!(String::from_utf8_lossy(&full).ends_with(&format!(
            " {} {}\n",
            encode_adjudication_nonce(&nonce),
            encode_adjudication_metrics(b"end")
        )));
        for limit in 0..=full.len() {
            let mut writer = ShortWriter {
                limit,
                bytes: Vec::new(),
                broken: false,
            };
            write_adjudication_metrics(&mut writer, &nonce, &record);
            assert_eq!(writer.bytes, full[..limit]);
        }
        let mut broken = ShortWriter {
            limit: usize::MAX,
            bytes: Vec::new(),
            broken: true,
        };
        write_adjudication_metrics(&mut broken, &nonce, &record);
        assert!(broken.bytes.is_empty());
        let mut oversized = Vec::new();
        write_adjudication_metrics(&mut oversized, &nonce, &json!({"extra": "x".repeat(2048)}));
        assert!(oversized.is_empty());
    }

    #[tokio::test]
    async fn adjudication_admission_reserves_both_transport_paths() {
        let mut fixture = AdjudicationFixture::new(false, 1);
        fixture.cfg.model = "z-ai/glm-5.2".into();
        fixture.cfg.uncertainty_resolution = false;
        fixture.cfg.concise_findings = false;
        let server = MockServer::start().await;
        let calls = Arc::new(AtomicU32::new(0));
        let observed = calls.clone();
        let repaired = fixture.output(0);
        let unsupported_refutation = fixture.output(2);
        Mock::given(method("POST"))
            .respond_with(move |_: &wiremock::Request| {
                let call = observed.fetch_add(1, Ordering::Relaxed);
                assert!(call < 6, "unexpected extra adjudication attempt");
                if call % 3 < 2 {
                    return ResponseTemplate::new(500);
                }
                let content = if call == 2 {
                    &unsupported_refutation
                } else {
                    &repaired
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "choices":[{"finish_reason":"stop","message":{"content":content}}],
                    "usage":{"prompt_tokens":10,"completion_tokens":2,"cost":0.000003}
                }))
            })
            .mount(&server)
            .await;
        let mut client = adjudication_client(&fixture, &server);
        client.request_decorations.hosted_price_bounds = Some(Arc::new(HashMap::from([(
            fixture.cfg.model.clone(),
            ModelPriceBound {
                model: fixture.cfg.model.clone(),
                input_micros_per_million_tokens: 1,
                output_micros_per_million_tokens: 1,
            },
        )])));
        let users = ["candidate".to_owned()];
        let output_tokens = [REVIEW_MAX_TOKENS];
        let admission = client
            .preflight_review_plan_with_output_limits(
                &fixture.cfg,
                1,
                "system",
                ReviewPreflightPrompts {
                    first_users: &users,
                    later_users: &users,
                    output_tokens: &output_tokens,
                    scorer_system: "unused",
                    current_utc_date: trusted_date(),
                },
                ReviewPlanSchedule {
                    planner: None,
                    batch_concurrency: 1,
                },
            )
            .unwrap();
        // Two review calls have thirteen attempts each. Adjudication owns six.
        assert_eq!(admission.provider_attempts, 26 + 6);
        assert_eq!(planned_postprocessing_calls(&fixture.cfg).unwrap(), 2);
        let review = client
            .adjudicate_findings(
                &fixture.cfg.model,
                "system",
                "original immutable evidence",
                1,
                Duration::from_secs(60),
                |results| fixture.validate(results),
            )
            .await
            .unwrap();
        assert_eq!(review.application.kept.len(), 1);
        assert_eq!(calls.load(Ordering::Relaxed), 6);
        assert_eq!(client.admission.lock().unwrap().attempts, 6);
        assert_eq!(review.usage.prompt_tokens, 20);
        assert_eq!(review.usage.completion_tokens, 4);
        assert_eq!(review.usage.cost_micros, Some(6));
        assert!(!review.usage_accounting_complete);
    }

    #[tokio::test]
    async fn adjudication_admission_corrects_a_full_production_prompt() {
        let mut fixture = AdjudicationFixture::new(false, 1);
        fixture.cfg.model = "z-ai/glm-5.2".into();
        let original_candidates = serde_json::to_value(&fixture.candidates).unwrap();
        let original_citations = fixture.receipt.candidate_citations.clone();
        fixture
            .receipt
            .rendered_evidence
            .push_str(&"selected evidence window\n".repeat(4_000));
        let user = crate::adjudication::user_prompt(
            "test-snapshot",
            &fixture.candidates,
            &fixture.ids,
            &mut fixture.receipt,
            &crate::envelope::RepositorySearchReceipt::default(),
        )
        .unwrap();
        let corrected_bytes = user.len()
            + ADJUDICATION_CORRECTION_SUFFIX.len()
            + crate::adjudication::MAX_ADJUDICATION_FEEDBACK_BYTES;
        let maximum = crate::adjudication::MAX_ADJUDICATION_PROMPT_BYTES;
        assert!(corrected_bytes <= maximum);
        assert!(maximum - corrected_bytes < 64);
        assert!(!fixture.receipt.rendered_evidence_complete);
        assert_eq!(fixture.receipt.candidate_citations, original_citations);

        let server = adjudication_server(vec![fixture.output(2), fixture.output(0)]).await;
        let client = adjudication_client(&fixture, &server);
        let review = client
            .adjudicate_findings(
                &fixture.cfg.model,
                "system",
                &user,
                1,
                Duration::from_secs(60),
                |results| fixture.validate(results),
            )
            .await
            .unwrap();
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        let correction: serde_json::Value = serde_json::from_slice(&requests[1].body).unwrap();
        let guidance = correction["messages"][1]["content"]
            .as_str()
            .unwrap()
            .strip_prefix(&user)
            .unwrap();
        assert!(guidance.contains("preserve indentation"));
        assert!(guidance.contains("use unresolved"));
        assert!(guidance.contains("location=results[].evidence (candidate index unavailable)"));
        let mut expected: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(expected["messages"][1]["content"], user);
        expected["messages"][1]["content"] = json!(
            adjudication_correction_user(
                &user,
                &adjudication_semantic_feedback(
                    crate::adjudication::AdjudicationViolation::ContradictoryRefutation
                ),
            )
            .unwrap()
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&requests[1].body).unwrap(),
            expected
        );
        assert_eq!(review.application.kept.len(), 1);
        assert!(review.application.suppressed.is_empty());
        assert_eq!(
            serde_json::to_value(&fixture.candidates).unwrap(),
            original_candidates
        );
        assert_eq!(review.usage.prompt_tokens, 20);
        assert_eq!(review.usage.completion_tokens, 4);
        assert_eq!(review.usage.cost_micros, Some(6));
        assert!(review.usage_accounting_complete);
        assert_eq!(review.model_incidents.len(), 1);
        assert!(review.model_incidents[0].recovered);
        assert_eq!(
            review.model_incidents[0].recovery,
            Some(ModelIncidentRecovery::Repair)
        );
        assert_eq!(
            review.model_usage[1].phase,
            Some(ModelUsagePhase::SemanticRetry)
        );
    }

    #[test]
    fn adjudication_admission_prompt_bound_covers_the_correction() {
        let mut client = LlmClient::build(
            &Config::default(),
            std::process::id().to_string(),
            Duration::from_secs(5),
            None,
            None,
        )
        .unwrap();
        let price = ModelPriceBound {
            model: "z-ai/glm-5.2".into(),
            input_micros_per_million_tokens: 1,
            output_micros_per_million_tokens: 1,
        };
        client.request_decorations.hosted_price_bounds = Some(Arc::new(HashMap::from([(
            price.model.clone(),
            price.clone(),
        )])));
        let maximum = crate::adjudication::MAX_ADJUDICATION_PROMPT_BYTES;
        let system = crate::adjudication::system_prompt(trusted_date());
        let planned = client
            .planned_request_path(
                "z-ai/glm-5.2",
                &system,
                &"\"".repeat(maximum),
                MAX_ADJUDICATION_OUTPUT_TOKENS,
                0.0,
                LlmPhase::Adjudication,
            )
            .unwrap();
        let mut exposure = PlannedExposure::default();
        exposure.add_path(&planned, &price).unwrap();
        exposure.add_path(&planned, &price).unwrap();
        for atom in ["\"", "\\", "é", "\\u0000", "\\u001f", "\\n"] {
            let user = atom.repeat(
                (maximum
                    - ADJUDICATION_CORRECTION_SUFFIX.len()
                    - crate::adjudication::MAX_ADJUDICATION_FEEDBACK_BYTES)
                    / atom.len(),
            );
            let corrected = adjudication_correction_user(
                &user,
                &"x".repeat(crate::adjudication::MAX_ADJUDICATION_FEEDBACK_BYTES - 2),
            )
            .unwrap();
            assert!(corrected.len() <= maximum);
            for actual in [&user, &corrected] {
                let body = client.request_body(
                    "z-ai/glm-5.2",
                    &system,
                    actual,
                    MAX_ADJUDICATION_OUTPUT_TOKENS,
                    0.0,
                    LlmPhase::Adjudication,
                );
                let bytes = serialized_provider_request_bytes(&body, "test request").unwrap();
                assert!(planned.attempts.iter().all(|(limit, _)| bytes <= *limit));
                // Generate every possible transport count up to the complete
                // initial-plus-correction path for each prompt boundary.
                for attempts in 1..=6 {
                    *client.admission.lock().unwrap() = Default::default();
                    for _ in 0..attempts {
                        client.reserve_provider_attempt(&body).unwrap();
                        let observed = client.admission.lock().unwrap();
                        assert!(observed.attempts <= exposure.attempts);
                        assert!(observed.input_bytes <= exposure.input_bytes);
                        assert!(observed.output_token_exposure <= exposure.output_tokens);
                        assert!(
                            observed.projected_cost_exposure_micros
                                <= exposure.projected_cost_micros
                        );
                        assert!(
                            observed.projected_cost_exposure_micros
                                <= HOSTED_OPERATION_COST_CAP_MICROS
                        );
                    }
                    assert_eq!(client.admission.lock().unwrap().attempts, attempts);
                }
            }
        }
        // The production constructor serializes its entire evidence payload.
        // Every control byte is escaped before outer request serialization.
        for byte in 0..=31u8 {
            let user = serde_json::to_string(&json!({
                "evidence": char::from(byte).to_string().repeat(1_500),
            }))
            .unwrap();
            assert!(user.bytes().all(|byte| byte >= 32));
            let corrected = adjudication_correction_user(
                &user,
                &"x".repeat(crate::adjudication::MAX_ADJUDICATION_FEEDBACK_BYTES - 2),
            )
            .unwrap();
            let body = client.request_body(
                "z-ai/glm-5.2",
                &system,
                &corrected,
                MAX_ADJUDICATION_OUTPUT_TOKENS,
                0.0,
                LlmPhase::Adjudication,
            );
            let bytes = serialized_provider_request_bytes(&body, "test request").unwrap();
            assert!(planned.attempts.iter().all(|(limit, _)| bytes <= *limit));
        }
    }

    #[test]
    fn adjudication_admission_correction_rejects_an_underfunded_plan() {
        let config = Config {
            model: "z-ai/glm-5.2".into(),
            scorer_enabled: false,
            uncertainty_resolution: false,
            concise_findings: false,
            ..Config::default()
        };
        let mut client = LlmClient::build(
            &config,
            std::process::id().to_string(),
            Duration::from_secs(5),
            None,
            None,
        )
        .unwrap();
        let users = ["candidate".to_owned()];
        let output_tokens = [REVIEW_MAX_TOKENS];
        let review_paths = client
            .planned_review_request_paths(&config.model, "system", &users[0], REVIEW_MAX_TOKENS)
            .unwrap();
        let system = crate::adjudication::system_prompt(trusted_date());
        let user = "\"".repeat(crate::adjudication::MAX_ADJUDICATION_PROMPT_BYTES);
        let adjudication_path = client
            .planned_request_path(
                &config.model,
                &system,
                &user,
                MAX_ADJUDICATION_OUTPUT_TOKENS,
                0.0,
                LlmPhase::Adjudication,
            )
            .unwrap();
        let old_output = review_paths
            .iter()
            .chain([&adjudication_path])
            .flat_map(|path| &path.attempts)
            .map(|(_, tokens)| *tokens as u64)
            .sum::<u64>();
        let price = ModelPriceBound {
            model: config.model.clone(),
            input_micros_per_million_tokens: 0,
            // Leave room for per-attempt rounding below the projection cap.
            output_micros_per_million_tokens: (HOSTED_ADMISSION_PROJECTION_CAP_MICROS - 1_000)
                * 1_000_000
                / old_output,
        };
        let mut omitted = PlannedExposure::default();
        for path in review_paths.iter().chain([&adjudication_path]) {
            omitted.add_path(path, &price).unwrap();
        }
        assert!(client.validate_hosted_exposure("test", &omitted).is_ok());
        let mut complete = PlannedExposure::default();
        complete.add_exposure(&omitted).unwrap();
        complete.add_path(&adjudication_path, &price).unwrap();
        assert!(complete.projected_cost_micros > HOSTED_ADMISSION_PROJECTION_CAP_MICROS);
        client.request_decorations.hosted_price_bounds =
            Some(Arc::new(HashMap::from([(config.model.clone(), price)])));
        let error = client
            .preflight_review_plan_with_output_limits(
                &config,
                1,
                "system",
                ReviewPreflightPrompts {
                    first_users: &users,
                    later_users: &users,
                    output_tokens: &output_tokens,
                    scorer_system: "unused",
                    current_utc_date: trusted_date(),
                },
                ReviewPlanSchedule {
                    planner: None,
                    batch_concurrency: 1,
                },
            )
            .unwrap_err();
        assert!(error.to_string().contains("admission projection cap"));
        assert_eq!(client.admission.lock().unwrap().attempts, 0);
    }

    #[test]
    fn adjudication_admission_competing_reservations_preserve_the_spend_cap() {
        for remaining in 0..=4 {
            let config = Config {
                model: "provider/model".into(),
                ..Config::default()
            };
            let mut client = LlmClient::build(
                &config,
                std::process::id().to_string(),
                Duration::from_secs(5),
                None,
                None,
            )
            .unwrap();
            let price = ModelPriceBound {
                model: config.model.clone(),
                input_micros_per_million_tokens: 1,
                output_micros_per_million_tokens: 1,
            };
            client.request_decorations.hosted_price_bounds = Some(Arc::new(HashMap::from([(
                config.model.clone(),
                price.clone(),
            )])));
            let body = client.request_body(
                &config.model,
                "system",
                "immutable evidence",
                MAX_ADJUDICATION_OUTPUT_TOKENS,
                0.0,
                LlmPhase::Adjudication,
            );
            let bytes = serialized_provider_request_bytes(&body, "test request").unwrap();
            let cost = projected_request_cost_micros(
                bytes,
                MAX_ADJUDICATION_OUTPUT_TOKENS as usize,
                &price,
            )
            .unwrap();
            client
                .admission
                .lock()
                .unwrap()
                .projected_cost_exposure_micros =
                HOSTED_OPERATION_COST_CAP_MICROS - remaining * cost;
            let barrier = Arc::new(std::sync::Barrier::new(4));
            let client = Arc::new(client);
            let workers = (0..4)
                .map(|_| {
                    let client = client.clone();
                    let barrier = barrier.clone();
                    let body = body.clone();
                    std::thread::spawn(move || {
                        barrier.wait();
                        let accepted = client.reserve_provider_attempt(&body).is_ok();
                        assert!(
                            client
                                .admission
                                .lock()
                                .unwrap()
                                .projected_cost_exposure_micros
                                <= HOSTED_OPERATION_COST_CAP_MICROS
                        );
                        accepted
                    })
                })
                .collect::<Vec<_>>();
            let accepted = workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .filter(|accepted| *accepted)
                .count();
            let admission = client.admission.lock().unwrap();
            assert_eq!(accepted as u64, remaining);
            assert_eq!(admission.attempts, accepted);
            assert_eq!(admission.input_bytes, accepted * bytes);
            assert_eq!(
                admission.output_token_exposure,
                accepted * MAX_ADJUDICATION_OUTPUT_TOKENS as usize
            );
            assert_eq!(
                admission.projected_cost_exposure_micros,
                HOSTED_OPERATION_COST_CAP_MICROS
            );
        }
    }

    #[tokio::test]
    async fn adjudication_recovery_generated_outcomes_share_one_correction() {
        // Exhaustive generated outcome pairs exercise the real parser and the
        // complete caller validator, including its applied-result guard.
        for context in [false, true] {
            for fresh in [0, 1] {
                let mut fixture = AdjudicationFixture::new(context, fresh);
                fixture.cfg.model = "z-ai/glm-5.2".into();
                fixture.cfg.uncertainty_resolution = false;
                fixture.cfg.concise_findings = false;
                for first in 0..5 {
                    for second in 0..5 {
                        let first_valid = first == 0 || (first == 4 && !context);
                        let eligible = (1..=3).contains(&first) || (first == 4 && context);
                        let second_valid = second == 0 || (second == 4 && !context);
                        let server = adjudication_server(vec![
                            fixture.output(first),
                            fixture.output(second),
                        ])
                        .await;
                        let mut client = adjudication_client(&fixture, &server);
                        client.request_decorations.hosted_price_bounds =
                            Some(Arc::new(HashMap::from([(
                                fixture.cfg.model.clone(),
                                ModelPriceBound {
                                    model: fixture.cfg.model.clone(),
                                    input_micros_per_million_tokens: 10_000,
                                    output_micros_per_million_tokens: 100_000,
                                },
                            )])));
                        let original = serde_json::to_value(&fixture.candidates).unwrap();
                        let user = "original immutable evidence";
                        let users = [user.to_owned()];
                        let output_tokens = [REVIEW_MAX_TOKENS];
                        let planned = client
                            .preflight_review_plan_with_output_limits(
                                &fixture.cfg,
                                1,
                                "system",
                                ReviewPreflightPrompts {
                                    first_users: &users,
                                    later_users: &users,
                                    output_tokens: &output_tokens,
                                    scorer_system: "unused",
                                    current_utc_date: trusted_date(),
                                },
                                ReviewPlanSchedule {
                                    planner: None,
                                    batch_concurrency: 1,
                                },
                            )
                            .unwrap();
                        assert_eq!(planned.provider_attempts, 32);
                        let result = client
                            .adjudicate_findings(
                                &fixture.cfg.model,
                                "system",
                                user,
                                1,
                                Duration::from_secs(60),
                                |results| fixture.validate(results),
                            )
                            .await;
                        let count = if first_valid || !eligible { 1 } else { 2 };
                        let requests = server.received_requests().await.unwrap();
                        let observed = client.admission.lock().unwrap();
                        assert!(observed.attempts <= 6);
                        assert_eq!(observed.attempts, requests.len());
                        assert!(observed.input_bytes as u64 <= planned.serialized_input_bytes);
                        assert!(observed.output_token_exposure as u64 <= planned.output_tokens);
                        assert!(
                            observed.projected_cost_exposure_micros
                                <= planned.projected_cost_micros
                        );
                        assert!(
                            observed.projected_cost_exposure_micros
                                <= HOSTED_OPERATION_COST_CAP_MICROS
                        );
                        drop(observed);
                        assert_eq!(requests.len(), count, "{context}/{fresh}/{first}/{second}");
                        assert_eq!(
                            result.is_ok(),
                            first_valid || (eligible && second_valid),
                            "{context}/{fresh}/{first}/{second}: {result:?}"
                        );
                        assert_eq!(serde_json::to_value(&fixture.candidates).unwrap(), original);
                        let (usage, events, incidents) = match &result {
                            Ok(review) => {
                                assert_eq!(review.application.kept.len(), 1);
                                assert!(review.application.suppressed.is_empty());
                                assert!(review.application.resolved_indices.is_empty());
                                assert_eq!(
                                    review.application.kept[0].severity,
                                    crate::envelope::Severity::Error
                                );
                                assert_eq!(review.model_incidents.len(), count - 1);
                                assert!(review.model_incidents.iter().all(|i| i.recovered
                                    && i.recovery == Some(ModelIncidentRecovery::Repair)));
                                (review.usage, &review.model_usage, &review.model_incidents)
                            }
                            Err(error) => {
                                assert!(error.model_incidents.iter().all(|i| !i.recovered));
                                assert_eq!(error.model_incidents.len(), count);
                                (error.usage(), &error.model_usage, &error.model_incidents)
                            }
                        };
                        assert_eq!(usage.prompt_tokens, 10 * count as u64);
                        assert_eq!(usage.completion_tokens, 2 * count as u64);
                        assert_eq!(usage.cost_micros, Some(3 * count as u64));
                        assert_eq!(events.len(), count);
                        assert_eq!(client.admission.lock().unwrap().attempts, count);
                        assert_eq!(
                            incidents.len(),
                            if result.is_ok() { count - 1 } else { count }
                        );
                        for (ordinal, event) in events.iter().enumerate() {
                            assert_eq!(event.call_ordinal, Some(ordinal as u32 + 1));
                            assert_eq!(event.attempt, Some(1));
                            assert!(event.accounting_complete);
                        }
                        if count == 2 {
                            assert_eq!(
                                events[1].phase,
                                Some(if first == 1 {
                                    ModelUsagePhase::SchemaRepair
                                } else {
                                    ModelUsagePhase::SemanticRetry
                                })
                            );
                            let mut expected: serde_json::Value =
                                serde_json::from_slice(&requests[0].body).unwrap();
                            let feedback = match parse_adjudication_results(
                                &fixture.output(first),
                                1,
                                None,
                            ) {
                                Err(reason) => reason,
                                Ok(results) => {
                                    // The caller can demote unsupported refutations before
                                    // scope validation, so use its actual first violation.
                                    let failure = fixture.validate(results).unwrap_err();
                                    adjudication_semantic_feedback(*failure.downcast_ref::<crate::adjudication::AdjudicationViolation>().unwrap())
                                }
                            };
                            expected["messages"][1]["content"] =
                                json!(adjudication_correction_user(user, &feedback).unwrap());
                            assert_eq!(
                                serde_json::from_slice::<serde_json::Value>(&requests[1].body)
                                    .unwrap(),
                                expected
                            );
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn adjudication_recovery_residual_caps_are_atomic_and_do_not_change_initial_admission() {
        for (cap, outcome) in (0..7).flat_map(|cap| [(cap, 2), (cap, 3)]) {
            let fixture = AdjudicationFixture::new(false, 1);
            let server = adjudication_server(vec![fixture.output(outcome)]).await;
            let mut client = adjudication_client(&fixture, &server);
            client.request_decorations.hosted_price_bounds = Some(Arc::new(HashMap::from([(
                fixture.cfg.model.clone(),
                ModelPriceBound {
                    model: fixture.cfg.model.clone(),
                    input_micros_per_million_tokens: 1,
                    output_micros_per_million_tokens: 1,
                },
            )])));
            let competing = client.clone();
            let error = client
                .adjudicate_findings(
                    &fixture.cfg.model,
                    "system",
                    "user",
                    1,
                    Duration::from_secs(60),
                    |results| {
                        let mut admission = competing.admission.lock().unwrap();
                        match cap {
                            0 => admission.attempts = MAX_PROVIDER_ATTEMPTS,
                            1 => admission.input_bytes = MAX_PROVIDER_INPUT_BYTES,
                            2 => {
                                admission.output_token_exposure = MAX_PROVIDER_OUTPUT_TOKEN_EXPOSURE
                            }
                            3 => admission.token_exposure_upper_bound = MAX_PROVIDER_TOKEN_EXPOSURE,
                            4 => {
                                admission.projected_cost_exposure_micros =
                                    HOSTED_OPERATION_COST_CAP_MICROS
                            }
                            5 => admission.reported_cost_micros = HOSTED_OPERATION_COST_CAP_MICROS,
                            6 => admission.reported_token_spend = MAX_REPORTED_TOKEN_SPEND,
                            _ => unreachable!(),
                        }
                        drop(admission);
                        fixture.validate(results)
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(
                server.received_requests().await.unwrap().len(),
                1,
                "cap={cap}"
            );
            assert_eq!(error.usage().cost_micros, Some(3));
            assert_eq!(error.model_usage.len(), 1);
            assert_eq!(error.model_incidents.len(), 1);
            assert_eq!(
                error.model_incidents[0].category,
                ModelIncidentCategory::InvalidOutput
            );
            assert!(!error.model_incidents[0].recovered);
            assert!(error.usage_accounting_complete());
            assert!(!error.is_provider());
            assert!(!error.is_deadline_exceeded());
            assert!(!error.is_timeout());
            assert!(
                error
                    .error
                    .downcast_ref::<ProviderAdmissionFailure>()
                    .is_some()
            );
            assert_eq!(
                error
                    .error
                    .downcast_ref::<crate::adjudication::AdjudicationViolation>(),
                Some(&if outcome == 3 {
                    crate::adjudication::AdjudicationViolation::UnknownCandidateIdentity
                } else {
                    crate::adjudication::AdjudicationViolation::ContradictoryRefutation
                })
            );
            assert!(format!("{error:#}").contains("no residual admitted capacity"));
            assert!(format!("{error:#}").contains(match cap {
                0 => "model provider attempt hard cap",
                1 => "model provider input hard cap",
                2 => "model provider output exposure hard cap",
                3 => "model token exposure exceeded",
                4 | 5 => "model provider projected cost exposure exceeded",
                6 => "model token spend exhausted",
                _ => unreachable!(),
            }));
            assert_eq!(
                crate::review::adjudication_failure_finding(&error).title,
                "Model output could not be validated"
            );
        }
    }

    #[tokio::test]
    async fn adjudication_recovery_deadline_and_cancellation_never_accept_an_application() {
        for outcome in [0, 2, 3] {
            let fixture = AdjudicationFixture::new(false, 1);
            let server = adjudication_server(vec![fixture.output(outcome)]).await;
            let client = adjudication_client(&fixture, &server);
            let error = client
                .adjudicate_findings(
                    &fixture.cfg.model,
                    "system",
                    "user",
                    1,
                    Duration::from_millis(100),
                    |results| {
                        std::thread::sleep(Duration::from_millis(110));
                        fixture.validate(results)
                    },
                )
                .await
                .unwrap_err();
            assert!(error.is_deadline_exceeded());
            assert!(!error.is_provider());
            assert!(error.is_timeout());
            assert!(error.error.downcast_ref::<DeadlineExceeded>().is_some());
            assert!(format!("{error:#}").contains("LLM total deadline exceeded"));
            assert_eq!(
                error
                    .error
                    .downcast_ref::<crate::adjudication::AdjudicationViolation>(),
                match outcome {
                    2 => Some(&crate::adjudication::AdjudicationViolation::ContradictoryRefutation),
                    3 =>
                        Some(&crate::adjudication::AdjudicationViolation::UnknownCandidateIdentity),
                    _ => None,
                }
            );
            assert_eq!(error.model_usage.len(), 1);
            assert!(error.usage_accounting_complete());
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
            assert_eq!(error.usage().cost_micros, Some(3));
            assert!(error.model_incidents.iter().all(|i| !i.recovered));
        }
        let fixture = AdjudicationFixture::new(false, 1);
        let server = adjudication_server(vec![fixture.output(2), fixture.output(0)]).await;
        let client = adjudication_client(&fixture, &server);
        let notify = tokio::sync::Notify::new();
        let operation = client.adjudicate_findings(
            &fixture.cfg.model,
            "system",
            "user",
            1,
            Duration::from_secs(60),
            |results| {
                notify.notify_one();
                fixture.validate(results)
            },
        );
        tokio::pin!(operation);
        tokio::select! { biased;
            _ = notify.notified() => {},
            _ = &mut operation => panic!("cancelled adjudication returned an application"),
        }
        assert!(server.received_requests().await.unwrap().len() <= 2);
    }

    #[tokio::test]
    async fn adjudication_recovery_preparation_refusals_retain_both_causes() {
        for (prompt_bound, outcome) in [false, true]
            .into_iter()
            .flat_map(|bound| [(bound, 1), (bound, 2)])
        {
            let mut fixture = AdjudicationFixture::new(false, 1);
            // Reach the prompt bound within an already supported context window.
            fixture.cfg.model = "openai/gpt-5-mini".into();
            let server = adjudication_server(vec![fixture.output(outcome)]).await;
            let client = adjudication_client(&fixture, &server);
            let user = if prompt_bound {
                "x".repeat(crate::adjudication::MAX_ADJUDICATION_PROMPT_BYTES)
            } else {
                "user".to_owned()
            };
            let error = client
                .adjudicate_findings(
                    &fixture.cfg.model,
                    "system",
                    &user,
                    1,
                    if prompt_bound {
                        Duration::from_secs(60)
                    } else {
                        Duration::from_secs(1)
                    },
                    |results| fixture.validate(results),
                )
                .await
                .unwrap_err();
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
            assert_eq!(
                error
                    .error
                    .downcast_ref::<crate::adjudication::AdjudicationViolation>(),
                if outcome == 1 {
                    None
                } else {
                    Some(&crate::adjudication::AdjudicationViolation::ContradictoryRefutation)
                }
            );
            assert!(format!("{error:#}").contains(if prompt_bound {
                "finding adjudication correction exceeds its admitted input bound"
            } else {
                "finding adjudication has no viable correction slot before its deadline"
            }));
            assert!(!error.is_provider());
            assert!(!error.is_deadline_exceeded());
            assert!(!error.is_timeout());
            assert_eq!(error.usage().cost_micros, Some(3));
            assert_eq!(error.model_usage.len(), 1);
            assert!(error.usage_accounting_complete());
            assert_eq!(error.model_incidents.len(), 1);
            assert_eq!(
                error.model_incidents[0].category,
                ModelIncidentCategory::InvalidOutput
            );
            assert!(!error.model_incidents[0].recovered);
            assert_eq!(
                crate::review::adjudication_failure_finding(&error).title,
                "Model output could not be validated"
            );
        }
    }

    #[tokio::test]
    async fn adjudication_recovery_provider_failures_never_create_another_semantic_attempt() {
        for (repair, context, unknown) in [
            (false, false, false),
            (true, false, false),
            (true, true, false),
            (true, false, true),
        ] {
            let fixture = AdjudicationFixture::new(context, 1);
            let server = MockServer::start().await;
            if repair {
                Mock::given(method("POST"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                        "choices": [{"finish_reason":"stop","message":{"content":fixture.output(if unknown { 3 } else if context { 4 } else { 2 })}}],
                        "usage":{"prompt_tokens":10,"completion_tokens":2,"cost":0.000003}
                    })))
                    .with_priority(1).up_to_n_times(1).mount(&server).await;
            }
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(403))
                .with_priority(2)
                .expect(1)
                .mount(&server)
                .await;
            let client = adjudication_client(&fixture, &server);
            let error = client
                .adjudicate_findings(
                    &fixture.cfg.model,
                    "system",
                    "user",
                    1,
                    Duration::from_secs(60),
                    |results| fixture.validate(results),
                )
                .await
                .unwrap_err();
            assert!(error.is_provider());
            assert!(!error.is_deadline_exceeded());
            assert!(!error.is_timeout());
            assert_eq!(
                error.error.downcast_ref::<ProviderHttpFailure>().unwrap().0,
                reqwest::StatusCode::FORBIDDEN
            );
            assert!(error.error.downcast_ref::<ProviderError>().is_some());
            if !repair {
                assert!(
                    error
                        .error
                        .downcast_ref::<crate::adjudication::AdjudicationViolation>()
                        .is_none()
                );
            }
            assert_eq!(
                server.received_requests().await.unwrap().len(),
                if repair { 2 } else { 1 }
            );
            assert_eq!(
                error
                    .model_incidents
                    .iter()
                    .filter(|i| i.category == ModelIncidentCategory::InvalidOutput)
                    .count(),
                usize::from(repair)
            );
            assert!(error.model_incidents.iter().all(|i| !i.recovered));
            let finding = crate::review::adjudication_failure_finding(&error);
            assert_eq!(
                finding.path,
                if repair {
                    crate::envelope::OPERATIONAL_PATH
                } else {
                    crate::envelope::PROVIDER_PATH
                }
            );
            if repair {
                assert_eq!(finding.title, "Model output could not be validated");
                assert_eq!(error.usage().cost_micros, Some(3));
                assert_eq!(error.model_usage.len(), 2);
                assert_eq!(
                    error.model_usage[1].phase,
                    Some(ModelUsagePhase::SemanticRetry)
                );
                assert!(!error.usage_accounting_complete());
                assert_eq!(
                    error
                        .error
                        .downcast_ref::<crate::adjudication::AdjudicationViolation>(),
                    Some(&if unknown {
                        crate::adjudication::AdjudicationViolation::UnknownCandidateIdentity
                    } else if context {
                        crate::adjudication::AdjudicationViolation::MissingCausalReference
                    } else {
                        crate::adjudication::AdjudicationViolation::ContradictoryRefutation
                    })
                );
                assert!(format!("{error:#}").contains("403"));
            }
        }
    }

    #[tokio::test]
    async fn adjudication_recovery_only_typed_rule_errors_take_the_semantic_edge() {
        let fixture = AdjudicationFixture::new(true, 1);
        let missing = serde_json::from_str::<Vec<AdjudicationResult>>(&fixture.output(4)).unwrap();
        let error = fixture.validate(missing).unwrap_err();
        assert_eq!(
            error.downcast_ref::<crate::adjudication::AdjudicationViolation>(),
            Some(&crate::adjudication::AdjudicationViolation::MissingCausalReference)
        );
        let fixture = AdjudicationFixture::new(false, 0);
        let unknown = serde_json::from_str::<Vec<AdjudicationResult>>(&fixture.output(3)).unwrap();
        let error = fixture.validate(unknown).unwrap_err();
        assert_eq!(
            error.downcast_ref::<crate::adjudication::AdjudicationViolation>(),
            Some(&crate::adjudication::AdjudicationViolation::UnknownCandidateIdentity)
        );
        assert_eq!(
            error.to_string(),
            "adjudication returned an unknown candidate identity"
        );
        let refuted = serde_json::from_str::<Vec<AdjudicationResult>>(&fixture.output(2)).unwrap();
        let error = crate::adjudication::validate_results(
            "test-snapshot",
            &fixture.candidates,
            &fixture.ids,
            &refuted,
            fixture.corpus,
            &fixture.receipt,
            &crate::envelope::RepositorySearchReceipt::default(),
        )
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<crate::adjudication::AdjudicationViolation>(),
            Some(&crate::adjudication::AdjudicationViolation::ContradictoryRefutation)
        );
        let error = fixture.validate(refuted).unwrap_err();
        assert_eq!(
            error.downcast_ref::<crate::adjudication::AdjudicationViolation>(),
            Some(&crate::adjudication::AdjudicationViolation::ContradictoryRefutation)
        );
        let expected_cause = error.to_string();
        let server = adjudication_server(vec![fixture.output(0)]).await;
        let client = adjudication_client(&fixture, &server);
        let error = client
            .adjudicate_findings(
                &fixture.cfg.model,
                "system",
                "user",
                1,
                Duration::from_secs(60),
                |_| Err(anyhow!(error.to_string())),
            )
            .await
            .unwrap_err();
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
        assert_eq!(error.model_incidents.len(), 1);
        assert!(format!("{error:#}").contains(&expected_cause));
    }

    #[test]
    fn adjudication_recovery_prompt_bound_and_untyped_errors_fail_closed() {
        let maximum = crate::adjudication::MAX_ADJUDICATION_PROMPT_BYTES;
        assert_eq!(
            adjudication_correction_user(
                &"x".repeat(
                    maximum
                        - ADJUDICATION_CORRECTION_SUFFIX.len()
                        - crate::adjudication::MAX_ADJUDICATION_FEEDBACK_BYTES
                ),
                &"x".repeat(crate::adjudication::MAX_ADJUDICATION_FEEDBACK_BYTES - 2),
            )
            .unwrap()
            .len(),
            maximum
        );
        assert!(
            adjudication_correction_user(
                &"x".repeat(
                    maximum
                        - ADJUDICATION_CORRECTION_SUFFIX.len()
                        - crate::adjudication::MAX_ADJUDICATION_FEEDBACK_BYTES
                        + 1
                ),
                &"x".repeat(crate::adjudication::MAX_ADJUDICATION_FEEDBACK_BYTES - 2),
            )
            .is_err()
        );
        assert!(adjudication_correction_user(&"é".repeat(maximum / 2), "safe").is_err());
        let violation = crate::adjudication::AdjudicationViolation::ContradictoryRefutation;
        assert!(
            anyhow!(violation.to_string())
                .downcast_ref::<crate::adjudication::AdjudicationViolation>()
                .is_none()
        );
        assert!(
            anyhow!(violation)
                .context("outer context")
                .downcast_ref::<crate::adjudication::AdjudicationViolation>()
                .is_some()
        );
    }

    #[tokio::test]
    async fn adjudication_provenance_pre_request_failures_have_no_attempt_usage() {
        for (oversized, code) in [(true, "contextExceeded"), (false, "deadline")] {
            let server = MockServer::start().await;
            let config = Config {
                api_base: server.uri(),
                model: "example/unknown-context".into(),
                ..Config::default()
            };
            let mut client = LlmClient::build(
                &config,
                std::process::id().to_string(),
                Duration::from_secs(1),
                None,
                None,
            )
            .unwrap();
            if !oversized {
                client.total_deadline = Some(Instant::now());
            }
            let user = if oversized {
                "x".repeat(40_000)
            } else {
                "[]".to_owned()
            };
            let error = match client
                .adjudicate_findings(
                    &config.model,
                    "system",
                    &user,
                    1,
                    Duration::from_secs(1),
                    |_| unreachable!(),
                )
                .await
            {
                Ok(_) => panic!("pre-request rejection unexpectedly succeeded"),
                Err(error) => error,
            };
            assert!(error.model_usage.is_empty());
            assert!(server.received_requests().await.unwrap().is_empty());
            let record = adjudication_chat_record(&error.error, "callFailed", "chatTerminal", None);
            assert_eq!(record["code"], code);
            assert_eq!(record["attempt"], serde_json::Value::Null);
        }
    }

    #[test]
    fn adjudication_provenance_terminal_types_do_not_infer_success() {
        let cases: Vec<(anyhow::Error, &str)> = vec![
            (DeadlineExceeded(LlmPhase::Adjudication).into(), "deadline"),
            (
                ReviewContextExceeded {
                    required: 2,
                    limit: 1,
                }
                .into(),
                "contextExceeded",
            ),
            (RequestTimedOut.into(), "timeout"),
            (
                AtomicAttributionIdentityFailure::Missing.into(),
                "identityMissing",
            ),
            (
                AtomicAttributionIdentityFailure::Mismatch.into(),
                "identityMismatch",
            ),
            (anyhow!("unclassified local failure"), "otherChatFailure"),
        ];
        for (error, expected) in cases {
            let record = adjudication_chat_record(&error, "callFailed", "chatTerminal", None);
            assert_eq!(record["code"], expected);
            assert_eq!(record["attempt"], serde_json::Value::Null);
            assert!(record.to_string().len() + "postil: adjudication-output ".len() <= 512);
        }
        for (reason, expected) in [
            ("length", "length"),
            ("missing finish_reason", "absent"),
            ("end_turn", "end_turn"),
            ("stop_sequence", "stop_sequence"),
            ("unrecognized", "reported"),
        ] {
            let error = ModelContentFailure::NonTerminal {
                reason: reason.to_owned(),
            }
            .into();
            let record =
                adjudication_chat_record(&error, "attemptRejected", "endpointContent", Some(1));
            assert_eq!(record["finish"], expected);
        }
    }

    #[test]
    fn rejects_adjudication_output_without_a_json_array() {
        assert_eq!(
            parse_adjudication_results("I could not adjudicate this finding.", 1, None)
                .unwrap_err(),
            "Validation: noArray; location=response (JSON array required)."
        );
    }

    #[test]
    fn extracts_json_with_nested_braces_and_strings() {
        let text = r#"{"summary": "has } brace and \" quote", "findings": []} trailing"#;
        let raw = parse_review(text).unwrap();
        assert!(raw.summary.contains("} brace"));
    }

    #[test]
    fn rejects_non_json() {
        assert!(parse_review("I could not review this.").is_err());
    }

    #[test]
    fn defaults_omitted_repository_context_to_diff_local() {
        let omitted = r#"{
            "summary": "",
            "findings": [{
                "path": "config.yaml",
                "line": 1,
                "severity": "warn",
                "body": "The changed value is invalid."
            }]
        }"#;
        let parsed = parse_review(omitted).unwrap();
        assert!(matches!(
            parsed.findings[0].repository_context.claim,
            RawRepositoryClaimKind::None
        ));

        let empty = omitted.replace(
            "\"body\": \"The changed value is invalid.\"",
            "\"repositoryContext\": {},\n                \"body\": \"The changed value is invalid.\"",
        );
        let parsed = parse_review(&empty).unwrap();
        assert!(matches!(
            parsed.findings[0].repository_context.claim,
            RawRepositoryClaimKind::None
        ));

        let explicit = r#"{
            "summary": "",
            "findings": [{
                "path": "config.yaml",
                "line": 1,
                "severity": "warn",
                "repositoryContext": {"claim": "none"},
                "body": "The changed value is invalid."
            }]
        }"#;
        assert_eq!(parse_review(explicit).unwrap().findings.len(), 1);
    }

    #[test]
    fn scorer_scores_use_array_order_and_validate_kind() {
        let scores = parse_scores(
            r#"{"scores":[{"confidence":0.8,"kind":"humanEscalation","reason":"This needs an owner decision."},{"confidence":0.6,"kind":"risk","reason":"This follows the second input."}]}"#,
            2,
        )
        .unwrap();
        assert_eq!(scores[0].index, 0);
        assert_eq!(scores[0].confidence, 0.8);
        assert_eq!(scores[0].kind, Kind::HumanEscalation);
        assert_eq!(scores[1].index, 1);
        assert_eq!(scores[1].confidence, 0.6);
        assert_eq!(scores[1].kind, Kind::Risk);
    }

    #[test]
    fn scorer_rejects_unknown_fields_and_invalid_confidence() {
        let unknown = parse_scores(
            r#"{"scores":[{"index":0,"confidence":0.8,"kind":"risk","reason":"This field is not admitted."}]}"#,
            1,
        )
        .unwrap_err();
        assert!(unknown.contains("unknown field `index`"));

        let unknown_root = parse_scores(
            r#"{"scores":[{"confidence":0.8,"kind":"risk","reason":"This score is valid."}],"extra":true}"#,
            1,
        )
        .unwrap_err();
        assert!(unknown_root.contains("unknown field `extra`"));
        assert!(parse_scores(r#"{"items":[]}"#, 0).is_err());
        assert!(
            parse_scores(
                r#"[{"confidence":0.8,"kind":"risk","reason":"Arrays are no longer the root."}]"#,
                1
            )
            .is_err()
        );

        for confidence in ["-1", "5", "1e999", "\"NaN\""] {
            let input = format!(
                r#"{{"scores":[{{"confidence":{confidence},"kind":"risk","reason":"This confidence is invalid."}}]}}"#
            );
            assert!(
                parse_scores(&input, 1).is_err(),
                "accepted malformed confidence {confidence}"
            );
        }
    }

    #[test]
    fn scorer_rejects_severity_label_as_kind() {
        let error = parse_scores(
            r#"{"scores":[{"confidence":0.7,"kind":"warn","reason":"The response used the wrong field."}]}"#,
            1,
        )
        .unwrap_err();
        assert!(error.contains("invalid score kind"));
    }

    #[test]
    fn scorer_rejects_missing_entries() {
        assert!(
            parse_scores(
                r#"{"scores":[{"confidence":0.5,"kind":"risk","reason":"Only one score is present."}]}"#,
                2
            )
            .is_err()
        );
    }

    #[test]
    fn scorer_repair_prompt_states_the_exact_reason_limits() {
        let prompt = scorer_repair_system("base scorer contract");
        assert!(prompt.contains(&format!(
            "at most {SCORER_REASON_PROMPT_MAX_BYTES} UTF-8 bytes"
        )));
    }

    #[test]
    fn scorer_rejects_incomplete_and_overlength_reasons() {
        let incomplete = parse_scores(
            r#"{"scores":[{"confidence":0.7,"kind":"risk","reason":"This has no sentence terminator"}]}"#,
            1,
        )
        .unwrap_err();
        assert!(incomplete.contains("sentence punctuation"));

        let overlength = serde_json::json!({"scores": [{
                "confidence": 0.7,
                "kind": "risk",
                "reason": format!("{}.", "x".repeat(SCORER_REASON_MAX_BYTES)),
            }]
        });
        let error = parse_scores(&overlength.to_string(), 1).unwrap_err();
        assert!(error.contains("exceeds 240 UTF-8 bytes"));

        for reason in [
            " Leading whitespace is invalid.",
            "Trailing whitespace is invalid. ",
            "A tab\tis invalid.",
            "A line\u{2028}separator is invalid.",
        ] {
            let input = serde_json::json!({"scores": [{
                    "confidence": 0.7,
                    "kind": "risk",
                    "reason": reason,
                }]
            });
            assert!(
                parse_scores(&input.to_string(), 1).is_err(),
                "accepted malformed reason {reason:?}"
            );
        }
    }

    #[test]
    fn scorer_reason_limits_match_json_schema_unicode_length() {
        let reason = format!("{}.", "x".repeat(SCORER_REASON_MAX_BYTES - 1));
        let input = serde_json::json!({"scores": [{
                "confidence": 0.7,
                "kind": "risk",
                "reason": reason,
            }]
        });
        let scores = parse_scores(&input.to_string(), 1).unwrap();
        assert_eq!(scores[0].reason.len(), SCORER_REASON_MAX_BYTES);

        let multibyte = format!("{}。", "界".repeat((SCORER_REASON_MAX_BYTES / 3) - 1));
        let input = serde_json::json!({"scores": [{
                "confidence": 0.7,
                "kind": "risk",
                "reason": multibyte,
            }]
        });
        let scores = parse_scores(&input.to_string(), 1).unwrap();
        assert_eq!(scores[0].reason.len(), SCORER_REASON_MAX_BYTES);
    }

    #[test]
    fn scorer_reason_accepts_bounded_single_line_text() {
        let scores = parse_scores(
            r#"{"scores":[{"confidence":0.7,"kind":"risk","reason":"The U.S. retry path is not idempotent, e.g. on timeout."}]}"#,
            1,
        )
        .unwrap();
        assert_eq!(scores.len(), 1);

        let multiple_sentences = parse_scores(
            r#"{"scores":[{"confidence":0.7,"kind":"risk","reason":"The first condition fails. The second condition also fails."}]}"#,
            1,
        )
        .unwrap();
        assert_eq!(multiple_sentences.len(), 1);

        let natural_long_reason =
            "The authorization check is bypassed when the cached administrator flag is stale.";
        assert!(natural_long_reason.chars().count() > 60);
        let input = serde_json::json!({"scores": [{
                "confidence": 0.7,
                "kind": "risk",
                "reason": natural_long_reason,
            }]
        });
        assert_eq!(parse_scores(&input.to_string(), 1).unwrap().len(), 1);

        let lowercase = parse_scores(
            r#"{"scores":[{"confidence":0.7,"kind":"risk","reason":"The first condition fails. the second condition also fails."}]}"#,
            1,
        )
        .unwrap();
        assert_eq!(lowercase.len(), 1);

        let no_space = parse_scores(
            r#"{"scores":[{"confidence":0.7,"kind":"risk","reason":"The first condition fails.The second condition also fails."}]}"#,
            1,
        )
        .unwrap();
        assert_eq!(no_space.len(), 1);

        let file_and_version = parse_scores(
            r#"{"scores":[{"confidence":0.7,"kind":"risk","reason":"The src/lib.rs behavior changed in version 4.2."}]}"#,
            1,
        )
        .unwrap();
        assert_eq!(file_and_version.len(), 1);
    }

    #[test]
    fn provider_retry_after_preserves_provider_delta_seconds() {
        let mut headers = HeaderMap::new();
        headers.insert(reqwest::header::RETRY_AFTER, HeaderValue::from_static("0"));
        assert_eq!(retry_after_duration(&headers), Some(Duration::ZERO));

        headers.insert(reqwest::header::RETRY_AFTER, HeaderValue::from_static("12"));
        assert_eq!(
            retry_after_duration(&headers),
            Some(Duration::from_secs(12))
        );

        headers.insert(
            reqwest::header::RETRY_AFTER,
            HeaderValue::from_static("999"),
        );
        assert_eq!(
            retry_after_duration(&headers),
            Some(Duration::from_secs(999))
        );
    }

    #[test]
    fn provider_retry_after_parses_http_dates_relative_to_the_client_clock() {
        let now = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let mut headers = HeaderMap::new();
        headers.insert(
            reqwest::header::RETRY_AFTER,
            HeaderValue::from_str(&httpdate::fmt_http_date(now + Duration::from_secs(12))).unwrap(),
        );
        assert_eq!(
            retry_after_duration_at(&headers, now),
            Some(Duration::from_secs(12))
        );

        headers.insert(
            reqwest::header::RETRY_AFTER,
            HeaderValue::from_str(&httpdate::fmt_http_date(now)).unwrap(),
        );
        assert_eq!(retry_after_duration_at(&headers, now), Some(Duration::ZERO));

        headers.insert(
            reqwest::header::RETRY_AFTER,
            HeaderValue::from_str(&httpdate::fmt_http_date(now - Duration::from_secs(1))).unwrap(),
        );
        assert_eq!(retry_after_duration_at(&headers, now), Some(Duration::ZERO));

        headers.insert(
            reqwest::header::RETRY_AFTER,
            HeaderValue::from_str(&httpdate::fmt_http_date(now + Duration::from_secs(999)))
                .unwrap(),
        );
        assert_eq!(
            retry_after_duration_at(&headers, now),
            Some(Duration::from_secs(999))
        );

        headers.insert(
            reqwest::header::RETRY_AFTER,
            HeaderValue::from_str(&httpdate::fmt_http_date(
                now + Duration::from_secs(365 * 24 * 60 * 60),
            ))
            .unwrap(),
        );
        assert_eq!(
            retry_after_duration_at(&headers, now),
            Some(Duration::from_secs(365 * 24 * 60 * 60))
        );

        headers.insert(
            reqwest::header::RETRY_AFTER,
            HeaderValue::from_static("not a delay or HTTP date"),
        );
        assert_eq!(retry_after_duration_at(&headers, now), None);
    }

    #[test]
    fn postil_gateway_failure_headers_accept_only_fixed_diagnostic_values() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-postil-failure-source",
            HeaderValue::from_static("postil-preflight"),
        );
        headers.insert(
            "x-postil-failure-reason",
            HeaderValue::from_static("roster-empty"),
        );
        assert_eq!(
            safe_postil_failure_source(&headers),
            Some("postil-preflight")
        );
        assert_eq!(safe_postil_failure_reason(&headers), Some("roster-empty"));

        headers.insert(
            "x-postil-failure-source",
            HeaderValue::from_static("https://private.example"),
        );
        headers.insert(
            "x-postil-failure-reason",
            HeaderValue::from_static("secret-token-value"),
        );
        assert_eq!(safe_postil_failure_source(&headers), None);
        assert_eq!(safe_postil_failure_reason(&headers), None);
    }

    #[test]
    fn provider_status_detail_names_safe_postil_failure_provenance() {
        let summary = SafeResponseSummary {
            error_type: Some("reported".into()),
            failure_source: Some("postil-preflight"),
            failure_reason: Some("roster-empty"),
            ..SafeResponseSummary::default()
        };
        let detail =
            provider_http_status_detail(reqwest::StatusCode::SERVICE_UNAVAILABLE, &summary, None);
        assert!(detail.contains("failure source postil-preflight"));
        assert!(detail.contains("failure reason roster-empty"));
    }

    #[test]
    fn response_metadata_logs_only_safe_identifiers_or_presence() {
        let summary = safe_response_summary(
            r#"{"id":"secret\nvalue","model":"safe/model-v1","provider":"private key=value","choices":[{"finish_reason":"stop\tsecret"}],"error":{"metadata":{"error_type":"bad bearer token"}}}"#,
            ApiFormat::OpenaiCompatible,
            false,
        );
        assert_eq!(summary.response_id.as_deref(), Some("present"));
        assert_eq!(summary.returned_model.as_deref(), Some("present"));
        assert_eq!(summary.provider.as_deref(), Some("present"));
        assert_eq!(summary.finish_reason.as_deref(), Some("reported"));
        assert_eq!(summary.error_type.as_deref(), Some("reported"));

        let exhausted = safe_response_summary(
            r#"{"choices":[{"finish_reason":"length"}],"usage":{"completion_tokens_details":{"reasoning_tokens":8000}}}"#,
            ApiFormat::OpenaiCompatible,
            false,
        );
        assert_eq!(exhausted.finish_reason.as_deref(), Some("length"));
        assert_eq!(exhausted.reasoning_tokens, Some(8_000));

        let public_summary = safe_response_summary(
            r#"{"id":"response-1","model":"safe/model-v1","provider":"provider-1"}"#,
            ApiFormat::OpenaiCompatible,
            true,
        );
        assert!(
            public_summary
                .response_id
                .as_deref()
                .unwrap()
                .starts_with("sha256:")
        );
        assert!(
            public_summary
                .returned_model
                .as_deref()
                .unwrap()
                .starts_with("sha256:")
        );
        assert_ne!(public_summary.response_id.as_deref(), Some("response-1"));

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-request-id",
            HeaderValue::from_static("token-shaped-secret"),
        );
        assert_eq!(safe_request_id(&headers, false).as_deref(), Some("present"));
        assert!(
            safe_request_id(&headers, true)
                .as_deref()
                .unwrap()
                .starts_with("sha256:")
        );
    }

    #[test]
    fn openrouter_403_detail_redacts_response_key_management_url() {
        let key_url = "https://openrouter.ai/settings/keys/key-management-identifier";
        let body = format!(
            r#"{{"error":{{"message":"Manage this key at {key_url}","metadata":{{"error_type":"{key_url}"}}}}}}"#
        );
        let summary = safe_response_summary(&body, ApiFormat::OpenaiCompatible, true);
        let detail = provider_http_status_detail(
            reqwest::StatusCode::FORBIDDEN,
            &summary,
            Some("request-safe-1"),
        );

        assert_eq!(summary.error_type.as_deref(), Some("reported"));
        assert!(detail.contains("403 Forbidden"));
        assert!(detail.contains("category reported"));
        assert!(detail.contains("request id request-safe-1"));
        assert!(!detail.contains(key_url));
        assert!(!detail.contains("key-management-identifier"));
    }

    #[test]
    fn successful_response_requires_positive_input_and_output_usage() {
        assert_eq!(successful_response_usage_issue(None), Some("missing"));
        for usage in [
            Usage::default(),
            Usage {
                prompt_tokens: 1,
                completion_tokens: 0,
                ..Default::default()
            },
            Usage {
                prompt_tokens: 0,
                completion_tokens: 1,
                ..Default::default()
            },
        ] {
            assert_eq!(
                successful_response_usage_issue(Some(usage)),
                Some("nonpositive")
            );
        }
        assert_eq!(
            successful_response_usage_issue(Some(Usage {
                prompt_tokens: 1,
                completion_tokens: 1,
                ..Default::default()
            })),
            None
        );
    }

    #[test]
    fn scorer_prompt_omits_generator_kind_and_confidence_fields() {
        let prompt = crate::prompt::scorer_user_prompt(&[crate::prompt::ScorerPromptFinding {
            index: 0,
            path: "src/a.rs".into(),
            line: 1,
            severity: "warn".into(),
            title: "t".into(),
            body: "b".into(),
            cited_evidence: Some("e".into()),
            diff_hunk: "h".into(),
            related_evidence: Some("r".into()),
            scope_evidence: None,
        }]);
        assert!(prompt.contains("\"severity\": \"warn\""));
        assert!(!prompt.contains("\"kind\":"));
        assert!(!prompt.contains("\"confidence\":"));
    }

    #[test]
    fn into_review_keeps_unknown_severity_as_warn() {
        // Fail toward surfacing: a severity label outside the alias table
        // ("major"/"P0"/"moderate") must NOT drop the finding. It is retained
        // and defaulted to Warn so grounding and the gate still see it.
        for label in ["major", "P0", "moderate"] {
            let raw = RawReview {
                summary: String::new(),
                findings: vec![RawFinding {
                    path: "src/a.rs".into(),
                    line: 7,
                    end_line: None,
                    severity: label.into(),
                    kind: None,
                    repository_context: RawRepositoryContext::default(),
                    machine_claim: None,
                    confidence: 0.9,
                    title: "real issue".into(),
                    body: "still grounded".into(),
                    evidence: None,
                }],
            };
            let r = into_review(raw, "m", Usage::default());
            assert_eq!(r.findings.len(), 1, "finding dropped for label {label:?}");
            assert_eq!(r.findings[0].severity, Severity::Warn);
            assert_eq!(r.findings[0].line, 7);
            assert_eq!(r.findings[0].title, "real issue");
        }
    }

    #[test]
    fn into_review_normalizes() {
        let raw = RawReview {
            summary: " s ".into(),
            findings: vec![RawFinding {
                path: "./src/a.rs".into(),
                line: 5,
                end_line: Some(3), // invalid: before start, dropped
                severity: "CRITICAL".into(),
                kind: Some("human_escalation".into()),
                repository_context: RawRepositoryContext::default(),
                machine_claim: None,
                confidence: 1.7,
                title: "".into(),
                body: "a body".into(),
                evidence: None,
            }],
        };
        let r = into_review(raw, "m", Usage::default());
        let f = &r.findings[0];
        assert_eq!(f.path, "src/a.rs");
        assert_eq!(f.severity, Severity::Error);
        assert_eq!(f.kind, Kind::HumanEscalation);
        assert_eq!(f.confidence, 1.0);
        assert_eq!(f.end_line, None);
        assert_eq!(f.title, "");
    }

    #[test]
    fn into_review_parses_content_policy_kind() {
        let raw = RawReview {
            summary: String::new(),
            findings: vec![RawFinding {
                path: "README.md".into(),
                line: 3,
                end_line: None,
                severity: "info".into(),
                kind: Some("contentPolicy".into()),
                repository_context: RawRepositoryContext::default(),
                machine_claim: None,
                confidence: 0.8,
                title: "Stale temporal residue".into(),
                body: "b".into(),
                evidence: None,
            }],
        };
        let r = into_review(raw, "m", Usage::default());
        assert_eq!(r.findings[0].kind, Kind::ContentPolicy);
    }

    #[test]
    fn into_review_preserves_typed_repository_context() {
        let raw = RawReview {
            summary: String::new(),
            findings: vec![RawFinding {
                path: "deploy/cluster.yaml".into(),
                line: 3,
                end_line: None,
                severity: "warn".into(),
                kind: Some("uncertainty".into()),
                repository_context: RawRepositoryContext {
                    claim: RawRepositoryClaimKind::Mismatch,
                    resources: vec!["CephCluster".into()],
                    values: vec![],
                    versions: vec!["19.2.5".into()],
                    paths: vec!["generated/cluster.yaml".into()],
                    identifiers: vec!["clusterVersion".into()],
                },
                machine_claim: None,
                confidence: 0.8,
                title: "Version counterparts disagree".into(),
                body: "The cluster version does not match its generated counterpart.".into(),
                evidence: None,
            }],
        };

        let review = into_review(raw, "m", Usage::default());
        let context = review.findings[0].repository_claim.as_ref().unwrap();
        assert_eq!(context.kind, crate::envelope::RepositoryClaimKind::Mismatch);
        assert_eq!(context.resources, ["CephCluster"]);
        assert_eq!(context.versions, ["19.2.5"]);
        assert_eq!(context.paths, ["generated/cluster.yaml"]);
        assert_eq!(context.identifiers, ["clusterVersion"]);
    }

    #[test]
    fn into_review_normalizes_presentation_markup_before_contract_validation() {
        let raw = RawReview {
            summary: String::new(),
            findings: vec![RawFinding {
                path: "src/a.rs".into(),
                line: 3,
                end_line: None,
                severity: "warn".into(),
                kind: Some("risk".into()),
                repository_context: RawRepositoryContext::default(),
                machine_claim: None,
                confidence: 0.8,
                title: "@octocat <img> **unsafe**".into(),
                body: format!(
                    "# Summary\n@octocat <details>hidden</details> ![pixel](https://bad.test/x)\n{}",
                    "line\n".repeat(30),
                ),
                evidence: None,
            }],
        };

        let review = into_review(raw, "m", Usage::default());
        let finding = &review.findings[0];
        assert_eq!(finding.title, "＠octocat &lt;img&gt; unsafe");
        assert!(finding.body.starts_with("\\# Summary\n"));
        assert!(finding.body.contains("＠octocat &lt;details&gt;"));
        assert!(finding.body.contains(r"\![pixel](https://bad.test/x)"));
        assert!(crate::envelope::validate_finding_publication(finding).is_err());
    }

    fn mk(model: &str, path: &str, line: u32, conf: f64) -> ModelReview {
        ModelReview {
            summary: format!("{model} summary"),
            findings: vec![Finding {
                path: path.into(),
                line,
                end_line: None,
                severity: Severity::Warn,
                kind: Kind::Risk,
                confidence: conf,
                generator_confidence: None,
                scorer_confidence: None,
                generator_kind: None,
                scorer_kind: None,
                scorer_reason: None,
                repository_claim: None,
                machine_claim: None,
                machine_claim_deferred: false,
                title: "t".into(),
                body: "b".into(),
                evidence: None,
                id: None,
            }],
            model_used: model.into(),
            usage: Usage {
                prompt_tokens: 10,
                completion_tokens: 5,
                ..Default::default()
            },
            model_usage: vec![],
            model_incidents: vec![],
            usage_accounting_complete: true,
        }
    }

    #[test]
    fn consensus_keeps_agreement_drops_solo() {
        let a = mk("a", "x.rs", 10, 0.6);
        let mut b = mk("b", "x.rs", 12, 0.9);
        b.findings.push(Finding {
            path: "solo.rs".into(),
            line: 1,
            end_line: None,
            severity: Severity::Error,
            kind: Kind::Risk,
            confidence: 0.99,
            generator_confidence: None,
            scorer_confidence: None,
            generator_kind: None,
            scorer_kind: None,
            scorer_reason: None,
            repository_claim: None,
            machine_claim: None,
            machine_claim_deferred: false,
            title: "solo".into(),
            body: "b".into(),
            evidence: None,
            id: None,
        });
        let merged = consensus_merge(vec![a, b]);
        assert_eq!(merged.findings.len(), 1);
        assert_eq!(merged.findings[0].confidence, 0.9);
        assert_eq!(merged.usage.prompt_tokens, 20);
        assert!(merged.model_used.starts_with("consensus("));
    }

    #[test]
    fn consensus_keeps_secondary_agreement_missed_by_primary() {
        // Models b and c agree on y.rs:30; the primary never saw it. Symmetric
        // agreement must keep it, anchored on b's wording.
        let a = mk("a", "x.rs", 10, 0.6);
        let b = mk("b", "y.rs", 30, 0.7);
        let c = mk("c", "y.rs", 33, 0.8);
        let merged = consensus_merge(vec![a, b, c]);
        assert_eq!(merged.findings.len(), 1);
        assert_eq!(merged.findings[0].path, "y.rs");
        assert_eq!(merged.findings[0].line, 30);
        assert_eq!(merged.findings[0].confidence, 0.8);
    }

    #[test]
    fn consensus_same_model_twice_is_not_agreement() {
        // Two nearby findings from one run must not corroborate each other.
        let a = mk("a", "x.rs", 10, 0.6);
        let mut b = mk("b", "y.rs", 30, 0.7);
        b.findings.push(Finding {
            path: "y.rs".into(),
            line: 32,
            end_line: None,
            severity: Severity::Warn,
            kind: Kind::Risk,
            confidence: 0.9,
            generator_confidence: None,
            scorer_confidence: None,
            generator_kind: None,
            scorer_kind: None,
            scorer_reason: None,
            repository_claim: None,
            machine_claim: None,
            machine_claim_deferred: false,
            title: "t2".into(),
            body: "b2".into(),
            evidence: None,
            id: None,
        });
        let merged = consensus_merge(vec![a, b]);
        assert!(merged.findings.is_empty());
    }

    #[test]
    fn hosted_consensus_rejects_every_degraded_subset() {
        assert!(consensus_is_incomplete(true, 1, 3));
        assert!(consensus_is_incomplete(true, 2, 3));
        assert!(!consensus_is_incomplete(true, 3, 3));
        assert!(!consensus_is_incomplete(false, 1, 3));
    }

    #[test]
    fn hosted_openrouter_request_denies_collection_and_requires_zdr() {
        let mut body = json!({"model": "provider/model"});
        apply_openrouter_privacy(&mut body, true);
        assert_eq!(body["provider"]["data_collection"], "deny");
        assert_eq!(body["provider"]["zdr"], true);
        assert_eq!(body["provider"]["allow_fallbacks"], true);

        let mut byok = json!({"model": "provider/model"});
        apply_openrouter_privacy(&mut byok, false);
        assert!(byok.get("provider").is_none());
    }

    #[test]
    fn canonical_openrouter_uses_role_defaults_and_scorer_strict_schema() {
        let client = LlmClient::build(
            &Config {
                api_base: "https://openrouter.ai:443/api/v1".into(),
                ..Config::default()
            },
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        let scorer = client.request_body(
            "provider/scorer",
            "system",
            "user",
            400,
            0.0,
            LlmPhase::Scorer { expected_len: 1 },
        );
        assert_eq!(
            scorer["reasoning"],
            json!({"effort": "low", "exclude": true})
        );
        assert!(scorer.get("temperature").is_none());
        assert_eq!(scorer["max_tokens"], 400);
        assert!(scorer.get("max_completion_tokens").is_none());
        assert!(scorer["reasoning"].get("enabled").is_none());
        assert_eq!(scorer["provider"]["require_parameters"], true);
        assert_eq!(scorer["response_format"]["type"], "json_schema");
        assert_eq!(scorer["response_format"]["json_schema"]["strict"], true);
        assert_eq!(
            scorer["response_format"]["json_schema"]["schema"]["additionalProperties"],
            false
        );
        let schema = &scorer["response_format"]["json_schema"]["schema"];
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["required"], json!(["scores"]));
        let scores = &schema["properties"]["scores"];
        assert_eq!(scores["minItems"], 1);
        assert_eq!(scores["maxItems"], 1);
        assert!(scores["items"]["properties"].get("index").is_none());
        assert_eq!(scores["items"]["additionalProperties"], false);
        assert_eq!(
            scores["items"]["required"],
            json!(["confidence", "kind", "reason"])
        );
        assert_eq!(scores["items"]["properties"]["reason"]["minLength"], 1);
        assert_eq!(
            scores["items"]["properties"]["reason"]["maxLength"],
            SCORER_REASON_SCHEMA_MAX_CHARS
        );
        assert_eq!(
            scores["items"]["properties"]["reason"]["pattern"],
            SCORER_REASON_JSON_PATTERN
        );
        let adjudication = client.request_body(
            "provider/scorer",
            "system",
            "user",
            8_000,
            0.0,
            LlmPhase::Adjudication,
        );
        assert!(adjudication.get("temperature").is_none());
        assert_eq!(adjudication["max_tokens"], 8_000);
        assert!(adjudication.get("max_completion_tokens").is_none());
        assert_eq!(adjudication["provider"]["require_parameters"], true);
        assert_eq!(
            adjudication["reasoning"],
            json!({"effort": "low", "exclude": true})
        );
        assert!(adjudication.get("response_format").is_none());

        let mut azure_client = client.clone();
        azure_client.request_decorations.pinned_upstream_provider = Some("Azure".into());
        let azure_scorer = azure_client.request_body(
            "provider/scorer",
            "system",
            "user",
            400,
            0.0,
            LlmPhase::Scorer { expected_len: 1 },
        );
        assert!(azure_scorer.get("max_tokens").is_none());
        assert_eq!(azure_scorer["max_completion_tokens"], 400);
        let azure_adjudication = azure_client.request_body(
            "provider/scorer",
            "system",
            "user",
            8_000,
            0.0,
            LlmPhase::Adjudication,
        );
        assert!(azure_adjudication.get("max_tokens").is_none());
        assert_eq!(azure_adjudication["max_completion_tokens"], 8_000);

        let mut openai_client = client.clone();
        openai_client.request_decorations.pinned_upstream_provider = Some("OpenAI".into());
        let openai_scorer = openai_client.request_body(
            "provider/scorer",
            "system",
            "user",
            400,
            0.0,
            LlmPhase::Scorer { expected_len: 1 },
        );
        assert_eq!(openai_scorer["max_tokens"], 400);
        assert!(openai_scorer.get("max_completion_tokens").is_none());
        assert!(openai_scorer.get("temperature").is_none());
        assert_eq!(openai_scorer["provider"]["require_parameters"], true);

        let openai_adjudication = openai_client.request_body(
            "provider/scorer",
            "system",
            "user",
            8_000,
            0.0,
            LlmPhase::Adjudication,
        );
        assert_eq!(openai_adjudication["max_tokens"], 8_000);
        assert!(openai_adjudication.get("max_completion_tokens").is_none());
        assert!(openai_adjudication.get("temperature").is_none());
        assert_eq!(openai_adjudication["provider"]["require_parameters"], true);
        assert_eq!(
            openai_adjudication["reasoning"],
            json!({"effort": "low", "exclude": true})
        );

        let multiple = client.request_body(
            "provider/scorer",
            "system",
            "user",
            400,
            0.0,
            LlmPhase::Scorer { expected_len: 7 },
        );
        let multiple_schema = &multiple["response_format"]["json_schema"]["schema"];
        let multiple_scores = &multiple_schema["properties"]["scores"];
        assert_eq!(multiple_scores["minItems"], 7);
        assert_eq!(multiple_scores["maxItems"], 7);
        assert!(
            multiple_scores["items"]["properties"]
                .get("index")
                .is_none()
        );

        let generator = client.request_body(
            "provider/generator",
            "system",
            "user",
            REVIEW_MAX_TOKENS,
            0.1,
            LlmPhase::Review,
        );
        assert_eq!(generator["reasoning"], json!({"effort": "low"}));
        assert!(generator.get("response_format").is_none());
        assert!(generator["provider"].get("require_parameters").is_none());

        let no_reasoning_client = LlmClient::build(
            &Config {
                scorer_reasoning_effort: ReasoningEffort::None,
                ..Config::default()
            },
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        let no_reasoning_scorer = no_reasoning_client.request_body(
            "provider/scorer",
            "system",
            "user",
            400,
            0.0,
            LlmPhase::Scorer { expected_len: 1 },
        );
        assert_eq!(no_reasoning_scorer["reasoning"], json!({"effort": "none"}));
    }

    #[test]
    fn resolve_request_does_not_inherit_the_scorer_response_schema() {
        let client = LlmClient::build(
            &Config::default(),
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        let resolution = client.request_body(
            "provider/generator",
            "resolution system",
            "resolution user",
            1_024,
            0.0,
            LlmPhase::Resolution,
        );
        assert_eq!(resolution["reasoning"], json!({"effort": "low"}));
        assert!(resolution.get("response_format").is_none());
        assert!(resolution["provider"].get("require_parameters").is_none());
    }

    #[test]
    fn hosted_openrouter_request_pins_the_admitted_price_ceiling() {
        let mut body = json!({"model": "provider/model"});
        apply_openrouter_privacy(&mut body, true);
        apply_openrouter_price_ceiling(
            &mut body,
            &ModelPriceBound {
                model: "provider/model".into(),
                input_micros_per_million_tokens: 435_000,
                output_micros_per_million_tokens: 870_000,
            },
        );
        assert_eq!(
            body["provider"],
            json!({
                "data_collection": "deny",
                "zdr": true,
                "allow_fallbacks": true,
                "max_price": { "prompt": 0.435, "completion": 0.87 },
            })
        );
    }

    #[test]
    fn pinned_routes_require_the_exact_returned_model_and_provider() {
        let valid = (
            Some("provider/model".to_string()),
            Some("Fireworks".to_string()),
        );
        validate_routed_response_identity(Some(&valid), "provider/model", "Fireworks").unwrap();

        let missing =
            validate_routed_response_identity(None, "provider/model", "Fireworks").unwrap_err();
        assert!(
            missing
                .downcast_ref::<AtomicAttributionIdentityFailure>()
                .is_some_and(|failure| matches!(
                    failure,
                    AtomicAttributionIdentityFailure::Missing
                ))
        );

        let wrong_provider = (
            Some("provider/model".to_string()),
            Some("AnotherProvider".to_string()),
        );
        let mismatch =
            validate_routed_response_identity(Some(&wrong_provider), "provider/model", "Fireworks")
                .unwrap_err();
        assert!(
            mismatch
                .downcast_ref::<AtomicAttributionIdentityFailure>()
                .is_some_and(|failure| {
                    matches!(failure, AtomicAttributionIdentityFailure::Mismatch)
                })
        );
        let partial_echo = (Some("provider/model".to_string()), None);
        let half_missing =
            validate_routed_response_identity(Some(&partial_echo), "provider/model", "Fireworks")
                .unwrap_err();
        assert!(
            half_missing
                .downcast_ref::<AtomicAttributionIdentityFailure>()
                .is_some_and(|failure| matches!(
                    failure,
                    AtomicAttributionIdentityFailure::Missing
                ))
        );

        let classified = classify_chat_error(mismatch);
        assert!(classified.downcast_ref::<ProviderError>().is_none());
        assert!(
            classified
                .downcast_ref::<AtomicAttributionIdentityFailure>()
                .is_some()
        );
    }

    fn pinned_route_client(server: &MockServer) -> LlmClient {
        let _lock = env_lock().lock().unwrap();
        let config = Config {
            api_base: server.uri(),
            api_format: ApiFormat::OpenaiCompatible,
            model: "provider/model".into(),
            scorer_enabled: false,
            uncertainty_resolution: false,
            concise_findings: false,
            ..Config::default()
        };
        let mut client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(2),
            None,
            None,
        )
        .unwrap();
        client.request_decorations.pinned_upstream_provider = Some("Fireworks".into());
        *client.http.lock().unwrap() = Some(reqwest::Client::new());
        client
    }

    #[tokio::test]
    async fn http_200_upstream_errors_share_retry_budget_and_account_every_attempt() {
        for (code, reported_usage, error_choice) in [
            (429, true, None),
            (503, false, None),
            (503, true, Some(0)),
            (503, false, Some(1)),
            (503, true, Some(2)),
        ] {
            let server = MockServer::start().await;
            let mut body = json!({"error": {"code": code, "message": "Unavailable"}});
            if reported_usage {
                body["usage"] =
                    json!({"prompt_tokens": 10, "completion_tokens": 2, "cost": 0.000003});
            } else {
                body["model"] = json!("provider/model");
                body["provider"] = json!("Fireworks");
                body["choices"] =
                    json!([{"finish_reason": "stop", "message": {"content": "partial"}}]);
            }
            if let Some(index) = error_choice {
                let error = body.as_object_mut().unwrap().remove("error").unwrap();
                body["model"] = json!("provider/model");
                body["provider"] = json!("Fireworks");
                let partial = json!({"finish_reason": "error", "message": {"content": "partial"}, "error": error});
                body["choices"] = if index == 0 {
                    json!([partial])
                } else if index == 2 {
                    json!([{"error": error}])
                } else {
                    json!([{"finish_reason": "stop", "message": {"content": "partial"}}, partial])
                };
            }
            Mock::given(method("POST"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("Retry-After", "0")
                        .set_body_json(body),
                )
                .up_to_n_times(3)
                .with_priority(1)
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "model": "provider/model", "provider": "Fireworks",
                    "choices": [{"finish_reason": "stop", "message": {"content": "complete"}}],
                    "usage": {"prompt_tokens": 12, "completion_tokens": 3, "cost": 0.000004}
                })))
                .with_priority(2)
                .mount(&server)
                .await;
            let mut client = pinned_route_client(&server);
            client.review_deadline = Some(Instant::now() + Duration::from_secs(20));
            let mut usage = Usage::default();
            let mut calls = Vec::new();
            let mut complete = true;
            let result = client
                .chat_inner(
                    "provider/model",
                    None,
                    "system",
                    "user",
                    &mut usage,
                    &mut calls,
                    &mut complete,
                    180,
                    0.0,
                    LlmPhase::Review,
                    LlmCallPhase::Initial,
                    Some(ReviewRequestRoute::Source),
                )
                .await;
            let success =
                result.expect("upstream errors use the HTTP retry path before identity validation");
            assert_eq!(success.content, "complete");
            assert_eq!(server.received_requests().await.unwrap().len(), 4);
            assert_eq!(
                calls.iter().map(|event| event.attempt).collect::<Vec<_>>(),
                vec![Some(1), Some(2), Some(3), Some(4)]
            );
            assert_eq!(usage.prompt_tokens, if reported_usage { 42 } else { 12 });
            assert_eq!(usage.completion_tokens, if reported_usage { 9 } else { 3 });
            assert_eq!(usage.cost_micros, Some(if reported_usage { 13 } else { 4 }));
            assert_eq!(
                usage.provider_cost.map(|cost| cost.to_string()),
                Some(
                    if reported_usage {
                        "0.000013"
                    } else {
                        "0.000004"
                    }
                    .to_string()
                )
            );
            if reported_usage {
                assert_eq!(
                    calls
                        .iter()
                        .map(|call| call.cost_provider_decimal.as_deref())
                        .collect::<Vec<_>>(),
                    vec![
                        Some("0.000003"),
                        Some("0.000003"),
                        Some("0.000003"),
                        Some("0.000004")
                    ]
                );
            }
            assert_eq!(complete, reported_usage);
            assert_eq!(client.admission.lock().unwrap().attempts, 4);
            assert_eq!(
                client.admission.lock().unwrap().reported_cost_micros,
                if reported_usage { 13 } else { 4 }
            );
            assert_eq!(
                client.admission.lock().unwrap().reported_token_spend,
                if reported_usage { 51 } else { 15 }
            );
        }
    }

    #[tokio::test]
    async fn http_200_upstream_terminal_errors_do_not_retry_missing_identity() {
        for code in [400, 401, 503] {
            let server = MockServer::start().await;
            let private_message =
                format!("private-{}", tempfile::tempdir().unwrap().path().display());
            Mock::given(method("POST"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("Retry-After", "60")
                        .set_body_json(json!({
                            "error": {"code": code, "message": private_message,
                                "metadata": {"provider_code": private_message}},
                            "usage": {"prompt_tokens": 10, "completion_tokens": 2, "cost": 0.000003}
                        })),
                )
                .mount(&server)
                .await;
            let mut client = pinned_route_client(&server);
            client.review_deadline = Some(Instant::now() + Duration::from_secs(5));
            let mut usage = Usage::default();
            let mut calls = Vec::new();
            let mut complete = true;
            let result = client
                .chat_inner(
                    "provider/model",
                    None,
                    "system",
                    "user",
                    &mut usage,
                    &mut calls,
                    &mut complete,
                    180,
                    0.0,
                    LlmPhase::Review,
                    LlmCallPhase::Initial,
                    None,
                )
                .await;
            let error = result.err().expect("error envelope cannot be accepted");
            assert_eq!(
                error
                    .downcast_ref::<ProviderHttpFailure>()
                    .map(|error| error.0.as_u16()),
                Some(code)
            );
            assert!(!format!("{error:#}").contains(&private_message));
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
            assert_eq!(calls.len(), 1);
            assert_eq!(
                (
                    usage.prompt_tokens,
                    usage.completion_tokens,
                    usage.cost_micros
                ),
                (10, 2, Some(3))
            );
            assert!(complete);
        }
    }

    #[tokio::test]
    async fn http_200_malformed_error_never_accepts_complete_looking_content() {
        for error in [
            json!({}),
            json!({"code": 200, "message": "Invalid"}),
            json!({"code": "429", "message": "Invalid"}),
            json!({"code": 503}),
            json!({"code": 700, "message": "Invalid"}),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "model": "provider/model", "provider": "Fireworks", "error": error,
                    "choices": [{"finish_reason": "stop", "message": {"content": "complete"}}]
                })))
                .mount(&server)
                .await;
            let client = pinned_route_client(&server);
            let mut usage = Usage::default();
            let mut calls = Vec::new();
            let mut complete = true;
            let result = client
                .chat_inner(
                    "provider/model",
                    None,
                    "system",
                    "user",
                    &mut usage,
                    &mut calls,
                    &mut complete,
                    180,
                    0.0,
                    LlmPhase::Review,
                    LlmCallPhase::Initial,
                    None,
                )
                .await;
            let error = result.err().expect("malformed error cannot be accepted");
            assert!(matches!(
                error.downcast_ref::<ModelContentFailure>(),
                Some(ModelContentFailure::Malformed)
            ));
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
            assert_eq!(calls.len(), 1);
            assert!(!complete);
        }
    }

    #[tokio::test]
    async fn pinned_route_null_error_preserves_identity_checks_and_matching_retry() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "error": null,
                "choices": [{"finish_reason": "stop", "message": {"content": "unattributed"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2}
            })))
            .up_to_n_times(1)
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "error": null,
                "model": "provider/model",
                "provider": "Fireworks",
                "choices": [{"finish_reason": "stop", "message": {"content": "attributed"}}],
                "usage": {"prompt_tokens": 12, "completion_tokens": 3}
            })))
            .with_priority(2)
            .expect(1)
            .mount(&server)
            .await;
        let client = pinned_route_client(&server);

        let mut usage = Usage::default();
        let mut call_usage = Vec::new();
        let mut usage_accounting_complete = true;
        let success = client
            .chat_inner(
                "provider/model",
                None,
                "system",
                "user",
                &mut usage,
                &mut call_usage,
                &mut usage_accounting_complete,
                180,
                0.0,
                LlmPhase::Review,
                LlmCallPhase::Initial,
                None,
            )
            .await
            .unwrap();

        assert_eq!(success.content, "attributed");
        assert_eq!(success.returned_model.as_deref(), Some("provider/model"));
        assert_eq!(success.provider.as_deref(), Some("Fireworks"));
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
        assert_eq!(
            call_usage
                .iter()
                .map(|event| (event.attempt, event.prompt_tokens, event.completion_tokens))
                .collect::<Vec<_>>(),
            vec![(Some(1), 10, 2), (Some(2), 12, 3)]
        );
        assert_eq!(usage.prompt_tokens, 22);
        assert_eq!(usage.completion_tokens, 5);
        assert!(usage_accounting_complete);
        assert_eq!(client.admission.lock().unwrap().attempts, 2);
        assert_eq!(client.admission.lock().unwrap().reported_token_spend, 27);
    }

    #[tokio::test]
    async fn budgeted_review_retries_source_and_synthesis_past_the_fixed_allowance() {
        for route in [ReviewRequestRoute::Source, ReviewRequestRoute::Synthesis] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/chat/completions"))
                .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "0"))
                .with_priority(1)
                .up_to_n_times(3)
                .expect(3)
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path("/chat/completions"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "choices": [{
                        "finish_reason": "stop",
                        "message": {"content": "{\"summary\":\"\",\"findings\":[]}"}
                    }],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 2}
                })))
                .with_priority(2)
                .expect(1)
                .mount(&server)
                .await;
            let config = Config {
                api_base: server.uri(),
                api_format: ApiFormat::OpenaiCompatible,
                model: "provider/model".into(),
                scorer_enabled: false,
                uncertainty_resolution: false,
                concise_findings: false,
                ..Config::default()
            };
            let deadline = Instant::now() + Duration::from_secs(20);
            let client = LlmClient::build(
                &config,
                "test-key".into(),
                Duration::from_secs(1),
                Some(deadline),
                Some(deadline),
            )
            .unwrap();
            *client.http.lock().unwrap() = Some(reqwest::Client::new());

            let result = client
                .review_validated_with_safe_output_limit(
                    &config,
                    "system",
                    "user",
                    REVIEW_MAX_TOKENS,
                    route,
                    |_| Ok(()),
                )
                .await
                .unwrap();
            assert!(result.findings.is_empty());
            assert_eq!(server.received_requests().await.unwrap().len(), 4);
            assert_eq!(
                result
                    .model_usage
                    .iter()
                    .map(|event| event.attempt)
                    .collect::<Vec<_>>(),
                vec![Some(1), Some(2), Some(3), Some(4)]
            );
        }
    }

    #[tokio::test]
    async fn unbudgeted_source_review_keeps_three_transient_attempts() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "0"))
            .expect(3)
            .mount(&server)
            .await;
        let config = Config {
            api_base: server.uri(),
            api_format: ApiFormat::OpenaiCompatible,
            model: "provider/model".into(),
            scorer_enabled: false,
            uncertainty_resolution: false,
            concise_findings: false,
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        *client.http.lock().unwrap() = Some(reqwest::Client::new());

        let error = client
            .review_validated_with_safe_output_limit(
                &config,
                "system",
                "user",
                REVIEW_MAX_TOKENS,
                ReviewRequestRoute::Source,
                |_| Ok(()),
            )
            .await
            .unwrap_err();
        assert!(!error.is_timeout());
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn a_persistently_missing_identity_echo_stays_terminal_after_the_transient_budget() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "choices": [{"finish_reason": "stop", "message": {"content": "unattributed"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2}
            })))
            .expect(u64::from(TRANSIENT_RETRIES) + 1)
            .mount(&server)
            .await;
        let client = pinned_route_client(&server);

        let mut usage = Usage::default();
        let mut call_usage = Vec::new();
        let mut usage_accounting_complete = true;
        let error = match client
            .chat_inner(
                "provider/model",
                None,
                "system",
                "user",
                &mut usage,
                &mut call_usage,
                &mut usage_accounting_complete,
                180,
                0.0,
                LlmPhase::Review,
                LlmCallPhase::Initial,
                None,
            )
            .await
        {
            Ok(_) => panic!("a response without an identity echo was accepted"),
            Err(error) => error,
        };

        assert!(
            error
                .downcast_ref::<AtomicAttributionIdentityFailure>()
                .is_some_and(|failure| matches!(
                    failure,
                    AtomicAttributionIdentityFailure::Missing
                ))
        );
        let attempts = TRANSIENT_RETRIES as usize + 1;
        assert_eq!(server.received_requests().await.unwrap().len(), attempts);
        assert_eq!(call_usage.len(), attempts);
        assert!(usage_accounting_complete);
        assert_eq!(client.admission.lock().unwrap().attempts, attempts);
    }

    #[cfg(feature = "qualification-candidate")]
    #[tokio::test]
    async fn exhausted_identity_echo_retries_keep_the_terminal_attribution_diagnostic() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "choices": [{
                    "finish_reason": "stop",
                    "message": {"content": "{\"sameDefect\":true,\"reason\":\"same defect\"}"}
                }],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2}
            })))
            .expect(u64::from(TRANSIENT_RETRIES) + 1)
            .mount(&server)
            .await;
        let client = pinned_route_client(&server);

        let error = client
            .attribute_same_defect(
                "provider/model",
                "Fireworks",
                "system",
                "user",
                Duration::from_secs(60),
            )
            .await
            .unwrap_err();

        let diagnostic = error.atomic_attribution_terminal_diagnostic();
        assert!(matches!(
            diagnostic.category,
            crate::attribution::AttributionTerminalCategory::ResponseIdentityMissing
        ));
        assert_eq!(diagnostic.identity_present, Some(false));
        assert_eq!(diagnostic.identity_matched, None);
        assert_eq!(
            diagnostic.provider_attempt_count,
            Some(TRANSIENT_RETRIES as usize + 1)
        );
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            TRANSIENT_RETRIES as usize + 1
        );
    }

    #[test]
    fn benchmark_screening_enforces_the_exact_provisional_provider_contract() {
        const CHILD_ENV: &str = "POSTIL_TEST_BENCHMARK_SCREENING_CHILD";
        if std::env::var_os(CHILD_ENV).is_none() {
            for (route, profile) in [
                ("azure/eu", include_str!("../provisional-models-eu.json")),
                ("azure/us", include_str!("../provisional-models-us.json")),
            ] {
                let directory = tempfile::tempdir().unwrap();
                let profile_path = directory.path().join("screen-profile.json");
                std::fs::write(&profile_path, profile).unwrap();
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "llm::tests::benchmark_screening_enforces_the_exact_provisional_provider_contract",
                    "--nocapture",
                ])
                .env(CHILD_ENV, route)
                .env("POSTIL_BENCH_SCREEN_PROFILE", &profile_path)
                .env("POSTIL_BENCH_REQUIRE_HOSTED_PROVIDER_PRIVACY", "1")
                .env_remove("POSTIL_HOSTED_MODE")
                .env_remove("POSTIL_QUALIFICATION_CANDIDATE_PROFILE")
                .output()
                .unwrap();
                assert!(
                    output.status.success(),
                    "isolated screening test failed\nstdout:\n{}\nstderr:\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr),
                );
            }
            return;
        }

        let config = Config {
            model: "openai/gpt-6-luna".into(),
            cascade: Vec::new(),
            consensus: 1,
            scorer_enabled: true,
            scorer: "openai/gpt-6-luna".into(),
            scorer_fallback: String::new(),
            api_base: "https://openrouter.ai:443/api/v1".into(),
            api_format: ApiFormat::OpenaiCompatible,
            ..Config::default()
        };
        config.require_model().unwrap();
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        let body = client.request_body(
            "openai/gpt-6-luna",
            "system",
            "user",
            100,
            0.0,
            LlmPhase::Review,
        );
        assert_eq!(
            body["provider"]["order"],
            json!([std::env::var(CHILD_ENV).unwrap()])
        );
        assert_eq!(body["provider"]["allow_fallbacks"], false);
        assert_eq!(body["provider"]["data_collection"], "deny");
        assert_eq!(body["provider"]["zdr"], true);
        assert_eq!(
            body["provider"]["max_price"],
            json!({ "prompt": 0.22, "completion": 1.32 })
        );

        let drifted = Config {
            model: "another/model".into(),
            ..config
        };
        let error = LlmClient::build(
            &drifted,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .err()
        .expect("profile drift must fail");
        assert!(error.to_string().contains("does not exactly match"));
    }

    #[cfg(feature = "qualification-candidate")]
    #[test]
    fn qualification_route_is_pinned_for_generator_scorer_repair_and_attribution_requests() {
        let mut client = LlmClient::build(
            &Config::default(),
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        client.request_decorations.pinned_upstream_provider = Some("PinnedProvider".into());
        client.request_decorations.pinned_upstream_provider_route = Some("pinned/route".into());
        client.request_decorations.hosted_price_bounds = Some(Arc::new(HashMap::from([(
            "provider/model".into(),
            ModelPriceBound {
                model: "provider/model".into(),
                input_micros_per_million_tokens: 435_000,
                output_micros_per_million_tokens: 870_000,
            },
        )])));
        for phase in [
            LlmPhase::Review,
            LlmPhase::Scorer { expected_len: 1 },
            LlmPhase::Attribution,
        ] {
            let body = client.request_body_with_provider(
                "provider/model",
                "system",
                "user",
                180,
                0.0,
                phase,
                matches!(phase, LlmPhase::Attribution).then_some("PinnedProvider"),
            );
            assert_eq!(body["provider"]["order"], json!(["pinned/route"]));
            assert_eq!(body["provider"]["allow_fallbacks"], false);
            assert_eq!(
                body["provider"]["max_price"],
                json!({ "prompt": 0.435, "completion": 0.87 })
            );
        }
    }

    #[test]
    fn byok_openai_and_direct_anthropic_requests_send_role_reasoning_without_hosted_routing() {
        let _lock = env_lock().lock().unwrap();
        let _env = EnvRestore::capture(&["POSTIL_HOSTED_MODE"]);
        EnvRestore::remove("POSTIL_HOSTED_MODE");

        let openai = LlmClient::build(
            &Config {
                model: "provider/model".into(),
                api_base: "https://models.example.test/v1".into(),
                ..Config::default()
            },
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        let openai_body = openai.request_body(
            "provider/model",
            "system",
            "user",
            100,
            0.0,
            LlmPhase::Scorer { expected_len: 1 },
        );
        assert!(openai_body.get("provider").is_none());
        assert_eq!(openai_body["reasoning"], json!({"effort": "low"}));
        assert!(openai_body.get("response_format").is_none());

        let anthropic = LlmClient::build(
            &Config {
                model: "provider/model".into(),
                api_format: ApiFormat::Anthropic,
                api_base: "https://api.anthropic.com/v1".into(),
                ..Config::default()
            },
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        let anthropic_body = anthropic.request_body(
            "provider/model",
            "system",
            "user",
            100,
            0.0,
            LlmPhase::Scorer { expected_len: 1 },
        );
        assert!(anthropic_body.get("provider").is_none());
        assert!(anthropic_body.get("thinking").is_none());
        assert_eq!(anthropic_body["output_config"], json!({"effort": "low"}));
        assert!(anthropic_body.get("temperature").is_none());
        assert!(anthropic_body.get("response_format").is_none());
        assert_eq!(anthropic_body["system"], "system");
    }

    #[test]
    fn every_openrouter_phase_uses_its_role_specific_effort() {
        let client = LlmClient::build(
            &Config {
                reasoning_effort: ReasoningEffort::Xhigh,
                scorer_reasoning_effort: ReasoningEffort::Medium,
                ..Config::default()
            },
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();

        for phase in [
            LlmPhase::Planner,
            LlmPhase::Review,
            LlmPhase::Resolution,
            LlmPhase::Brevity,
            LlmPhase::Total,
        ] {
            let body = client.request_body("provider/model", "system", "user", 100, 0.0, phase);
            assert_eq!(body["reasoning"], json!({"effort": "xhigh"}));
        }
        for phase in [
            LlmPhase::Scorer { expected_len: 1 },
            LlmPhase::Adjudication,
            LlmPhase::Attribution,
        ] {
            let body = client.request_body("provider/model", "system", "user", 100, 0.0, phase);
            assert_eq!(body["reasoning"]["effort"], "medium");
        }
    }

    #[test]
    fn native_anthropic_maps_supported_efforts_and_rejects_minimal() {
        let client = LlmClient::build(
            &Config {
                api_format: ApiFormat::Anthropic,
                api_base: "https://api.anthropic.com/v1".into(),
                reasoning_effort: ReasoningEffort::High,
                scorer_reasoning_effort: ReasoningEffort::None,
                ..Config::default()
            },
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        let reviewer = client.request_body(
            "provider/model",
            "system",
            "user",
            100,
            0.0,
            LlmPhase::Review,
        );
        assert_eq!(reviewer["output_config"], json!({"effort": "high"}));
        assert!(reviewer.get("thinking").is_none());
        assert!(reviewer.get("temperature").is_none());
        let reviewer_with_default_temperature = client.request_body(
            "provider/model",
            "system",
            "user",
            100,
            1.0,
            LlmPhase::Review,
        );
        assert_eq!(reviewer_with_default_temperature["temperature"], 1.0);
        assert_eq!(
            reviewer_with_default_temperature["output_config"],
            json!({"effort": "high"})
        );
        let scorer = client.request_body(
            "provider/model",
            "system",
            "user",
            100,
            0.0,
            LlmPhase::Scorer { expected_len: 1 },
        );
        assert_eq!(scorer["thinking"], json!({"type": "disabled"}));
        assert!(scorer.get("output_config").is_none());
        assert_eq!(scorer["temperature"], 0.0);

        let error = LlmClient::build(
            &Config {
                api_format: ApiFormat::Anthropic,
                api_base: "https://api.anthropic.com/v1".into(),
                reasoning_effort: ReasoningEffort::Minimal,
                ..Config::default()
            },
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .err()
        .expect("unsupported effort must fail before a request is built");
        assert!(error.to_string().contains("reasoningEffort minimal"));
        assert!(error.to_string().contains("max|xhigh|high|medium|low|none"));
    }

    #[test]
    fn hosted_projected_and_reported_costs_cannot_cross_the_service_reservation() {
        let config = Config {
            model: "provider/model".into(),
            ..Config::default()
        };
        let mut client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        client.request_decorations.hosted_price_bounds = Some(Arc::new(HashMap::from([(
            "provider/model".into(),
            ModelPriceBound {
                model: "provider/model".into(),
                input_micros_per_million_tokens: 1,
                output_micros_per_million_tokens: 100_000_000,
            },
        )])));
        let body = json!({"model": "provider/model", "max_tokens": 6_000});
        client.reserve_provider_attempt(&body).unwrap();
        let error = client.reserve_provider_attempt(&body).unwrap_err();
        assert!(error.to_string().contains("hosted operation cap"));
        assert_eq!(
            client
                .admission
                .lock()
                .unwrap()
                .projected_cost_exposure_micros,
            600_001
        );

        let error = client
            .record_reported_usage(Usage {
                provider_cost: ProviderCost::parse("1.000001"),
                ..Usage::default()
            })
            .unwrap_err();
        assert!(error.to_string().contains("1000000 micro-dollar hard cap"));
    }

    #[test]
    fn projected_price_uses_bytes_as_a_conservative_input_token_bound() {
        let projected = projected_request_cost_micros(
            1_000_001,
            8_000,
            &ModelPriceBound {
                model: "provider/model".into(),
                input_micros_per_million_tokens: 100_000,
                output_micros_per_million_tokens: 1_000_000,
            },
        )
        .unwrap();
        assert_eq!(projected, 108_001);
    }

    #[cfg(feature = "qualification-candidate")]
    #[test]
    fn atomic_attribution_provider_request_bound_is_exact() {
        let empty = json!({"payload": ""});
        let overhead = serde_json::to_vec(&empty).unwrap().len();
        let accepted = json!({
            "payload": "x".repeat(crate::attribution::MAX_PROVIDER_REQUEST_BYTES - overhead),
        });
        assert_eq!(
            serde_json::to_vec(&accepted).unwrap().len(),
            crate::attribution::MAX_PROVIDER_REQUEST_BYTES,
        );
        LlmClient::ensure_atomic_attribution_request_size(&accepted).unwrap();

        let rejected = json!({
            "payload": "x".repeat(crate::attribution::MAX_PROVIDER_REQUEST_BYTES - overhead + 1),
        });
        let error = LlmClient::ensure_atomic_attribution_request_size(&rejected).unwrap_err();
        assert!(
            error
                .downcast_ref::<AtomicAttributionRequestTooLarge>()
                .is_some()
        );
    }

    fn provider_request_with_exact_serialized_size(target: usize) -> serde_json::Value {
        let empty = json!({
            "model": "provider/model",
            "max_tokens": 1,
            "payload": ""
        });
        let overhead = serde_json::to_vec(&empty).unwrap().len();
        assert!(target >= overhead);
        let remaining = target - overhead;
        let quote_count = remaining / 2;
        let plain_count = remaining % 2;
        let mut payload = "\"".repeat(quote_count);
        payload.push_str(&"x".repeat(plain_count));
        let body = json!({
            "model": "provider/model",
            "max_tokens": 1,
            "payload": payload
        });
        assert_eq!(serde_json::to_vec(&body).unwrap().len(), target);
        body
    }

    #[test]
    fn provider_request_bound_counts_exact_json_escaping_at_n_and_n_plus_one() {
        let accepted = provider_request_with_exact_serialized_size(MAX_PROVIDER_REQUEST_BYTES);
        assert_eq!(
            serialized_provider_request_bytes(&accepted, "test request").unwrap(),
            MAX_PROVIDER_REQUEST_BYTES
        );

        let rejected = provider_request_with_exact_serialized_size(MAX_PROVIDER_REQUEST_BYTES + 1);
        let error = serialized_provider_request_bytes(&rejected, "test request").unwrap_err();
        assert!(error.to_string().contains("per-request cap"));
        assert!(
            error
                .to_string()
                .contains(&(MAX_PROVIDER_REQUEST_BYTES + 1).to_string())
        );
    }

    #[test]
    fn response_usage_preserves_exact_cost_without_success_choices() {
        let body = r#"{"choices":[{"error":{"code":503,"message":"Unavailable"}}],"usage":{"prompt_tokens":10,"completion_tokens":2,"cost":0.123456789012345678}}"#;
        let usage = safe_response_summary(body, ApiFormat::OpenaiCompatible, false)
            .usage
            .unwrap();
        assert_eq!((usage.prompt_tokens, usage.completion_tokens), (10, 2));
        assert_eq!(
            usage.provider_cost.unwrap().to_string(),
            "0.123456789012345678"
        );
        assert_eq!(usage.cost_micros, Some(123_457));
    }

    #[test]
    fn http_200_error_classification_rejects_conflicting_and_malformed_choice_errors() {
        let clean =
            json!({"finish_reason": "stop", "message": {"content": "complete"}, "error": null});
        let failure = json!({"finish_reason": "error", "message": {"content": "partial"},
            "error": {"code": 503, "message": "Unavailable"}});
        let clean_body = json!({"error": null, "choices": [clean.clone()]});
        assert_eq!(
            openai_response_error_status(&clean_body.to_string()).unwrap(),
            None
        );
        let same_errors = json!({"error": {"code": 503, "message": "Unavailable"},
            "choices": [failure.clone(), failure.clone()]});
        assert_eq!(
            openai_response_error_status(&same_errors.to_string()).unwrap(),
            Some(reqwest::StatusCode::SERVICE_UNAVAILABLE)
        );
        for body in [
            json!({"error": {"code": 401, "message": "Denied"}, "choices": [failure.clone()]}),
            json!({"choices": [failure, {"error": {"code": 429, "message": "Limited"}}]}),
            json!({"choices": [clean.clone(), {"error": {"code": 503}}]}),
            json!({"error": null, "choices": [clean.clone(), {"error": "invalid"}]}),
        ] {
            let error = openai_response_error_status(&body.to_string()).unwrap_err();
            assert!(matches!(
                error.downcast_ref::<ModelContentFailure>(),
                Some(ModelContentFailure::Malformed)
            ));
        }
        let bare_failure = json!({"error": null, "choices": [clean,
            {"finish_reason": "error", "message": {"content": "partial"}, "error": null}]});
        let error = openai_response_error_status(&bare_failure.to_string()).unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<ModelContentFailure>()
                .unwrap()
                .nonterminal_reason(),
            Some("error")
        );
        assert!(error.downcast_ref::<ProviderHttpFailure>().is_none());
    }

    #[test]
    fn openai_nonterminal_finish_reason_rejects_complete_looking_partial_content() {
        let config = Config {
            api_base: "http://127.0.0.1:1".into(),
            api_format: ApiFormat::OpenaiCompatible,
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        for (body, expected) in [
            (
                r#"{"choices":[{"finish_reason":"length","message":{"content":"{\"summary\":\"\",\"findings\":[]}"}}]}"#,
                "length",
            ),
            (
                r#"{"choices":[{"message":{"content":"{\"summary\":\"\",\"findings\":[]}"}}]}"#,
                "missing finish_reason",
            ),
        ] {
            let error = client
                .parse_response(body, &mut Usage::default())
                .unwrap_err();
            let partial = error.downcast_ref::<ModelContentFailure>().unwrap();
            assert_eq!(partial.nonterminal_reason(), Some(expected));
        }
    }

    #[test]
    fn anthropic_max_tokens_stop_reason_rejects_complete_looking_partial_content() {
        let config = Config {
            api_base: "http://127.0.0.1:1".into(),
            api_format: ApiFormat::Anthropic,
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        for (body, expected) in [
            (
                r#"{"stop_reason":"max_tokens","content":[{"type":"text","text":"{\"summary\":\"\",\"findings\":[]}"}]}"#,
                "max_tokens",
            ),
            (
                r#"{"content":[{"type":"text","text":"{\"summary\":\"\",\"findings\":[]}"}]}"#,
                "missing stop_reason",
            ),
        ] {
            let error = client
                .parse_response(body, &mut Usage::default())
                .unwrap_err();
            let partial = error.downcast_ref::<ModelContentFailure>().unwrap();
            assert_eq!(partial.nonterminal_reason(), Some(expected));
        }
    }

    #[tokio::test]
    async fn oversized_provider_request_is_rejected_before_network_contact() {
        let server = MockServer::start().await;
        let config = Config {
            api_base: server.uri(),
            model: "provider/model".into(),
            ..Config::default()
        };
        let client = LlmClient::build(
            &config,
            "test-key".into(),
            Duration::from_secs(1),
            None,
            None,
        )
        .unwrap();
        let oversized = provider_request_with_exact_serialized_size(MAX_PROVIDER_REQUEST_BYTES + 1);
        let error = match client.request_once(&oversized).await {
            Ok(_) => panic!("oversized request reached the provider transport"),
            Err(error) => error,
        };
        assert!(server.received_requests().await.unwrap().is_empty());
        assert_eq!(client.admission.lock().unwrap().attempts, 0);
        let expected = format!(
            "model provider request needs {} serialized bytes, exceeding the {MAX_PROVIDER_REQUEST_BYTES} byte per-request cap",
            MAX_PROVIDER_REQUEST_BYTES + 1
        );
        assert_eq!(error.root_cause().to_string(), expected);
        assert!(error.downcast_ref::<ProviderAdmissionFailure>().is_some());
        let error = ModelError::new(classify_chat_error(error), Usage::default(), true);
        assert!(
            error
                .error
                .downcast_ref::<ProviderAdmissionFailure>()
                .is_some()
        );
        assert!(!error.is_provider());
        assert!(!error.is_timeout());
        assert!(!error.is_deadline_exceeded());
        assert!(format!("{error:#}").contains(&expected));
    }

    #[test]
    fn scorer_budget_matches_the_qualified_finding_bound() {
        assert_eq!(scorer_max_tokens(0), Some(256));
        assert_eq!(scorer_max_tokens(1), Some(400));
        assert_eq!(scorer_max_tokens(20), Some(3_136));
        assert_eq!(scorer_max_tokens(21), None);
        assert_eq!(scorer_max_tokens(usize::MAX), None);
    }
}
