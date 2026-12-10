# Configuration

With an explicit provider API key (BYOK) or a stored login for a custom endpoint, Postil resolves model settings in this order:

1. Command-line flags
2. Environment variables
3. `.postil.yaml`, `.postil.yml`, or `.postil.json`
4. Stored login routing for a custom endpoint
5. Built-in defaults

With a stored `postil login` credential for `https://postil.dev/api/inference/v1`, the hosted service controls model, reasoning effort, and provider settings. Local model configuration, environment overrides, and model or effort flags are ignored with a warning. An explicit provider API key takes precedence over a stored login and enables local model settings. Custom login endpoints preserve local overrides and renewable login authentication.

Translated `.coderabbit.yaml` settings can supply review policy but do not select a model.

Unknown keys fail validation so a misspelling cannot silently weaken a review.

## Repository policy

```yaml
ignore:
  - "**/dist/**"
severityThreshold: info       # info, warn, or error
minConfidence: 0.6
maxFindings: 20              # 1..20; bounds scorer and publication work
reviewer:
  tone: "direct, specific, no praise, no filler"
  focus: [security, concurrency]
review:
  onClean: skip
  findingPresentation: reviewComments # reviewComments or checkAnnotations (GitHub only)
  uncertaintyResolution: true # resolve uncertainty findings from referenced repository files
  conciseFindings: true       # compress over-long finding bodies before rendering
gate:
  failOn: error               # info, warn, error, or never
  onError: block              # block or advisory for provider outages
contentPolicy:
  enabled: true
model:
  name: provider/qualified-model
  reasoningEffort: low           # max, xhigh, high, medium, low, minimal, or none
  cascade: []                    # qualified fallbacks only
  # scorer: provider/qualified-scorer
  scorerReasoningEffort: low
  consensus: 1
```

Place organization-specific merge rules in `.postil/guardrails.md`. Place additions to the built-in prose policy in `.postil/content-policy.md`. Repository policy extends the built-in content policy unless `contentPolicy.enabled` is false.

Ignore patterns remove matching paths before grounding, batching, and large-review coverage planning. A rename is removed only when both its old and new paths match. Generated-looking source remains reviewable unless an ignore pattern matches it.

## Environment

| Variable | Purpose |
| --- | --- |
| `POSTIL_API_KEY`, `OPENROUTER_API_KEY`, `MODEL_API_KEY`, `LLM_API_KEY` | Model provider credential, checked in that order |
| `POSTIL_LOGIN_SERVER` | Postil web app used to issue a new login; defaults to `https://postil.dev`. Refresh and logout use the stored issuing server and reject a conflicting explicit value. |
| `POSTIL_API_BASE` | Model endpoint selected by the operator. A value that differs from a stored login's endpoint requires an explicit API key. |
| `POSTIL_API_FORMAT` | `openai-compatible` or `anthropic` |
| `POSTIL_ENDPOINT_AUTH_HEADER`, `POSTIL_ENDPOINT_AUTH_VALUE` | Additional private-gateway authentication |
| `POSTIL_ALLOW_PRIVATE_API_BASE` | Explicitly permit a local or private-network endpoint |
| `POSTIL_ALLOW_CONFIG_API_BASE` | Honor a repository-controlled `model.apiBase` |
| `POSTIL_IGNORE_REPOSITORY_MODEL_CONFIG` | Keep trusted local/hosted model selection independent of repository model fields |
| `REVIEW_MODEL` | Primary model override |
| `REVIEW_REASONING_EFFORT` | Reviewer reasoning effort: `max`, `xhigh`, `high`, `medium`, `low`, `minimal`, or `none` |
| `REVIEW_MODEL_CASCADE` | Comma-separated fallback models |
| `REVIEW_MODEL_CONSENSUS` | Number of models from the generator chain to run concurrently; agreeing findings are retained |
| `REVIEW_SCORER_MODEL` | Scorer model override |
| `REVIEW_SCORER_REASONING_EFFORT` | Scorer and adjudication reasoning effort: `max`, `xhigh`, `high`, `medium`, `low`, `minimal`, or `none` |
| `REVIEW_SCORER_MODEL_CASCADE` | One scorer fallback model |
| `POSTIL_UNCERTAINTY_RESOLUTION` | Override uncertainty resolution with `true`/`false` or `1`/`0` |
| `POSTIL_CONCISE_FINDINGS` | Override concise findings with `true`/`false` or `1`/`0` |
| `POSTIL_NO_PROGRESS` | Disable animated progress and retain concise human milestones when set |
| `POSTIL_LLM_REQUEST_TIMEOUT_SECS` | Per-attempt model request timeout; defaults to 480 seconds |
| `POSTIL_LLM_TOTAL_TIMEOUT_SECS` | Optional total local-review model deadline |
| `POSTIL_DETAILS_URL` | HTTP(S) details link for forge check runs |

Forge credentials and base URLs are listed in [Code forges](forges.md). Provider-specific behavior is in [Model providers](model-providers.md).

## Login

```sh
postil login
postil logout
```

`postil login` authenticates against the configured login server over a device-authorization flow (open the printed URL, enter the code) and stores a renewable credential at `${XDG_CONFIG_HOME:-~/.config}/postil/credentials.json`, mode `0600` in a `0700` directory. An ambiguous polling failure retries the same device code so the service can recover the already-issued pair during its 60-second recovery window. The credential records its canonical issuing server. Refresh and logout use that stored issuer; a conflicting explicit `POSTIL_LOGIN_SERVER` fails before any login credential is sent. Issuer-free credentials from older CLI versions infer `https://postil.dev` only when their normalized `apiBase` is the canonical Postil inference endpoint. An issuer-free credential for any custom endpoint requires `postil login` again before refresh or logout.

The stored credential is a fallback used only when none of `POSTIL_API_KEY`, `OPENROUTER_API_KEY`, `MODEL_API_KEY`, or `LLM_API_KEY` is set. Postil rotates it before access expiry and persists the replacement; explicit API keys never trigger a refresh. Its `apiBase` is the only endpoint that may receive its bearer. A different `POSTIL_API_BASE` fails before network access unless an explicit API key is set. Its stored model is a request hint; review output records the model returned by the service when available. A legacy access-only login, an expired refresh inactivity window, or a rejected refresh instructs the user to run `postil login` again. A valid `Retry-After` value on a temporary refresh rate limit is reported in seconds. Missing or malformed values use a generic retry message, and all temporary refresh failures retain the credential.

`postil logout` removes the active local credential only after remote revocation succeeds. A failed revocation retains its sole retry handle and asks the user to run `postil logout` again. A new login stages the newly issued family and any overwritten family in a private pending-revocation queue before replacing the active credential. A local replacement failure therefore retains the new remote family's revocation handle. Pending retries never block normal review work and never follow `POSTIL_LOGIN_SERVER` overrides.

## Inspect and initialize

```sh
postil init
postil config
postil doctor
```

`postil config` prints the resolved non-secret configuration and separate provenance for the model, reviewer reasoning effort, and scorer reasoning effort. `postil doctor` validates endpoint reachability, credential acceptance, and repository setup without printing credential values. Both commands identify renewable logins, access expiry, refresh inactivity expiry, and legacy access-only logins.

With BYOK or a custom login endpoint, use `--reasoning-effort` and `--scorer-reasoning-effort` for one review. These flags override the matching environment variables, which override `model.reasoningEffort` and `model.scorerReasoningEffort`. The built-in reviewer and scorer defaults are both `low`. Every request carries the resolved value, including retries and repair calls. Stored-login reviews at the canonical Postil gateway use the hosted service's reasoning policy.
