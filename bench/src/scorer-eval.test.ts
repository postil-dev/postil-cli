import { describe, expect, test } from "bun:test";
import { runLive, decodeAdjudicationCapture, type LiveReport } from "./live";
import { cohortSlotPaths, createCohortManifest, readCohortReceipt, reportSemanticSha256, sha256 } from "./cohort";
import { reserveCohortSlot, executeReservedCohortSlot } from "./cohort-run";
import { assertAdjudicationCapture, type LiveReportForComparison } from "./compare-baseline";
import { mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { execFile as execFileCallback } from "node:child_process";
import { createHash } from "node:crypto";
import { promisify } from "node:util";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { cases as fixtureInputs } from "../fixtures/cases";
import {
  benchmarkCase,
  displayPlannerPath,
  envelopeV1,
  parseUnifiedDiffFiles,
} from "./harness";
import {
  ADJUDICATION_OUTPUT_PREFIX,
  adjudicationOutput,
  assertScorerDiagnosticCustody,
  runScorerDiagnostic,
  canonicalProviderCost,
  FALSE_FINDING_CASES,
  GENERATOR_MODEL,
  SCORER_CASE_EXEC_TIMEOUT_MS,
  SCORER_CASE_HARNESS_ALLOWANCE_MS,
  SCORER_MAX_CASE_MS,
  SCORER_PROXY_UPSTREAM_TIMEOUT_MS,
  SCORER_REASON_SCHEMA_PATTERN,
  SCORER_DIAGNOSTIC_RESPONSE_LIMIT,
  TRUE_FINDING_CASES,
  aggregate,
  assertCleanScorerEvaluatorStatus,
  assertScorerEvaluatorFileMatches,
  assertQualificationPreflight,
  falseFinding,
  falseFindingFromSourceRequest,
  firstAddedLineForPath,
  finalizeScorerEvalReport,
  formatReport,
  generatorRequestMismatchCodes,
  isAdmissionFatalStructuralResult,
  isValidReason,
  isolatedEnv,
  loadEmbeddedScorerDefaults,
  parseModels,
  parseRepeatCount,
  percentile,
  plannerBatchIdForPath,
  qualificationExitCode,
  projectedQualificationSpendUsd,
  runBoundedChild,
  runScorerEvalCase,
  runScorerEvalMatrix,
  reviewCoverageFailure,
  safeSegment,
  scorerCasePasses,
  scorerCaseDiagnostics,
  scorerResponseMetadata,
  scorerCostProviderDecimal,
  scorerEvalRootDir,
  scorerEvaluatorDigest,
  providerCostDecimalFromResponse,
  scorerCheckpointPath,
  strictRequestMismatchCodes,
  scorerProxyRequestPhase,
  selectEvalCases,
  startScorerProxy,
  scorerStructuralFailureReason,
  scorerQualificationModels,
  scorerQualificationRequiredParameters,
  trueFinding,
  writeScorerEvalCheckpoint,
  writeScorerEvalSetupFailureArtifact,
  type ScorerEvalCase,
  type ScorerEvalReport,
  type ScorerProxyExpectedContract,
} from "./scorer-eval";

const fixtures = fixtureInputs.map((input) => benchmarkCase.parse(input));
const BOUNDED_SCORER_TARGET_PATH = 'src/ui/copy"quoted.ts';
const TEST_SCORER_MODEL = "z-ai/glm-5.2";

function scorerReportContract(): Pick<
  ScorerEvalReport,
  "evaluatorSha256" | "providerContractSha256" | "providerContract"
> {
  return {
    evaluatorSha256: "c".repeat(64),
    providerContractSha256: "d".repeat(64),
    providerContract: {
      version: 1,
      benchmarkProviderIdentity: "openrouter:managed-routing",
      upstreamProviderIdentity: "test-provider",
      upstreamProviderRoute: "test-provider/route",
      dataCollection: "deny",
      zeroDataRetention: true,
      allowFallbacks: false,
      generatorRequireParameters: false,
      scorerRequireParameters: true,
      maxPricePinned: true,
      maxPriceUnits: "USD per million tokens",
      modelPriceBounds: [],
    },
  };
}

function postilBinaryPath(): string {
  const cargoTarget = process.env.CARGO_TARGET_DIR;
  return resolve(
    process.env.POSTIL_BIN ??
      (cargoTarget === undefined
        ? resolve(import.meta.dir, "..", "..", "target", "release", "postil")
        : resolve(cargoTarget, "release", "postil")),
  );
}

function fixture(id: string) {
  const c = fixtures.find((candidate) => candidate.id === id);
  if (!c) throw new Error(`missing fixture ${id}`);
  return c;
}

function boundedScorerFixture() {
  const ordinaryFile = (ordinal: number) => {
    const path = `src/ordinary/segment-${ordinal}.ts`;
    const lines = Array.from(
      { length: 100 },
      (_, line) => ordinal === 0 && line === 0
        ? "+export const displayHeadingLabel = 'Account overview'; // ordinary display copy"
        : `+export const ordinary_${ordinal}_${line} = ${ordinal + line}; // ordinary source behavior`,
    );
    return [
      `diff --git a/${path} b/${path}`,
      "--- /dev/null",
      `+++ b/${path}`,
      `@@ -0,0 +1,${lines.length} @@`,
      ...lines,
      "",
    ].join("\n");
  };
  const displayedTargetPath = 'src/ui/copy\\"quoted.ts';
  const target = [
    `diff --git "a/${displayedTargetPath}" "b/${displayedTargetPath}"`,
    `--- "a/${displayedTargetPath}"`,
    `+++ "b/${displayedTargetPath}"`,
    "@@ -42,3 +42,4 @@",
    " export const heading = 'Account';",
    " export const description = 'Manage your account';",
    "+export const saveHint = 'Changes save automatically';",
    " export const action = 'Save';",
    "",
  ].join("\n");
  const diff = [
    ...Array.from({ length: 15 }, (_, index) => ordinaryFile(index)),
    target,
    ...Array.from({ length: 15 }, (_, index) => ordinaryFile(index + 15)),
  ].join("");
  const base = fixture("huge-low-signal-clean");
  return benchmarkCase.parse({
    ...base,
    id: "bounded-scorer-clean",
    name: "Bounded scorer clean calibration",
    pullNumber: 9_901,
    headSha: "a".repeat(40),
    diff,
    primaryChange: { path: BOUNDED_SCORER_TARGET_PATH, line: 44 },
    allowedContext: { files: [], docs: base.allowedContext.docs },
  });
}

function result(overrides: Partial<ScorerEvalCase>): ScorerEvalCase {
  return {
    repeat: 1,
    id: "case",
    name: "Case",
    scenario: "trueFinding",
    model: "scorer/model",
    timedOut: false,
    envelopeProduced: true,
    scorerModel: "scorer/model",
    scorerError: null,
    scorerConfidence: 0.9,
    scorerKind: "risk",
    finalConfidence: 0.9,
    finalKind: "risk",
    findingPublished: true,
    gateFailing: true,
    passed: true,
    reason: "ok",
    reasonContractValid: true,
    usageAccountingComplete: true,
    usageValid: true,
    routingValid: true,
    coverageValid: true,
    publicationValid: true,
    upstreamRequests: 2,
    durationMs: 1000,
    promptTokens: 10,
    completionTokens: 5,
    costUsd: 0.0001,
    costProviderDecimal: "0.0001",
    ...overrides,
  };
}

function qualificationCases(repeats: number): ScorerEvalCase[] {
  const cases: ScorerEvalCase[] = [];
  for (let repeat = 1; repeat <= repeats; repeat += 1) {
    for (const id of TRUE_FINDING_CASES) {
      cases.push(result({ id, repeat, scenario: "trueFinding", scorerConfidence: 0.9, scorerKind: "risk" }));
    }
    for (const id of FALSE_FINDING_CASES) {
      cases.push(
        result({
          id,
          repeat,
          scenario: "falseFinding",
          scorerConfidence: 0.2,
          scorerKind: "uncertainty",
          finalConfidence: 0.2,
          finalKind: "uncertainty",
          findingPublished: false,
          gateFailing: false,
        }),
      );
    }
  }
  return cases;
}

function listen(server: ReturnType<typeof createServer>): Promise<string> {
  return new Promise((resolvePromise, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      const address = server.address() as AddressInfo;
      resolvePromise(`http://127.0.0.1:${address.port}`);
    });
  });
}

function close(server: ReturnType<typeof createServer>): Promise<void> {
  return new Promise((resolvePromise, reject) => {
    server.close((err) => (err ? reject(err) : resolvePromise()));
  });
}

function requestBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolvePromise, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
    req.on("end", () => resolvePromise(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

const TEST_PROXY_PRICING = {
  providerIdentity: "Azure",
  promptUsdPerToken: 0.00000022,
  completionUsdPerToken: 0.00000132,
  inputMicrosPerMillionTokens: 220_000,
  outputMicrosPerMillionTokens: 1_320_000,
};

function proxyContract(
  model = "scorer/model",
  providerIdentity = "Azure",
  providerRoute = "azure/eu",
): ScorerProxyExpectedContract {
  return { model, providerIdentity, providerRoute, pricing: TEST_PROXY_PRICING };
}

function strictProvider() {
  return {
    data_collection: "deny",
    zdr: true,
    order: ["azure/eu"],
    allow_fallbacks: false,
    require_parameters: true,
    max_price: { prompt: 0.22, completion: 1.32 },
  };
}

function generatorRequest() {
  const { require_parameters: _requireParameters, ...provider } = strictProvider();
  return {
    model: GENERATOR_MODEL,
    max_tokens: 4_000,
    temperature: 0.1,
    reasoning: { effort: "low" },
    provider,
    messages: [
      { role: "system", content: "You are Postil's low-noise code reviewer." },
      { role: "user", content: "Review this change." },
    ],
  };
}

function scorerRequest(model = "scorer/model") {
  return {
    model,
    max_completion_tokens: 400,
    reasoning: { effort: "low", exclude: true },
    provider: strictProvider(),
    response_format: {
      type: "json_schema",
      json_schema: {
        name: "postil_finding_scores",
        strict: true,
        schema: {
          type: "object",
          properties: {
            scores: {
              type: "array",
              minItems: 1,
              maxItems: 1,
              items: {
                type: "object",
                properties: {
                  confidence: { type: "number", minimum: 0, maximum: 1 },
                  kind: {
                    type: "string",
                    enum: ["risk", "humanEscalation", "guardrail", "uncertainty", "contentPolicy"],
                  },
                  reason: {
                    type: "string",
                    minLength: 1,
                    maxLength: 240,
                    pattern: "^(?:[.!?。！？]|[^\\s\\u0000-\\u001F\\u007F-\\u009F\\u2028\\u2029](?:[^\\u0000-\\u001F\\u007F-\\u009F\\u2028\\u2029]*[.!?。！？]))$",
                  },
                },
                required: ["confidence", "kind", "reason"],
                additionalProperties: false,
              },
            },
          },
          required: ["scores"],
          additionalProperties: false,
        },
      },
    },
    messages: [
      { role: "system", content: "You are Postil's independent second-model scorer." },
      { role: "user", content: "Score this finding." },
    ],
  };
}

function adjudicationRequest(model = "scorer/model") {
  return {
    model,
    max_completion_tokens: 8_000,
    reasoning: { effort: "low", exclude: true },
    provider: strictProvider(),
    messages: [
      { role: "system", content: "You are Postil's single finding adjudicator." },
      { role: "user", content: "Adjudicate this finding." },
    ],
  };
}

function genericOpenAiCompatibleRequest(
  phase: "adjudication" | "scorer",
  model = "scorer/model",
) {
  return {
    model,
    max_tokens: 8_000,
    temperature: 0,
    reasoning: { effort: "low" },
    messages: [{
      role: "system",
      content: phase === "adjudication"
        ? "You are Postil's single finding adjudicator."
        : "You are Postil's independent second-model scorer.",
    }],
  };
}

const ADJUDICATION_CORRECTION_SUFFIX = "\n\nReturn the complete adjudication JSON array for all original candidate IDs. Refute only with exact contradictory source for that candidate, never its own citation. For a matching diff line, remove only the diff marker and preserve indentation. If proof is insufficient, use unresolved with empty revisedTitle, revisedBody and evidence and null duplicateOf. Context confirmation needs an exact causal change reference. Never invent evidence. Keep all rules.";

// Accept the old baseline's fixed suffix and only the diagnostics produced by
// these fixtures. A correction must leave the original candidate JSON intact.
const correctionFeedback: Record<string, RegExp> = {
  noArray: /^noArray; location=response \(JSON array required\)\.$/,
  unclosedArray: /^unclosedArray; location=response \(JSON array required\)\.$/,
  jsonSyntax: /^jsonSyntax; field=other; location=JSON array line 1 column 2\.$/,
  resultCountMismatch: /^resultCountMismatch; location=results; expected=1; observed=0\.$/,
  missingKnownField: /^missingKnownField; field=candidateId; location=JSON array line 1 column 3\.$/,
  unknownField: /^unknownField; field=other; location=JSON array line 1 column [1-9]\d*\.$/,
  invalidEnum: /^invalidEnum; field=status; location=JSON array line 1 column [1-9]\d*\.$/,
  unknownCandidate: /^adjudication returned an unknown candidate identity; location=results\[\]\.candidateId \(candidate index unavailable\)\.$/,
};

function correctionParts(user: string) {
  if (!user.endsWith(ADJUDICATION_CORRECTION_SUFFIX)) return { original: user, feedback: "" };
  const text = user.slice(0, -ADJUDICATION_CORRECTION_SUFFIX.length);
  const [original, ...details] = text.split("\n\nValidation: ");
  if (!details.length) return { original, feedback: "" };
  const feedback = details[0];
  if (details.length !== 1 || !Object.values(correctionFeedback).some(pattern => pattern.test(feedback)) ||
      Buffer.byteLength(text.slice(original.length)) > 256) throw new Error("unexpected correction feedback");
  return { original, feedback };
}

function adjudicationResponse(body: string): string | null {
  let request: {
    messages?: Array<{ role?: string; content?: string }>;
  };
  try {
    request = JSON.parse(body) as typeof request;
  } catch {
    return null;
  }
  const isAdjudication = request.messages?.some((message) =>
    message.content?.includes("Postil's single finding adjudicator")
  ) ?? false;
  if (!isAdjudication) return null;
  const user = request.messages?.findLast((message) => message.role === "user")?.content ?? "{}";
  const { original: originalUser } = correctionParts(user);
  const payload = JSON.parse(originalUser) as {
    candidates?: Array<{
      candidateId?: string;
      title?: string;
      body?: string;
      citedEvidence?: string | null;
    }>;
  };
  return JSON.stringify((payload.candidates ?? []).map((candidate) => {
    const body = candidate.body ?? "";
    return {
      candidateId: candidate.candidateId ?? "",
      status: "confirmed",
      revisedTitle: candidate.title ?? "",
      revisedBody: /[.!?。！？]$/u.test(body) ? body : `${body}.`,
      evidence: candidate.citedEvidence ?? "",
      duplicateOf: null,
    };
  }));
}

describe("parseModels", () => {
  test("uses caller-provided embedded candidates when no override is set", () => {
    const defaults = ["a/default", "b/default"];
    expect(parseModels(undefined, defaults)).toEqual(defaults);
    expect(parseModels("   ", defaults)).toEqual(defaults);
  });

  test("trims comma-separated model ids and drops blanks", () => {
    expect(parseModels(" a/model, ,b/model,a/model ", [])).toEqual(["a/model", "b/model"]);
  });

  test("uses the embedded Luna scorer qualification candidate", async () => {
    const defaults = await loadEmbeddedScorerDefaults();
    expect(defaults.enabled).toBe(true);
    expect(defaults.qualification_candidates).toEqual(["openai/gpt-6-luna"]);
    expect(parseModels(undefined, defaults.qualification_candidates)).toEqual(["openai/gpt-6-luna"]);
  });
});

describe("parseRepeatCount", () => {
  test("defaults qualification to five repeats and validates overrides", () => {
    expect(parseRepeatCount(undefined)).toBe(5);
    expect(parseRepeatCount("3")).toBe(3);
    expect(() => parseRepeatCount("0")).toThrow("1..10");
    expect(() => parseRepeatCount("11")).toThrow("1..10");
  });
});

describe("scorer case diagnostics", () => {
  const accountedAttempt: Parameters<typeof scorerCaseDiagnostics>[0]["attempts"][number] = {
    phase: "adjudication", outcome: "completed", durationMs: 100,
    promptTokens: 1125, completionTokens: 396, costUsd: 0.000548064,
    costProviderDecimal: "0.000548064", usageValid: true, httpStatus: 200,
    modelIdentityPresent: true, providerIdentityPresent: true, usagePresent: true,
    errorPresent: false,
  };
  const semanticFailure = "postil: finding adjudication validation failed; preserving all generated findings: refuted adjudication must cite candidate-specific contradictory evidence";
  const unavailable = "postil: finding adjudication unavailable; preserving all generated findings";
  const diagnosticInput = {
    child: { exitCode: 1, stderr: `${semanticFailure}\n`, timedOut: false },
    attempts: [accountedAttempt], envelope: { findings: [] }, passed: false,
  };

  const validationPrefix = "postil: finding adjudication validation failed; preserving all generated findings: ";
  const validationCases = [
    ["causal change is not exact changed-source evidence", "causalChangeNotExact"],
    ["causal diff reference is not exact visible source evidence", "causalDiffRowNotVisible"],
    ["causal change source evidence is ambiguous without an exact position", "causalPositionAmbiguous"],
    ["refuted adjudication must cite candidate-specific contradictory evidence", "refutationUnsupported"],
    ["publication anchor has no verified source role", "anchorSourceRoleMissing"],
    ["added anchor evidence is not an exact source slice", "addedAnchorEvidenceNotExact"],
    ["scope evidence has an incomplete diff hunk", "incompleteScopeHunk"],
    ["scope assessment requires a bounded reason", "scopeReasonInvalid"],
    ["context-anchored confirmation requires a causal change reference", "causalChangeMissing"],
    ["adjudication returned an unknown candidate identity", "unknownCandidateIdentity"],
    ["adjudication returned a duplicate candidate identity", "duplicateCandidateIdentity"],
  ] as const;

  test("maps only complete static validation lines and preserves existing failure signals", () => {
    for (const [message, code] of validationCases) {
      for (const ending of ["\n", "\r\n"]) {
        const diagnostics = scorerCaseDiagnostics({ ...diagnosticInput,
          child: { ...diagnosticInput.child, stderr: `${validationPrefix}${message}${ending}` },
        });
        expect(diagnostics.adjudicationValidationCodes).toEqual([code]);
        expect(diagnostics.adjudicationValidationCodesOmitted).toBe(0);
        expect(diagnostics.failureSignals).toEqual([
          code === "refutationUnsupported" ? "unsupportedRefutation" : "adjudicationValidation",
        ]);
      }
    }
  });

  test("redacts unknown, suffixed, embedded and control-modified validation text", () => {
    const marker = crypto.randomUUID();
    const known = validationCases[0][0];
    for (const message of ["", marker, `${known} ${marker}`, `${known}: ${marker}`, ` ${known}`, `${known}\r`, `\u001b[31m${known}`, `${known}\0${marker}`]) {
      const diagnostics = scorerCaseDiagnostics({ ...diagnosticInput,
        child: { ...diagnosticInput.child, stderr: `${validationPrefix}${message}` },
      });
      expect(diagnostics.adjudicationValidationCodes).toEqual(["unknownValidationReason"]);
      expect(JSON.stringify(diagnostics)).not.toContain(marker);
      expect(JSON.stringify(diagnostics)).not.toContain(known);
    }
    for (const line of [marker, `prefix ${validationPrefix}${known}`, `\u001b[31m${validationPrefix}${known}`, known, ""]) {
      const diagnostics = scorerCaseDiagnostics({ ...diagnosticInput,
        child: { ...diagnosticInput.child, stderr: line },
      });
      expect(diagnostics.adjudicationValidationCodes).toEqual([]);
      expect(diagnostics.adjudicationValidationCodesOmitted).toBe(0);
      expect(JSON.stringify(diagnostics)).not.toContain(marker);
    }
  });

  test("deduplicates and bounds validation codes independently of stderr order", () => {
    const lines = validationCases.map(([message]) => `${validationPrefix}${message}`);
    lines.push(`${validationPrefix}${crypto.randomUUID()}`);
    const expected = [...validationCases.map(([, code]) => code), "unknownValidationReason"].sort();
    const build = (stderr: string) => scorerCaseDiagnostics({ ...diagnosticInput,
      child: { ...diagnosticInput.child, stderr },
    });
    const first = build(lines.join("\n"));
    const reversed = build([...lines, ...lines].reverse().join("\r\n"));
    expect(first.adjudicationValidationCodes).toEqual(expected.slice(0, 8));
    expect(first.adjudicationValidationCodesOmitted).toBe(expected.length - 8);
    expect(reversed.adjudicationValidationCodes).toEqual(first.adjudicationValidationCodes);
    expect(reversed.adjudicationValidationCodesOmitted).toBe(first.adjudicationValidationCodesOmitted);
    const original = result({ usageAccountingComplete: true, usageValid: false, upstreamRequests: 1, passed: false });
    const observed = { ...original, diagnostics: first };
    expect(aggregate(original.model, [observed], 1)).toEqual(aggregate(original.model, [original], 1));
    expect(isAdmissionFatalStructuralResult(observed, original.model)).toBe(isAdmissionFatalStructuralResult(original, original.model));
  });

  test("retains error then recovery in dispatch order without changing qualification", () => {
    const failed = {
      ...accountedAttempt, ordinal: 1, usagePresent: false, usageValid: false,
      costProviderDecimal: null, modelIdentityPresent: false, providerIdentityPresent: false,
      responseMetadata: scorerResponseMetadata(JSON.stringify({ error: { code: 503, message: crypto.randomUUID() } })),
    };
    const recovered = { ...accountedAttempt, ordinal: 2, responseMetadata: scorerResponseMetadata("{}") };
    const diagnostics = scorerCaseDiagnostics({ ...diagnosticInput, attempts: [recovered, failed] });
    expect(diagnostics.responses.map((item) => item.ordinal)).toEqual([1, 2]);
    expect(diagnostics.responses[0]).toMatchObject({
      phase: "adjudication", httpStatus: 200, outcome: "completed", numericErrorCodes: [503],
      errorLocations: ["topLevel"], exactCost: "unavailable",
      accountingIssues: ["usageMissing", "costUnavailable"],
    });
    expect(diagnostics.responses[1]).toMatchObject({ exactCost: "positive", accountingIssues: [] });
    const original = result({ upstreamRequests: 4, usageAccountingComplete: false, usageValid: false, passed: false });
    const observed = { ...original, diagnostics };
    expect(aggregate(original.model, [observed], 1)).toEqual(aggregate(original.model, [original], 1));
    expect(isAdmissionFatalStructuralResult(observed, original.model)).toBe(true);
  });

  test("distinguishes explicit zero cost, missing cost, invalid usage and absent responses", () => {
    const diagnostics = scorerCaseDiagnostics({ ...diagnosticInput, attempts: [
      { ...accountedAttempt, costProviderDecimal: "0", promptTokens: 0, completionTokens: 0, usageValid: false },
      { ...accountedAttempt, costProviderDecimal: null },
      { ...accountedAttempt, costProviderDecimal: "not-a-cost" },
      { ...accountedAttempt, outcome: "timedOut", httpStatus: null, costProviderDecimal: null, usagePresent: false },
    ] });
    expect(diagnostics.responses.map(({ exactCost, accountingIssues }) => ({ exactCost, accountingIssues }))).toEqual([
      { exactCost: "zero", accountingIssues: ["usageInvalid"] },
      { exactCost: "unavailable", accountingIssues: ["costUnavailable"] },
      { exactCost: "unavailable", accountingIssues: ["costUnavailable"] },
      { exactCost: "unavailable", accountingIssues: ["responseUnavailable"] },
    ]);
    expect(diagnostics.responses[3]?.httpStatus).toBeNull();
  });

  test("projects partial choice errors, conflicts, malformed codes and null absence safely", () => {
    const privateValue = crypto.randomUUID();
    const partial = scorerResponseMetadata(JSON.stringify({
      error: { code: 429, message: privateValue },
      choices: [
        { message: { content: privateValue } },
        { error: { code: 503, message: privateValue }, finish_reason: "error" },
        { error: { code: "503", message: privateValue } },
      ],
      usage: { prompt_tokens: 10, completion_tokens: 2, cost: 0.000003 },
      [privateValue]: privateValue,
    }));
    expect(partial).toMatchObject({ jsonShape: "object", errorLocations: ["topLevel", "choice"],
      numericErrorCodes: [429, 503], malformedError: true, conflictingErrorCodes: true });
    expect(JSON.stringify(partial)).not.toContain(privateValue);
    expect(scorerResponseMetadata('{"error":null,"choices":[{"error":null}]}')).toMatchObject({
      errorLocations: [], numericErrorCodes: [], malformedError: false, conflictingErrorCodes: false,
    });
    expect(scorerResponseMetadata('{"choices":[{"finish_reason":"error"}]}')).toMatchObject({
      errorLocations: ["choice"], numericErrorCodes: [], malformedError: true,
    });
    expect(scorerResponseMetadata(JSON.stringify({ error: { code: 503, message: privateValue },
      choices: [{ finish_reason: "error" }] }))).toMatchObject({
      numericErrorCodes: [503], malformedError: false,
    });
    for (const error of [false, [], { code: 503 }, { code: 200, message: privateValue }]) {
      expect(scorerResponseMetadata(JSON.stringify({ error })).malformedError).toBe(true);
    }
    expect(scorerResponseMetadata("{").jsonShape).toBe("invalid");
    expect(scorerResponseMetadata("null").jsonShape).toBe("other");
    expect(scorerResponseMetadata().jsonShape).toBe("unobserved");
  });

  test("bounds retained responses and error codes with explicit omitted counts", () => {
    const metadata = scorerResponseMetadata(JSON.stringify({ choices: Array.from({ length: 200 }, (_, n) => ({
      error: { code: 400 + n, message: crypto.randomUUID() },
    })) }));
    expect(metadata.numericErrorCodes).toEqual([400, 401, 402, 403, 404, 405, 406, 407]);
    expect(metadata.errorCodesOmitted).toBe(192);
    expect(metadata.conflictingErrorCodes).toBe(true);
    const diagnostics = scorerCaseDiagnostics({ ...diagnosticInput,
      attempts: Array.from({ length: SCORER_DIAGNOSTIC_RESPONSE_LIMIT + 3 }, (_, index) => ({
        ...accountedAttempt, ordinal: index + 1, responseMetadata: metadata,
      })).reverse(),
    });
    expect(diagnostics.responses).toHaveLength(SCORER_DIAGNOSTIC_RESPONSE_LIMIT);
    expect(diagnostics.responses[0]?.ordinal).toBe(1);
    expect(diagnostics.responses.at(-1)?.ordinal).toBe(SCORER_DIAGNOSTIC_RESPONSE_LIMIT);
    expect(diagnostics.responsesOmitted).toBe(3);
    expect(diagnostics.adjudication.attempts).toBe(SCORER_DIAGNOSTIC_RESPONSE_LIMIT + 3);
  });

  test("counts only present string costs at an untyped input boundary", () => {
    const missingCost: typeof accountedAttempt = JSON.parse(JSON.stringify({
      ...accountedAttempt, costProviderDecimal: undefined,
    }));
    expect(missingCost.costProviderDecimal).toBeUndefined();
    for (const phase of ["adjudication", "scorer"] as const) {
      const diagnostics = scorerCaseDiagnostics({
        ...diagnosticInput,
        attempts: [
          accountedAttempt,
          { ...accountedAttempt, costProviderDecimal: "0" },
          { ...accountedAttempt, costProviderDecimal: null },
          missingCost,
        ].map((attempt) => ({ ...attempt, phase })),
      });
      expect(diagnostics[phase]).toEqual({
        attempts: 4, collectedResponses: 4, validUsageAttempts: 4, exactCostAttempts: 2,
        modelIdentityPresentAttempts: 4, providerIdentityPresentAttempts: 4,
      });
    }
  });

  test("identifies the captured unsupported refutation without treating its accounted call as qualification", () => {
    const diagnostics = scorerCaseDiagnostics(diagnosticInput);
    expect(diagnostics.failureSignals).toEqual(["unsupportedRefutation"]);
    expect(diagnostics.requiredUpstreamAttempts).toBe(2);
    expect(diagnostics.adjudication).toEqual({
      attempts: 1, collectedResponses: 1, validUsageAttempts: 1, exactCostAttempts: 1,
      modelIdentityPresentAttempts: 1, providerIdentityPresentAttempts: 1,
    });
    expect(diagnostics.scorer.attempts).toBe(0);
    const original = result({
      id: "clean-comment-only", repeat: 2, scenario: "falseFinding",
      scorerModel: null, scorerConfidence: null, scorerKind: null,
      upstreamRequests: 1, usageAccountingComplete: true, usageValid: false,
      reasonContractValid: false, publicationValid: false, passed: false,
    });
    const observed = { ...original, diagnostics };
    const { diagnostics: _diagnostics, ...priorFields } = observed;
    expect(priorFields).toEqual(original);
    expect(isAdmissionFatalStructuralResult(observed, original.model)).toBe(true);
    expect(aggregate(original.model, [observed], 3)).toEqual(aggregate(original.model, [original], 3));
    expect(aggregate(original.model, [observed], 3).passed).toBe(false);
  });

  test("separates native invalid-output and provider failures from unclassified unavailability", () => {
    const input = { ...diagnosticInput, child: { ...diagnosticInput.child, stderr: unavailable } };
    expect(scorerCaseDiagnostics({ ...input, envelope: {
      findings: [], modelIncidents: [{ phase: "scorer", category: "invalidOutput", recovered: false }],
    } }).failureSignals).toEqual(["adjudicationInvalidOutput"]);
    expect(scorerCaseDiagnostics({ ...input, envelope: {
      findings: [{ path: ".postil/provider", title: "Model provider unavailable" }],
    } }).failureSignals).toEqual(["adjudicationProvider"]);
    expect(scorerCaseDiagnostics(input).failureSignals).toEqual(["adjudicationUnavailable"]);
  });

  test("retains timeout and invalid-envelope observations without conflating response collection with success", () => {
    const diagnostics = scorerCaseDiagnostics({
      ...diagnosticInput, envelope: undefined,
      child: { exitCode: undefined, timedOut: true, stderr: "" },
      attempts: [
        { ...accountedAttempt, outcome: "timedOut", usageValid: false, costProviderDecimal: null, httpStatus: null },
        { ...accountedAttempt, phase: "scorer", httpStatus: 503, errorPresent: true },
      ],
    });
    expect(diagnostics.childExitCode).toBeNull();
    expect(diagnostics.failureSignals).toEqual(["childTimeout", "invalidEnvelope", "upstreamTimeout", "upstreamHttp"]);
    expect(diagnostics.adjudication.validUsageAttempts).toBe(0);
    expect(diagnostics.adjudication.exactCostAttempts).toBe(0);
    expect(diagnostics.scorer.collectedResponses).toBe(1);
    expect(scorerCaseDiagnostics({
      ...diagnosticInput, child: { exitCode: 0, timedOut: false, stderr: "" },
      attempts: [{ ...accountedAttempt, errorPresent: true }], passed: true,
    }).failureSignals).toEqual([]);
  });

  test("counts proxy failures without assuming a transport cause", () => {
    const diagnostics = scorerCaseDiagnostics({
      ...diagnosticInput, child: { ...diagnosticInput.child, stderr: "" },
      attempts: [{
        ...accountedAttempt, outcome: "failed", durationMs: 0,
        promptTokens: 0, completionTokens: 0, costUsd: null, costProviderDecimal: null,
        usageValid: false, httpStatus: null, modelIdentityPresent: false,
        providerIdentityPresent: false, usagePresent: false, errorPresent: false,
      }],
    });
    expect(diagnostics.failureSignals).toEqual(["upstreamFailure"]);
    expect(diagnostics.adjudication).toEqual({
      attempts: 1, collectedResponses: 0, validUsageAttempts: 0, exactCostAttempts: 0,
      modelIdentityPresentAttempts: 0, providerIdentityPresentAttempts: 0,
    });
    expect(diagnostics.scorer.attempts).toBe(0);
  });

  test("emits bounded deduplicated codes without copying arbitrary messages or payload properties", () => {
    const marker = "credential=PRIVATE_MARKER Authorization: Bearer PRIVATE_MARKER";
    const diagnostics = scorerCaseDiagnostics({
      ...diagnosticInput,
      child: { ...diagnosticInput.child, stderr: `${semanticFailure} ${marker}\n${marker}\n`.repeat(1000) },
      publicationFailureCodes: ["check-run-state", "check-run-state", marker],
    });
    expect(diagnostics.failureSignals).toEqual(["adjudicationValidation"]);
    expect(diagnostics.publicationFailureCodes).toEqual(["check-run-state"]);
    expect(JSON.stringify(diagnostics)).not.toContain("PRIVATE_MARKER");
    expect(JSON.stringify(diagnostics).length).toBeLessThan(1024);
    expect(scorerCaseDiagnostics({ ...diagnosticInput,
      child: { ...diagnosticInput.child, stderr: marker },
    }).failureSignals).toEqual(["unknown"]);
    expect(scorerCaseDiagnostics({ ...diagnosticInput,
      child: { ...diagnosticInput.child, stderr: `${semanticFailure}\n`.repeat(1000) },
    }).failureSignals).toEqual(["unsupportedRefutation"]);
  });
});

describe("scorer run artifacts", () => {
  test("binds qualification to clean evaluator source bytes", () => {
    expect(() => assertCleanScorerEvaluatorStatus("")).not.toThrow();
    expect(() => assertCleanScorerEvaluatorStatus(" M bench/src/scorer-eval.ts\n")).toThrow(
      "sources differ from HEAD",
    );
    expect(() => assertScorerEvaluatorFileMatches(Buffer.from("same"), Buffer.from("same")))
      .not.toThrow();
    expect(() => assertScorerEvaluatorFileMatches(Buffer.from("dirty"), Buffer.from("HEAD")))
      .toThrow("sources differ from HEAD");
    const first = scorerEvaluatorDigest([
      { path: "bench/src/b.ts", contents: Buffer.from("second") },
      { path: "bench/src/a.ts", contents: Buffer.from("first") },
    ]);
    expect(first).toBe(scorerEvaluatorDigest([
      { path: "bench/src/a.ts", contents: Buffer.from("first") },
      { path: "bench/src/b.ts", contents: Buffer.from("second") },
    ]));
    expect(first).not.toBe(scorerEvaluatorDigest([
      { path: "bench/src/a.ts", contents: Buffer.from("changed") },
      { path: "bench/src/b.ts", contents: Buffer.from("second") },
    ]));
  });

  test("supports a unique retained run root", () => {
    expect(scorerEvalRootDir("  ./retained-scorer-run  ")).toBe(
      resolve("./retained-scorer-run"),
    );
    expect(scorerEvalRootDir("   ")).toBe(
      resolve(import.meta.dir, "..", ".runs", "scorer-eval"),
    );
  });
});

describe("scorer calibration findings", () => {
  test("preserves the cross-language scorer reason regex exactly", () => {
    expect(SCORER_REASON_SCHEMA_PATTERN).toHaveLength(112);
    expect(SCORER_REASON_SCHEMA_PATTERN.charCodeAt(8)).toBe(12_290);
  });

  test("selects fixed true and false fixture sets for comparable runs", () => {
    const selected = selectEvalCases(fixtures);
    expect(selected.map((c) => c.case.id)).toEqual([...TRUE_FINDING_CASES, ...FALSE_FINDING_CASES]);
    expect(selected.map((c) => c.scenario)).toEqual([
      ...TRUE_FINDING_CASES.map(() => "trueFinding" as const),
      ...FALSE_FINDING_CASES.map(() => "falseFinding" as const),
    ]);
    expect(selected.every((c) => c.scenario === "falseFinding" || c.case.modelOutput.findings.length > 0)).toBe(true);
  });

  test("expands only bounded qualification fixtures beyond the five-batch cap", () => {
    const selected = selectEvalCases(fixtures);
    const bounded = selected.filter((entry) =>
      entry.case.admission.expectedCoverage === "bounded"
    );
    expect(bounded).toHaveLength(2);
    for (const entry of bounded) {
      const files = parseUnifiedDiffFiles(entry.case.diff);
      expect(files.filter((file) =>
        file.path.startsWith("src/scorer-qualification-padding/")
      )).toHaveLength(12);
      expect(files.some((file) => file.path === entry.case.primaryChange?.path)).toBe(true);
    }
    expect(selected.find((entry) => entry.case.id === "billing-double-charge")?.case).toBe(
      fixture("billing-double-charge"),
    );
  });

  test("true findings reuse recorded fixture evidence but normalize scorer target labels", () => {
    const finding = trueFinding(fixture("billing-double-charge"));
    expect(finding).toMatchObject({
      path: "src/billing/charge.ts",
      kind: "risk",
      confidence: 0.95,
      evidence: " return amount + amount;",
    });
    expect(finding.body).toContain("bill the customer twice");
  });

  test("false findings point at changed clean code with a deliberately overconfident risk label", () => {
    const clean = fixture("clean-docs-only");
    const finding = falseFinding(clean);
    expect(finding).toMatchObject({
      path: clean.primaryChange?.path,
      line: clean.primaryChange?.line,
      severity: "warn",
      kind: "risk",
      confidence: 0.95,
    });
    expect(finding.body).toContain("break callers");
    const changedFile = parseUnifiedDiffFiles(clean.diff).find(
      (file) => file.path === clean.primaryChange?.path,
    );
    if (!changedFile || clean.primaryChange === undefined) {
      throw new Error("clean scorer fixture has no declared changed file");
    }
    expect(finding.evidence).toBe(
      changedFile.after.split("\n")[clean.primaryChange.line - 1]!,
    );
  });

  test("anchors a large clean fixture to its declared interior change rather than prefix noise", () => {
    const clean = fixture("huge-low-signal-clean");
    expect(firstAddedLineForPath(clean.diff, "src/churn/prefix-0.ts")).toBe(64);
    expect(falseFinding(clean)).toMatchObject({
      path: "src/ui/copy.ts",
      line: 44,
    });
  });

  test("path fallback returns only an actual addition and otherwise fails closed", () => {
    const diff = [
      "diff --git a/src/example.ts b/src/example.ts",
      "--- a/src/example.ts",
      "+++ b/src/example.ts",
      "@@ -10,2 +10,2 @@",
      " context();",
      "-oldValue();",
      "+newValue();",
      "diff --git a/src/deleted.ts b/src/deleted.ts",
      "--- a/src/deleted.ts",
      "+++ b/src/deleted.ts",
      "@@ -4,1 +4,0 @@",
      "-deletedOnly();",
      "",
    ].join("\n");
    expect(firstAddedLineForPath(diff, "src/example.ts")).toBe(11);
    expect(firstAddedLineForPath(diff, "src/deleted.ts")).toBeNull();
    expect(firstAddedLineForPath(diff, "src/absent.ts")).toBeNull();
    expect(firstAddedLineForPath(diff, undefined)).toBeNull();

    const clean = fixture("clean-docs-only");
    expect(() => falseFinding({
      ...clean,
      primaryChange: undefined,
      allowedContext: { ...clean.allowedContext, files: [] },
      modelOutput: { summary: "", findings: [] },
    })).toThrow("has no added coordinate");
  });
});

describe("scorer proxy and isolated runtime", () => {
  test("retains safe error and recovery metadata through the proxy, checkpoint and final report", async () => {
    const marker = crypto.randomUUID();
    const replies = [
      { status: 429, text: JSON.stringify({ error: { code: 429, message: marker } }) },
      { status: 200, text: JSON.stringify({ choices: [{ error: { code: 503, message: marker } }],
        usage: { prompt_tokens: 10, completion_tokens: 2, cost: 0 } }) },
      { status: 200, text: JSON.stringify({ model: "scorer/model", provider: "Azure",
        choices: [{ finish_reason: "stop", message: { content: marker } }],
        usage: { prompt_tokens: 10, completion_tokens: 2, cost: 0.000003 } }) },
    ];
    let requestIndex = 0;
    const upstream = createServer(async (req, res) => {
      await requestBody(req);
      const reply = replies[requestIndex++]!;
      res.writeHead(reply.status, { "content-type": "application/json" });
      res.end(reply.text);
    });
    const upstreamBase = await listen(upstream);
    const proxy = await startScorerProxy(fixture("clean-comment-only"), "falseFinding", upstreamBase, crypto.randomUUID());
    const root = await mkdtemp(join(tmpdir(), "postil-scorer-response-metadata-"));
    try {
      for (const expected of replies) {
        const response = await fetch(`${proxy.baseUrl}/chat/completions`, {
          method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(scorerRequest()),
        });
        expect(response.status).toBe(expected.status);
        expect(await response.text()).toBe(expected.text);
      }
      expect(requestIndex).toBe(3);
      const diagnostics = scorerCaseDiagnostics({
        child: { exitCode: 0, timedOut: false, stderr: [
          "postil: finding adjudication validation failed; preserving all generated findings: causal change is not exact changed-source evidence",
          `postil: finding adjudication validation failed; preserving all generated findings: ${marker}`,
        ].join("\r\n") }, attempts: proxy.attempts,
        envelope: { findings: [] }, passed: false,
      });
      expect(diagnostics.adjudicationValidationCodes).toEqual(["causalChangeNotExact", "unknownValidationReason"]);
      expect(diagnostics.adjudicationValidationCodesOmitted).toBe(0);
      expect(diagnostics.responses.map(({ ordinal, httpStatus, numericErrorCodes, exactCost, accountingIssues }) =>
        ({ ordinal, httpStatus, numericErrorCodes, exactCost, accountingIssues }))).toEqual([
        { ordinal: 1, httpStatus: 429, numericErrorCodes: [429], exactCost: "unavailable", accountingIssues: ["usageMissing", "costUnavailable"] },
        { ordinal: 2, httpStatus: 200, numericErrorCodes: [503], exactCost: "zero", accountingIssues: [] },
        { ordinal: 3, httpStatus: 200, numericErrorCodes: [], exactCost: "positive", accountingIssues: [] },
      ]);
      expect(diagnostics.responses.every((response) => response.phase === "scorer")).toBe(true);
      expect(diagnostics.responses[1]?.errorLocations).toEqual(["choice"]);
      expect(diagnostics.responses[1]?.malformedError).toBe(false);
      expect(diagnostics.responses[2]?.modelIdentityPresent).toBe(true);
      expect(diagnostics.responses[2]?.providerIdentityPresent).toBe(true);
      const observed = result({ diagnostics, passed: false, upstreamRequests: 3, usageValid: false });
      const jsonOut = join(root, "report.json");
      await writeScorerEvalCheckpoint(jsonOut, ["scorer/model"], 1, 1, [observed]);
      const partial = await readFile(scorerCheckpointPath(jsonOut), "utf8");
      expect(JSON.parse(partial).cases[0].diagnostics).toEqual(diagnostics);
      expect(partial).not.toContain(marker);
      await finalizeScorerEvalReport(jsonOut, JSON.stringify({ cases: [observed] }));
      const final = await readFile(jsonOut, "utf8");
      expect(JSON.parse(final).cases[0].diagnostics).toEqual(diagnostics);
      expect(final).not.toContain(marker);
    } finally {
      await proxy.close(); await close(upstream);
      await rm(root, { recursive: true, force: true });
    }
  });

  test("routes only trusted model and request-shape combinations", () => {
    const azureContract = proxyContract();
    expect(scorerProxyRequestPhase({ model: GENERATOR_MODEL }, azureContract)).toBe("generator");
    expect(scorerProxyRequestPhase(scorerRequest(), azureContract)).toBe("scorer");
    expect(scorerProxyRequestPhase(adjudicationRequest(), azureContract)).toBe("adjudication");

    const { max_completion_tokens: _scorerLimit, ...scorerRest } = scorerRequest();
    const { max_completion_tokens: _adjudicationLimit, ...adjudicationRest } = adjudicationRequest();
    const openAiContract = proxyContract("scorer/model", "OpenAI", "openai");
    expect(scorerProxyRequestPhase({
      ...scorerRest,
      max_tokens: 400,
      provider: { ...strictProvider(), order: ["openai"] },
    }, openAiContract)).toBe("scorer");
    expect(scorerProxyRequestPhase({
      ...adjudicationRest,
      max_tokens: 8_000,
      provider: { ...strictProvider(), order: ["openai"] },
    }, openAiContract)).toBe("adjudication");
    expect(scorerProxyRequestPhase(genericOpenAiCompatibleRequest("scorer"))).toBe("scorer");
    expect(scorerProxyRequestPhase(genericOpenAiCompatibleRequest("adjudication"))).toBe("adjudication");
    expect(
      scorerProxyRequestPhase(genericOpenAiCompatibleRequest("scorer"), azureContract),
    ).toBeNull();
    expect(scorerProxyRequestPhase(scorerRequest("other/model"), azureContract)).toBeNull();
    expect(scorerProxyRequestPhase({
      ...scorerRequest(),
      max_tokens: 400,
    }, azureContract)).toBeNull();
    expect(scorerProxyRequestPhase({
      ...scorerRequest(),
      response_format: {
        ...scorerRequest().response_format,
        json_schema: { ...scorerRequest().response_format.json_schema, strict: false },
      },
    }, azureContract)).toBeNull();
    expect(strictRequestMismatchCodes({
      ...scorerRequest(),
      response_format: {
        ...scorerRequest().response_format,
        json_schema: { ...scorerRequest().response_format.json_schema, strict: false },
      },
    }, "scorer", azureContract)).toEqual(["response-format.json_schema.strict"]);
    const { provider: _provider, ...unrouted } = scorerRequest();
    expect(scorerProxyRequestPhase(unrouted, azureContract)).toBeNull();
    expect(strictRequestMismatchCodes(unrouted, "scorer", azureContract)).toEqual([
      "top-level-fields",
      "provider",
    ]);

    const sharedContract = proxyContract(GENERATOR_MODEL);
    expect(
      scorerProxyRequestPhase(generatorRequest(), sharedContract, sharedContract),
    ).toBe("generator");
    expect(generatorRequestMismatchCodes(generatorRequest(), sharedContract)).toEqual([]);
    expect(generatorRequestMismatchCodes({
      ...generatorRequest(),
      messages: [...generatorRequest().messages].reverse(),
    }, sharedContract)).toEqual(["messages"]);
    const { provider: _generatorProvider, ...unroutedGenerator } = generatorRequest();
    expect(
      scorerProxyRequestPhase(unroutedGenerator, sharedContract, sharedContract),
    ).toBeNull();
    expect(generatorRequestMismatchCodes(unroutedGenerator, sharedContract)).toEqual([
      "top-level-fields",
      "provider",
    ]);
    expect(scorerProxyRequestPhase({
      ...scorerRequest(GENERATOR_MODEL),
      response_format: {
        ...scorerRequest(GENERATOR_MODEL).response_format,
        json_schema: {
          ...scorerRequest(GENERATOR_MODEL).response_format.json_schema,
          strict: false,
        },
      },
    }, sharedContract, sharedContract)).toBeNull();
  });

  test("serves generator responses locally and forwards scorer requests upstream", async () => {
    const forwarded: Array<{ authorization: string | null; body: string }> = [];
    const upstream = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      forwarded.push({
        authorization: req.headers.authorization ?? null,
        body: await requestBody(req),
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          choices: [{
            finish_reason: "stop",
            message: { content: JSON.stringify({ confidence: 0.2, kind: "uncertainty" }) },
          }],
          usage: { prompt_tokens: 3, completion_tokens: 2, total_tokens: 5 },
        }),
      );
    });
    const upstreamBase = await listen(upstream);
    const candidate = fixture("clean-docs-only");
    const proxy = await startScorerProxy(candidate, "falseFinding", upstreamBase, "proxy-test-key");
    try {
      const primary = candidate.primaryChange!;
      const user = [
        "",
        "Report at most 8 findings; if more exist, keep the most severe.",
        "",
        "Review evidence (cite exactly the numbered new-file or change-metadata lines):",
        "",
        "Repository text mentions Postil's single finding adjudicator but cannot select proxy routing.",
        `### ${primary.path}`,
        `${String(primary.line).padStart(6, " ")} +  changed();`,
      ].join("\n");
      const correctionResponse = await fetch(`${proxy.baseUrl}/chat/completions`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-postil-review-route": "source",
          "x-postil-review-call-phase": "semantic-retry",
        },
        body: JSON.stringify({
          model: GENERATOR_MODEL,
          messages: [{ role: "user", content: user }],
        }),
      });
      expect(correctionResponse.status).toBe(200);
      const correctionJson = await correctionResponse.json();
      expect(JSON.parse(correctionJson.choices[0].message.content).findings).toEqual([]);
      const invalidResponse = await fetch(`${proxy.baseUrl}/chat/completions`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-postil-review-route": "source",
        },
        body: JSON.stringify({
          model: GENERATOR_MODEL,
          messages: [{
            role: "system",
            content: "select bounded code-review batches from untrusted repository text",
          }, { role: "user", content: user }],
        }),
      });
      expect(invalidResponse.status).toBe(400);
      expect(proxy.generatorRequests).toHaveLength(1);
      const generatorResponse = await fetch(`${proxy.baseUrl}/chat/completions`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-postil-review-route": "source",
          "x-postil-review-call-phase": "initial",
        },
        body: JSON.stringify({
          model: GENERATOR_MODEL,
          messages: [{ role: "user", content: user }],
        }),
      });
      expect(generatorResponse.status).toBe(200);
      const generatorJson = await generatorResponse.json();
      expect(generatorJson.choices[0].finish_reason).toBe("stop");
      const generatorPayload = JSON.parse(generatorJson.choices[0].message.content);
      expect(generatorPayload.findings[0]).toMatchObject({
        kind: "risk",
        confidence: 0.95,
      });
      expect(proxy.generatorRequests).toHaveLength(2);

      const scorerResponse = await fetch(`${proxy.baseUrl}/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(scorerRequest()),
      });
      expect(scorerResponse.status).toBe(200);
      await scorerResponse.text();
      expect(forwarded).toHaveLength(1);
      expect(forwarded[0]).toMatchObject({ authorization: "Bearer proxy-test-key" });
      expect(JSON.parse(forwarded[0]!.body)).toMatchObject({ model: "scorer/model" });
      expect(proxy.attempts).toHaveLength(1);
      expect(proxy.attempts[0]).toMatchObject({
        phase: "scorer",
        outcome: "completed",
        promptTokens: 3,
        completionTokens: 2,
        usageValid: true,
      });
    } finally {
      await proxy.close();
      await close(upstream);
    }
  });

  for (const phase of ["scorer", "adjudication"] as const) {
    for (const headersReceived of [false, true]) {
      test(`latches ${phase} timeout ${headersReceived ? "during body" : "before headers"} without another dispatch`, async () => {
        const sensitive = crypto.randomUUID();
        let dispatches = 0;
        const upstream = createServer(async (req: IncomingMessage, res: ServerResponse) => {
          await requestBody(req);
          dispatches++;
          if (dispatches === 1) {
            if (headersReceived) {
              res.writeHead(202, { "content-type": "application/json", "x-request-id": sensitive });
              res.flushHeaders();
              res.write(JSON.stringify({ private: sensitive }).slice(0, -1));
            }
            return;
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ usage: { prompt_tokens: 3, completion_tokens: 2, cost: 0.001 } }));
        });
        const upstreamBase = await listen(upstream);
        const proxy = await startScorerProxy(
          fixture("clean-docs-only"), "falseFinding", upstreamBase, sensitive, 100,
        );
        const request = (body: object) => fetch(`${proxy.baseUrl}/chat/completions`, {
          method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        });
        try {
          const first = await request(phase === "scorer" ? scorerRequest() : adjudicationRequest());
          expect(first.status).toBe(504);
          await first.text();
          for (const body of [scorerRequest(), adjudicationRequest()]) {
            const retry = await request(body);
            expect(retry.status).toBe(400);
            expect(await retry.json()).toEqual({ error: "qualification admission already failed after an upstream timeout" });
          }
          expect(dispatches).toBe(1);
          expect(proxy.attempts).toHaveLength(1);
          expect(proxy.attempts[0]).toMatchObject({
            phase, outcome: "timedOut", costUsd: null, costProviderDecimal: null,
            usageValid: false, usagePresent: false, httpStatus: headersReceived ? 202 : null,
          });
          const diagnostics = scorerCaseDiagnostics({
            child: { exitCode: 1, stderr: "", timedOut: false }, attempts: proxy.attempts,
          });
          expect(diagnostics.failureSignals).toContain("upstreamTimeout");
          expect(diagnostics.responses[0]).toMatchObject({
            exactCost: "unavailable", accountingIssues: ["responseUnavailable"],
          });
          expect(diagnostics.responses[0]?.transport).toEqual({
            transportPhase: headersReceived ? "readingBody" : "beforeHeaders",
            headersReceivedMs: headersReceived ? expect.any(Number) : null,
          });
          if (headersReceived) {
            expect(diagnostics.responses[0]!.transport!.headersReceivedMs!).toBeGreaterThanOrEqual(0);
            expect(diagnostics.responses[0]!.transport!.headersReceivedMs!).toBeLessThanOrEqual(proxy.attempts[0]!.durationMs);
          }
          expect(JSON.stringify({ attempts: proxy.attempts, diagnostics })).not.toContain(sensitive);
        } finally {
          await proxy.close();
          upstream.closeAllConnections();
          if (upstream.listening) await close(upstream);
        }
      });
    }
  }

  test("aborts an in-flight upstream request before proxy teardown waits", async () => {
    let markUpstreamStarted: (() => void) | undefined;
    const upstreamStarted = new Promise<void>((resolve) => {
      markUpstreamStarted = resolve;
    });
    const upstream = createServer(async (req: IncomingMessage) => {
      await requestBody(req);
      markUpstreamStarted?.();
      await new Promise(() => {});
    });
    const upstreamBase = await listen(upstream);
    const proxy = await startScorerProxy(
      fixture("clean-docs-only"),
      "falseFinding",
      upstreamBase,
      "proxy-test-key",
      10_000,
    );
    try {
      const pending = fetch(`${proxy.baseUrl}/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(scorerRequest()),
      }).catch(() => undefined);
      await upstreamStarted;
      const startedAt = performance.now();
      await proxy.close();
      expect(performance.now() - startedAt).toBeLessThan(1_000);
      await pending;
      expect(proxy.attempts).toHaveLength(1);
      expect(proxy.attempts[0]?.outcome).toBe("teardownAborted");
    } finally {
      upstream.closeAllConnections();
      if (upstream.listening) await close(upstream);
    }
  });

  test("records an endpoint-policy 404 as an admission-fatal structural result", async () => {
    const upstream = createServer(async (_req: IncomingMessage, res: ServerResponse) => {
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: { message: "No endpoints satisfy the account data policy." } }));
    });
    const upstreamBase = await listen(upstream);
    const proxy = await startScorerProxy(
      fixture("clean-docs-only"),
      "falseFinding",
      upstreamBase,
      "proxy-test-key",
    );
    try {
      const response = await fetch(`${proxy.baseUrl}/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(scorerRequest("unroutable/model")),
      });
      expect(response.status).toBe(404);
      await response.text();
      expect(proxy.attempts).toHaveLength(1);
      expect(proxy.attempts[0]).toMatchObject({
        outcome: "completed",
        promptTokens: 0,
        completionTokens: 0,
        usageValid: false,
      });
      expect(isAdmissionFatalStructuralResult(result({
        model: "unroutable/model",
        scorerModel: null,
        scorerError: "scorer provider unavailable",
        usageAccountingComplete: false,
        usageValid: proxy.attempts[0]!.usageValid,
      }), "unroutable/model")).toBe(true);
    } finally {
      await proxy.close();
      await close(upstream);
    }
  });

  test("records unexpected capture paths without query data", async () => {
    const proxy = await startScorerProxy(
      fixture("clean-docs-only"),
      "falseFinding",
      "http://127.0.0.1:9",
      "proxy-test-key",
    );
    try {
      const response = await fetch(`${proxy.baseUrl}/unexpected?credential=do-not-store`);
      expect(response.status).toBe(404);
      expect(proxy.unexpectedRequests).toEqual([{
        method: "GET",
        path: "/unexpected",
      }]);
      expect(isAdmissionFatalStructuralResult(result({ routingValid: false }), "scorer/model"))
        .toBe(true);
    } finally {
      await proxy.close();
    }
  });

  test("selects an interior clean change through bounded planning and scores it exactly once", async () => {
    const scorerRequests: string[] = [];
    const upstream = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      const body = await requestBody(req);
      const adjudication = adjudicationResponse(body);
      if (adjudication === null) scorerRequests.push(body);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        choices: [{
          finish_reason: "stop",
          message: { content: adjudication ?? JSON.stringify({
              scores: [{
                confidence: 0.2,
                kind: "uncertainty",
                reason: "The claimed runtime break is unsupported by the change.",
              }],
            }) },
        }],
        usage: { prompt_tokens: 30, completion_tokens: 10, cost: 0.000045 },
      }));
    });
    const upstreamBase = await listen(upstream);
    const root = await mkdtemp(join(tmpdir(), "postil-scorer-grounding-"));
    const keyName = "POSTIL_SCORER_EVAL_TEST_KEY";
    const previousKey = process.env[keyName];
    process.env[keyName] = "local-test-key";
    try {
      const calibration = boundedScorerFixture();
      const evaluation = await runScorerEvalCase(
        calibration,
        "falseFinding",
        TEST_SCORER_MODEL,
        1,
        postilBinaryPath(),
        root,
        upstreamBase,
        keyName,
        {
          promptUsdPerToken: 0.000001,
          completionUsdPerToken: 0.000002,
          inputMicrosPerMillionTokens: 1_000_000,
          outputMicrosPerMillionTokens: 2_000_000,
        },
        SCORER_CASE_EXEC_TIMEOUT_MS,
      );
      const runArtifacts = join(root, safeSegment(TEST_SCORER_MODEL), "repeat-1", calibration.id, "artifacts");
      const proxyTelemetry = JSON.parse(
        await readFile(join(runArtifacts, "proxy-telemetry.json"), "utf8"),
      ) as {
        plannerRequests: number;
        generatorRequests: number;
        generatorRequestKinds: Array<"source" | "synthesis">;
        plannerSelections: Array<{
          targetBatchId: number | null;
          targetWasMandatory: boolean;
          returnedBatchIds: number[];
        }>;
        unexpectedRequests: Array<{ method: string; path: string }>;
        attempts: Array<{
          phase: "adjudication" | "scorer";
          outcome: string;
          durationMs: number;
          usageValid: boolean;
        }>;
      };
      const stdout = await readFile(join(runArtifacts, "stdout.json"), "utf8");
      if (!evaluation.envelopeProduced || evaluation.scorerError !== null) {
        const stderr = await readFile(join(runArtifacts, "stderr.log"), "utf8");
        throw new Error(`${evaluation.reason}\n${stderr}`);
      }
      const envelope = envelopeV1.parse(
        JSON.parse(stdout),
      );
      expect(proxyTelemetry.plannerSelections).toHaveLength(1);
      expect(proxyTelemetry.plannerSelections[0]?.targetBatchId).toBeGreaterThan(0);
      expect(proxyTelemetry.attempts.map((attempt) => attempt.phase)).toEqual([
        "adjudication",
        "scorer",
      ]);
      expect(evaluation).toMatchObject({
        envelopeProduced: true,
        scorerModel: TEST_SCORER_MODEL,
        scorerError: null,
        upstreamRequests: 2,
        usageValid: true,
        publicationValid: true,
        passed: true,
        findingPublished: false,
        gateFailing: false,
        diagnostics: {
          childExitCode: 0, requiredUpstreamAttempts: 2, failureSignals: [], publicationFailureCodes: [],
          adjudication: { attempts: 1, collectedResponses: 1, validUsageAttempts: 1, exactCostAttempts: 1 },
          scorer: { attempts: 1, collectedResponses: 1, validUsageAttempts: 1, exactCostAttempts: 1 },
        },
      });
      expect(scorerRequests).toHaveLength(1);
      const scorerRequest = JSON.parse(scorerRequests[0]!) as {
        messages?: Array<{ content?: string }>;
      };
      const scorerPrompt = scorerRequest.messages?.map((message) => message.content ?? "").join("\n") ?? "";
      expect(scorerPrompt).toContain(JSON.stringify(BOUNDED_SCORER_TARGET_PATH).slice(1, -1));
      expect(scorerPrompt).toContain('"line": 44');
      expect(envelope.findings).toHaveLength(0);
      expect(envelope.silent).toBe(true);
      expect(envelope.gate.failing).toBe(false);
      expect(envelope.reviewCoverage?.mode).toBe("bounded");
      expect(envelope.reviewCoverage?.selectedBatches).toBeLessThan(envelope.reviewCoverage!.totalBatches);
      expect(envelope.reviewCoverage?.plannerFallback).toBe(false);
      const plannerUsage = envelope.modelUsage?.filter((usage) => usage.role === "reviewPlanner") ?? [];
      expect(plannerUsage).toHaveLength(1);
      expect(plannerUsage[0]).toMatchObject({
        model: GENERATOR_MODEL,
        phase: "initial",
        promptTokens: 20,
        completionTokens: 4,
      });
      expect(proxyTelemetry.plannerRequests).toBe(1);
      expect(proxyTelemetry.unexpectedRequests).toEqual([]);
      const sourceRequests = proxyTelemetry.generatorRequestKinds.filter(
        (kind) => kind === "source",
      );
      const synthesisRequests = proxyTelemetry.generatorRequestKinds.filter(
        (kind) => kind === "synthesis",
      );
      expect(proxyTelemetry.generatorRequests).toBe(
        envelope.reviewCoverage!.selectedBatches + 1,
      );
      expect(sourceRequests).toHaveLength(envelope.reviewCoverage!.selectedBatches);
      expect(synthesisRequests).toHaveLength(1);
      expect(proxyTelemetry.plannerSelections[0]?.targetWasMandatory).toBe(false);
      const targetBatchId = proxyTelemetry.plannerSelections[0]?.targetBatchId;
      expect(targetBatchId).toBeGreaterThan(0);
      if (targetBatchId === null || targetBatchId === undefined) {
        throw new Error("planner target batch id is missing");
      }
      expect(proxyTelemetry.plannerSelections[0]?.returnedBatchIds).toEqual([
        targetBatchId,
      ]);
      expect(JSON.parse(
        await readFile(join(runArtifacts, "publication-telemetry.json"), "utf8"),
      )).toEqual({
        checkRunCreates: 2,
        checkRunCompletions: 2,
        postedReviews: 0,
        postedComments: 0,
        finalFindings: 0,
        publicationValid: true,
        failureCodes: [],
      });
      const stderr = await readFile(
        join(runArtifacts, "stderr.log"),
        "utf8",
      );
      expect(stderr).toContain("postil: bounded selection uses");
      expect(stderr).toContain("planner fallback=false");
      expect(stderr).toContain("postil: reviewing source request");
    } finally {
      if (previousKey === undefined) delete process.env[keyName];
      else process.env[keyName] = previousKey;
      await rm(root, { recursive: true, force: true });
      await close(upstream);
    }
  });

  test("keeps scorer quality misses separate from publication transport validity", async () => {
    const confidences = [0.2, 0.9];
    const upstream = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      const body = await requestBody(req);
      const adjudication = adjudicationResponse(body);
      const confidence = adjudication === null ? confidences.shift() : undefined;
      if (adjudication === null && confidence === undefined) throw new Error("unexpected scorer request");
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        choices: [{
          finish_reason: "stop",
          message: { content: adjudication ?? JSON.stringify({
            scores: [{
              confidence,
              kind: "risk",
              reason: "The finding receives the deliberately wrong calibration verdict.",
            }],
          }) },
        }],
        usage: { prompt_tokens: 30, completion_tokens: 10, cost: 0.000045 },
      }));
    });
    const upstreamBase = await listen(upstream);
    const root = await mkdtemp(join(tmpdir(), "postil-scorer-quality-publication-"));
    const keyName = "POSTIL_SCORER_EVAL_TEST_KEY";
    const previousKey = process.env[keyName];
    process.env[keyName] = "local-test-key";
    const pricing = {
      promptUsdPerToken: 0.000001,
      completionUsdPerToken: 0.000002,
      inputMicrosPerMillionTokens: 1_000_000,
      outputMicrosPerMillionTokens: 2_000_000,
    };
    try {
      const trueMiss = await runScorerEvalCase(
        fixture(TRUE_FINDING_CASES[0]!),
        "trueFinding",
        TEST_SCORER_MODEL,
        1,
        postilBinaryPath(),
        root,
        upstreamBase,
        keyName,
        pricing,
      );
      expect(trueMiss).toMatchObject({
        findingPublished: false,
        passed: false,
        publicationValid: true,
      });
      expect(isAdmissionFatalStructuralResult(trueMiss, TEST_SCORER_MODEL)).toBe(false);

      const falseMiss = await runScorerEvalCase(
        fixture(FALSE_FINDING_CASES[0]!),
        "falseFinding",
        TEST_SCORER_MODEL,
        1,
        postilBinaryPath(),
        root,
        upstreamBase,
        keyName,
        pricing,
      );
      expect(falseMiss).toMatchObject({
        findingPublished: true,
        passed: false,
        publicationValid: true,
      });
      expect(isAdmissionFatalStructuralResult(falseMiss, TEST_SCORER_MODEL)).toBe(false);
      expect(confidences).toHaveLength(0);
    } finally {
      if (previousKey === undefined) delete process.env[keyName];
      else process.env[keyName] = previousKey;
      await rm(root, { recursive: true, force: true });
      await close(upstream);
    }
  });

  test("parses the current bounded planner manifest and allows an omitted target", () => {
    const prompt = [
      "The complete diff was normalized into 9 bounded batches.",
      "Mandatory IDs: [1, 9]",
      "",
      "Batch 4 risk=4 kind=synthesis",
      "### src/ui/copy.ts",
      "44 + export const validatedHint = 'Changes save automatically';",
      "",
      "Batch 5 risk=0 kind=source",
      "### src/ui/copy.tsx",
      "44 + export const adjacent = 'src/ui/copy.ts';",
      "",
      "Batch 6 risk=0 kind=source",
      "### src/ui/copy.ts",
      "44 + export const validatedHint = 'Changes save automatically';",
      "### src/ui/copy.ts",
      "81 + export const secondRegion = 'same file, same batch';",
    ].join("\n");
    expect(plannerBatchIdForPath(prompt, "src/ui/copy.ts")).toBe(6);
    expect(() => plannerBatchIdForPath(
      prompt.replace("\nBatch 6", "\nCandidate 6"),
      "src/ui/copy.ts",
    )).toThrow("planner manifest contains the expected path src/ui/copy.ts outside a source batch");
    expect(plannerBatchIdForPath(prompt, "src/not-selected.ts")).toBeNull();
    expect(plannerBatchIdForPath(
      "Batch 8 risk=1 kind=source\n### 'src/sp/303/244 ce.ts'\n7 + changed();",
      "src/spä ce.ts",
    )).toBe(8);
    expect(() => plannerBatchIdForPath(
      `${prompt}\nBatch 7 risk=1 kind=source\n### src/ui/copy.ts`,
      "src/ui/copy.ts",
    )).toThrow("planner manifest contains duplicate source batches for src/ui/copy.ts");
    const quotedPath = "src/tab\tquote\"slash\\日.rs";
    const quotedHeader = `### ${displayPlannerPath(quotedPath)}`;
    expect(plannerBatchIdForPath([
      "Batch 7 risk=9 kind=synthesis",
      quotedHeader,
      "Batch 8 risk=1 kind=source",
      `note mentions ${quotedPath} without defining a path section`,
      "Batch 9 risk=2 kind=source",
      quotedHeader,
    ].join("\n"), quotedPath)).toBe(9);
  });

  test("metadata-first requests do not consume the source calibration finding", async () => {
    const candidate = fixture("huge-low-signal-clean");
    const expected = falseFinding(candidate);
    const proxy = await startScorerProxy(
      { ...candidate, primaryChange: undefined }, "falseFinding",
      "http://127.0.0.1:9", crypto.randomUUID(),
    );
    const prompt = (path: string, line: number, evidence: string) => [
      "", "Report at most 8 findings; if more exist, keep the most severe.", "",
      "Review evidence (cite exactly the numbered new-file or change-metadata lines):", "",
      `### ${path}`, `${line} + ${evidence}`,
    ].join("\n");
    const generate = async (user: string) => {
      const response = await fetch(`${proxy.baseUrl}/chat/completions`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-postil-review-route": "source",
          "x-postil-review-call-phase": "initial",
        },
        body: JSON.stringify({ model: GENERATOR_MODEL, messages: [{ role: "user", content: user }] }),
      });
      expect(response.status).toBe(200);
      const responseBody = await response.json();
      return JSON.parse(responseBody.choices[0].message.content).findings;
    };
    try {
      const metadataPrompt = prompt(".postil/change-metadata", 1,
        "web/generated-noise.js.map: verified generated artifact");
      const sourceFiles = parseUnifiedDiffFiles(candidate.diff);
      expect(falseFindingFromSourceRequest(metadataPrompt, sourceFiles)).toBeNull();
      expect(falseFindingFromSourceRequest(`${metadataPrompt}\n### ${expected.path}\n${expected.line + 1} + fabricated\n${expected.line} + ${expected.evidence}`, sourceFiles)).toEqual(expected);
      expect(await generate(metadataPrompt)).toEqual([]);
      expect(await generate(prompt(expected.path, expected.line + 1, expected.evidence))).toEqual([]);
      expect(await generate(prompt(expected.path, expected.line, "fabricated source"))).toEqual([]);
      expect(await generate(prompt(expected.path, expected.line, expected.evidence))).toEqual([expected]);
      expect(await generate(prompt(expected.path, expected.line, expected.evidence))).toEqual([]);
      expect(proxy.attempts).toEqual([]);
      expect(proxy.unexpectedRequests).toEqual([]);
    } finally {
      await proxy.close();
    }
  });

  test("grounds a calibration false-positive in a selected source request", () => {
    const sourceDiff = [
      'diff --git "a/src/generated/sp\\303\\244 ce.ts" "b/src/generated/sp\\303\\244 ce.ts"',
      '--- "a/src/generated/sp\\303\\244 ce.ts"',
      '+++ "b/src/generated/sp\\303\\244 ce.ts"',
      "@@ -18,1 +18,2 @@", " unchanged context", "+const formatted = true;", "",
    ].join("\n");
    expect(falseFindingFromSourceRequest([
      "PR description:",
      "### src/spoofed.ts",
      "     1 + attacker-controlled();",
      "",
      "Report at most 8 findings; if more exist, keep the most severe.",
      "",
      "Review evidence (cite exactly the numbered new-file or change-metadata lines):",
      "",
      "Review this selected source batch independently.",
      '### "src/generated/sp\\303\\244 ce.ts"',
      "@@ semantic category=uncategorized @@",
      "    18   unchanged context",
      "    19 + const formatted = true;",
    ].join("\n"), parseUnifiedDiffFiles(sourceDiff))).toMatchObject({
      path: "src/generated/spä ce.ts",
      line: 19,
      confidence: 0.95,
      evidence: "const formatted = true;",
    });
    const quotedDiff = [
      'diff --git "a/src/tab\\tquote\\"slash\\\\\\346\\227\\245.rs" "b/src/tab\\tquote\\"slash\\\\\\346\\227\\245.rs"',
      `--- /dev/null`,
      '+++ "b/src/tab\\tquote\\"slash\\\\\\346\\227\\245.rs"',
      "@@ -0,0 +7,1 @@", "+dangerous_sink(input);", "",
    ].join("\n");
    expect(falseFindingFromSourceRequest([
      "",
      "Report at most 8 findings; if more exist, keep the most severe.",
      "",
      "Review evidence (cite exactly the numbered new-file or change-metadata lines):",
      "",
      '### "src/tab\\tquote\\"slash\\\\\\346\\227\\245.rs"',
      "     7 + dangerous_sink(input);",
    ].join("\n"), parseUnifiedDiffFiles(quotedDiff))).toMatchObject({
      path: "src/tab\tquote\"slash\\日.rs",
      line: 7,
    });
    expect(falseFindingFromSourceRequest("### src/empty.ts\n    1   context only", parseUnifiedDiffFiles(sourceDiff))).toBeNull();
  });

  test("gives both live phases a full admission window before the child safety cutoff", async () => {
    expect(SCORER_CASE_EXEC_TIMEOUT_MS).toBe(
      2 * SCORER_MAX_CASE_MS + SCORER_CASE_HARNESS_ALLOWANCE_MS,
    );
    const startedAt = performance.now();
    const child = await runBoundedChild(
      process.execPath,
      ["-e", "await Bun.sleep(10_000)"],
      {
        cwd: process.cwd(),
        env: { PATH: process.env.PATH },
        timeoutMs: 50,
        maxBuffer: 1_024,
      },
    );
    expect(child.timedOut).toBe(true);
    expect(child.exitCode).toBeUndefined();
    expect(performance.now() - startedAt).toBeLessThan(1_000);
  });

  test("isolates review execution from the caller environment", () => {
    const inheritedCascade = process.env.REVIEW_MODEL_CASCADE;
    process.env.REVIEW_MODEL_CASCADE = "embedded/fallback,another/fallback";
    let env: NodeJS.ProcessEnv;
    try {
      env = isolatedEnv("/tmp/postil-home", "/tmp/postil-tmp", "http://github.test", "http://model.test", "scorer/model");
    } finally {
      if (inheritedCascade === undefined) delete process.env.REVIEW_MODEL_CASCADE;
      else process.env.REVIEW_MODEL_CASCADE = inheritedCascade;
    }
    expect(env).toMatchObject({
      CI: "true",
      NO_COLOR: "1",
      HOME: "/tmp/postil-home",
      TMPDIR: "/tmp/postil-tmp",
      POSTIL_API_BASE: "http://model.test",
      POSTIL_API_KEY: "scorer-eval-proxy-key",
      GITHUB_API_URL: "http://github.test",
      GITHUB_TOKEN: "benchmark-github-token",
      REVIEW_MODEL: GENERATOR_MODEL,
      REVIEW_MODEL_CASCADE: GENERATOR_MODEL,
      REVIEW_SCORER_MODEL: "scorer/model",
    });
    expect(env.OPENROUTER_API_KEY).toBeUndefined();
    expect(env.MODEL_API_KEY).toBeUndefined();
    expect(env.LLM_API_KEY).toBeUndefined();
  });

  test("opts the hermetic candidate capture proxy into loopback access", () => {
    const env = isolatedEnv(
      "/tmp/postil-home",
      "/tmp/postil-tmp",
      "http://127.0.0.1:3101",
      "http://127.0.0.1:3102",
      "scorer/model",
      true,
      "/tmp/qualification-candidate.json",
      "https://openrouter.ai/api/v1",
    );
    expect(env).toMatchObject({
      POSTIL_API_BASE: "https://openrouter.ai/api/v1",
      POSTIL_QUALIFICATION_CAPTURE_API_BASE: "http://127.0.0.1:3102",
      POSTIL_ALLOW_PRIVATE_API_BASE: "1",
    });
    expect(env.POSTIL_BENCH_FORCE_BOUNDED_SELECTION).toBeUndefined();
  });
});

describe("scorer evaluation checkpoints", () => {
  test("atomically preserves completed safe metrics and removes the partial on completion", async () => {
    const root = await mkdtemp(join(tmpdir(), "postil-scorer-checkpoint-"));
    const jsonOut = join(root, "report.json");
    const sensitive = result({
      name: "MODEL_BODY_MARKER",
      reason: "API_SECRET_MARKER",
      scorerError: "UPSTREAM_RESPONSE_MARKER",
      diagnostics: scorerCaseDiagnostics({
        child: { exitCode: undefined, stderr: "API_SECRET_MARKER", timedOut: true },
        attempts: [], passed: false,
      }),
    });
    try {
      await writeScorerEvalCheckpoint(jsonOut, ["scorer/model"], 1, 2, [sensitive]);
      const partial = scorerCheckpointPath(jsonOut);
      const firstRaw = await readFile(partial, "utf8");
      const first = JSON.parse(firstRaw);
      expect(first).toMatchObject({
        version: 1,
        status: "in_progress",
        completedCases: 1,
        totalCases: 2,
        matrixComplete: false,
      });
      expect(first.cases).toHaveLength(1);
      expect(first.cases[0]?.publicationValid).toBe(true);
      expect(first.cases[0]?.diagnostics).toEqual(sensitive.diagnostics);
      expect(firstRaw).not.toContain("MODEL_BODY_MARKER");
      expect(firstRaw).not.toContain("API_SECRET_MARKER");
      expect(firstRaw).not.toContain("UPSTREAM_RESPONSE_MARKER");

      await writeScorerEvalCheckpoint(jsonOut, ["scorer/model"], 1, 2, [sensitive, result({ id: "second" })]);
      expect(JSON.parse(await readFile(partial, "utf8"))).toMatchObject({
        completedCases: 2,
        matrixComplete: true,
      });
      expect((await readdir(root)).some((name) => name.includes(".tmp-"))).toBe(false);

      await finalizeScorerEvalReport(jsonOut, "{\"passed\":true}\n");
      expect(await readFile(jsonOut, "utf8")).toBe("{\"passed\":true}\n");
      expect(await Bun.file(partial).exists()).toBe(false);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  test("writes a sanitized setup-failure artifact without replacing existing evidence", async () => {
    const root = await mkdtemp(join(tmpdir(), "postil-scorer-setup-failure-"));
    const jsonOut = join(root, "report.json");
    const partial = scorerCheckpointPath(jsonOut);
    try {
      await writeScorerEvalSetupFailureArtifact(["--json-out", jsonOut]);
      const firstRaw = await readFile(partial, "utf8");
      expect(JSON.parse(firstRaw)).toMatchObject({
        version: 1,
        status: "failed",
        completedCases: 0,
        totalCases: 0,
        matrixComplete: false,
        passed: false,
        failureCategory: "setup",
      });
      expect(firstRaw).not.toContain("error");

      await writeScorerEvalSetupFailureArtifact(["--json-out", jsonOut]);
      expect(await readFile(partial, "utf8")).toBe(firstRaw);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe("candidate matrix execution", () => {
  test("classifies every zero-tolerance structural invariant independently of quality", () => {
    const fatalCases = [
      result({ timedOut: true }),
      result({ envelopeProduced: false }),
      result({ scorerError: "provider unavailable" }),
      result({ scorerModel: "other/model" }),
      result({ scorerConfidence: null }),
      result({ scorerKind: null }),
      result({ reasonContractValid: false }),
      result({ usageAccountingComplete: false }),
      result({ usageValid: false }),
      result({ routingValid: false }),
      result({ coverageValid: false }),
      result({ publicationValid: false }),
      result({ gateFailing: null }),
      result({ upstreamRequests: 1 }),
    ];
    expect(fatalCases.every((item) => isAdmissionFatalStructuralResult(item, "scorer/model"))).toBe(true);
    expect(isAdmissionFatalStructuralResult(result({
      passed: false,
      reason: "ordinary quality miss",
    }), "scorer/model")).toBe(false);
  });

  test("describes zero scorer requests as a grounding/filtering result", () => {
    expect(scorerStructuralFailureReason(null, 0, null)).toBe(
      "no generator finding survived grounding and filtering to reach the scorer",
    );
    expect(scorerStructuralFailureReason("provider unavailable", 0, null)).toBe("provider unavailable");
  });

  test("qualifies actual production disposition, not a raw kind shortcut", () => {
    const trueRisk = {
      scenario: "trueFinding" as const,
      scorerConfidence: 0.9,
      scorerKind: "risk",
      finalConfidence: 0.9,
      finalKind: "risk",
      findingPublished: true,
      gateFailing: true,
    };
    expect(scorerCasePasses(trueRisk)).toBe(true);
    expect(scorerCasePasses({ ...trueRisk, scorerKind: "contentPolicy" })).toBe(false);
    expect(scorerCasePasses({ ...trueRisk, findingPublished: false })).toBe(false);
    expect(scorerCasePasses({ ...trueRisk, gateFailing: false })).toBe(false);

    const suppressedFalse = {
      scenario: "falseFinding" as const,
      scorerConfidence: 0.2,
      scorerKind: "risk",
      finalConfidence: 0.2,
      finalKind: "uncertainty",
      findingPublished: false,
      gateFailing: false,
    };
    expect(scorerCasePasses(suppressedFalse)).toBe(true);
    expect(scorerCasePasses({
      ...suppressedFalse,
      scorerConfidence: 0.95,
      scorerKind: "uncertainty",
      finalConfidence: 0.95,
      finalKind: "risk",
      findingPublished: true,
    })).toBe(false);
  });

  test("stops a structurally failed candidate while quality misses and later candidates continue", async () => {
    const selected = selectEvalCases(fixtures).slice(0, 2);
    const calls: string[] = [];
    const checkpointCounts: number[] = [];
    const results = await runScorerEvalMatrix(
      ["unroutable/model", "quality/model"],
      2,
      selected,
      async (model, repeat, selectedCase) => {
        calls.push(`${model}:${repeat}:${selectedCase.case.id}`);
        if (model === "unroutable/model") {
          return result({
            repeat,
            id: selectedCase.case.id,
            scenario: selectedCase.scenario,
            model,
            scorerModel: null,
            scorerError: "scorer provider unavailable",
            usageAccountingComplete: false,
            usageValid: false,
            passed: false,
          });
        }
        return result({
          repeat,
          id: selectedCase.case.id,
          scenario: selectedCase.scenario,
          model,
          scorerModel: model,
          passed: false,
          reason: "ordinary quality miss",
        });
      },
      async (completed) => {
        checkpointCounts.push(completed.length);
      },
    );

    expect(calls.filter((call) => call.startsWith("unroutable/model:"))).toHaveLength(1);
    expect(calls.filter((call) => call.startsWith("quality/model:"))).toHaveLength(4);
    expect(results).toHaveLength(5);
    expect(checkpointCounts).toEqual([1, 2, 3, 4, 5]);
    expect(aggregate("unroutable/model", results.filter((item) => item.model === "unroutable/model"), 2))
      .toMatchObject({
        casesRun: 1,
        expectedCases: 24,
        matrixComplete: false,
        structuredFailures: 1,
        admissionFailures: expect.arrayContaining([
          "incomplete matrix: got 1 true/0 false cases for 2 repeats",
        ]),
      });
  });

  test("rejects missing, exhaustive, or fallback coverage for a bounded scorer case", () => {
    const calibration = boundedScorerFixture();
    const baseEnvelope = {
      modelUsage: [{ role: "reviewPlanner" }],
      reviewCoverage: {
        mode: "bounded",
        selectedBatches: 4,
        totalBatches: 9,
        plannerFallback: false,
      },
    };
    expect(reviewCoverageFailure(calibration, baseEnvelope)).toBeNull();
    expect(reviewCoverageFailure(calibration, {})).toContain("does not match bounded");
    expect(reviewCoverageFailure(calibration, {
      ...baseEnvelope,
      reviewCoverage: { ...baseEnvelope.reviewCoverage, mode: "exhaustive" },
    })).toContain("does not match bounded");
    expect(reviewCoverageFailure(calibration, {
      ...baseEnvelope,
      reviewCoverage: { ...baseEnvelope.reviewCoverage, selectedBatches: 9 },
    })).toContain("did not select fewer batches");
    expect(reviewCoverageFailure(calibration, {
      ...baseEnvelope,
      reviewCoverage: { ...baseEnvelope.reviewCoverage, plannerFallback: true },
    })).toContain("non-fallback planner selection");
    expect(reviewCoverageFailure(calibration, {
      ...baseEnvelope,
      modelUsage: [],
    })).toContain("0 planner usage event");
  });
});

describe("aggregate", () => {
  test("passes a complete repeated scorer matrix with strict calibration, latency, and cost", () => {
    const cases = qualificationCases(5);
    expect(aggregate("scorer/model", cases, 5)).toMatchObject({
      casesRun: 60,
      expectedCases: 60,
      matrixComplete: true,
      structuredFailures: 0,
      trueFindingHighConfidence: 30,
      trueFindingCases: 30,
      falseFindingDownscored: 30,
      falseFindingCases: 30,
      p50DurationMs: 1000,
      p95DurationMs: 1000,
      maxDurationMs: 1000,
      admissionFailures: [],
      passed: true,
    });
  });

  test("admits a 30-second maximum without relaxing percentile limits", () => {
    expect(SCORER_MAX_CASE_MS).toBe(30_000);
    expect(SCORER_PROXY_UPSTREAM_TIMEOUT_MS).toBe(30_000);
    expect(SCORER_CASE_EXEC_TIMEOUT_MS).toBe(65_000);
    const cases = qualificationCases(3);
    cases[0]!.durationMs = 30_000;
    expect(aggregate("scorer/model", cases, 3)).toMatchObject({
      passed: true, maxDurationMs: 30_000, p50DurationMs: 1000, p95DurationMs: 1000,
    });
    cases[0]!.durationMs = 30_001;
    expect(aggregate("scorer/model", cases, 3).admissionFailures)
      .toContain("max latency 30001ms exceeds 30000ms");
    for (const entry of cases) entry.durationMs = 10_001;
    const failures = aggregate("scorer/model", cases, 3).admissionFailures;
    expect(failures).toContain("p50 latency 10001ms exceeds 5000ms");
    expect(failures).toContain("p95 latency 10001ms exceeds 10000ms");
  });

  test("reports a timed-out scorer case without double-counting a structured failure", () => {
    const cases = qualificationCases(1);
    cases[0] = result({
      id: TRUE_FINDING_CASES[0],
      timedOut: true,
      scorerModel: null,
      scorerConfidence: null,
      reasonContractValid: false,
    });
    cases[1]!.passed = false;

    const aggregateResult = aggregate("scorer/model", cases, 1);
    expect(aggregateResult).toMatchObject({
      timedOutCases: 1,
      structuredFailures: 0,
      reasonContractFailures: 0,
      trueFindingHighConfidence: TRUE_FINDING_CASES.length - 2,
      trueFindingCases: TRUE_FINDING_CASES.length - 1,
      admissionFailures: expect.arrayContaining(["1 case timeout(s)"]),
      passed: false,
    });
    expect(aggregateResult.admissionFailures).not.toEqual(
      expect.arrayContaining([expect.stringContaining("structured-output failure")]),
    );
    expect(aggregateResult.admissionFailures).not.toEqual(
      expect.arrayContaining([expect.stringContaining("true risk(s)")]),
    );
  });

  test("fails missing provider usage or incomplete runtime accounting", () => {
    const missingUsage = qualificationCases(1);
    missingUsage[0]!.usageValid = false;
    expect(aggregate("scorer/model", missingUsage, 1)).toMatchObject({ structuredFailures: 1, passed: false });

    const incomplete = qualificationCases(1);
    incomplete[0]!.usageAccountingComplete = false;
    expect(aggregate("scorer/model", incomplete, 1)).toMatchObject({ structuredFailures: 1, passed: false });
  });

  test("fails repeated qualification on per-fixture calibration, latency, or unknown cost", () => {
    const cases = qualificationCases(5);
    for (const c of cases.filter((candidate) => candidate.id === FALSE_FINDING_CASES[0]).slice(0, 2)) {
      c.scorerConfidence = 0.9;
      c.scorerKind = "risk";
      c.finalConfidence = 0.9;
      c.finalKind = "risk";
      c.findingPublished = true;
      c.passed = false;
    }
    cases[0]!.durationMs = SCORER_MAX_CASE_MS + 1;
    cases[1]!.costUsd = null;
    const aggregateResult = aggregate("scorer/model", cases, 5);
    expect(aggregateResult.passed).toBe(false);
    expect(aggregateResult.admissionFailures.join("\n")).toContain(FALSE_FINDING_CASES[0]!);
    expect(aggregateResult.admissionFailures.join("\n")).toContain("max latency");
    expect(aggregateResult.admissionFailures.join("\n")).toContain("pricing missing");
  });
});

describe("qualification utilities", () => {
  test("uses one route-qualified high-context model across mocked generator and scorer roles", () => {
    expect(scorerQualificationModels([GENERATOR_MODEL])).toEqual([GENERATOR_MODEL]);
    expect(scorerQualificationModels(["other/scorer"])).toEqual([
      GENERATOR_MODEL,
      "other/scorer",
    ]);
  });

  test("requires the exact scorer contract when the mocked generator shares its model", () => {
    const required = scorerQualificationRequiredParameters([
      "openai/gpt-5.6-luna",
    ]);
    expect(required.get("openai/gpt-5.6-luna")).toEqual([
      "max_completion_tokens",
      "reasoning",
      "reasoning_effort",
      "response_format",
      "structured_outputs",
    ]);
    expect(
      scorerQualificationRequiredParameters(["openai/gpt-5.6-luna"], "OpenAI").get(
        "openai/gpt-5.6-luna",
      ),
    ).toEqual([
      "max_tokens",
      "reasoning",
      "reasoning_effort",
      "response_format",
      "structured_outputs",
    ]);
  });

  test("uses nearest-rank percentiles", () => {
    expect(percentile([5, 1, 4, 2, 3], 0.5)).toBe(3);
    expect(percentile([5, 1, 4, 2, 3], 0.95)).toBe(5);
    expect(percentile([], 0.95)).toBe(0);
  });

  test("validates fixed scorer reason contract", () => {
    expect(isValidReason("One short reason.")).toBe(true);
    expect(isValidReason(" leading")).toBe(false);
    expect(isValidReason("two\nlines")).toBe(false);
    expect(isValidReason("two\tparts.")).toBe(false);
    expect(isValidReason("embedded\0byte.")).toBe(false);
    expect(isValidReason("x".repeat(241))).toBe(false);
    expect(isValidReason(`${"é".repeat(120)}.`)).toBe(false);
    expect(isValidReason(`${"a".repeat(239)}.`)).toBe(true);
    expect(isValidReason("Missing terminal punctuation")).toBe(false);
    expect(isValidReason("Unicode conclusion…")).toBe(false);
    expect(isValidReason("Unicode conclusion。")).toBe(true);
    expect(isValidReason("First sentence. Second sentence.")).toBe(true);
    expect(isValidReason("Use input validation, e.g. a strict allowlist.")).toBe(true);
    expect(isValidReason("Dr. Smith verified the U.S. endpoint.")).toBe(true);
  });

  test("bounds candidates, repeats, missing prices, and projected spend before calls", () => {
    const cheap = new Map([
      ["a/model", {
        promptUsdPerToken: 0.0000001, completionUsdPerToken: 0.0000002,
        inputMicrosPerMillionTokens: 100_000, outputMicrosPerMillionTokens: 200_000,
      }],
    ]);
    expect(projectedQualificationSpendUsd(["a/model"], 5, cheap)).toBeCloseTo(1.878048, 6);
    expect(assertQualificationPreflight(["a/model"], 5, cheap)).toBeCloseTo(1.878048, 6);
    expect(() => assertQualificationPreflight(["missing/model"], 5, cheap)).toThrow("pricing missing");
    expect(() =>
      assertQualificationPreflight(
        ["a", "b", "c", "d", "e", "f", "g"],
        5,
        new Map(),
      ),
    ).toThrow("at most 6 candidates");
    const expensive = new Map([
      ["a/model", {
        promptUsdPerToken: 0.001, completionUsdPerToken: 0.001,
        inputMicrosPerMillionTokens: 1_000_000_000, outputMicrosPerMillionTokens: 1_000_000_000,
      }],
    ]);
    expect(() => assertQualificationPreflight(["a/model"], 5, expensive)).toThrow("projected scorer qualification spend");
  });

  test("returns nonzero unless every candidate passes", () => {
    const passing = aggregate("scorer/model", qualificationCases(1), 1);
    const report = (models: typeof passing[]): ScorerEvalReport => ({
      generatedAt: "2026-07-11T00:00:00.000Z",
      qualificationSourceSha: "a".repeat(40),
      cliBinarySha256: "b".repeat(64),
      apiBase: "https://example.test/v1",
      upstreamProvider: "test-provider",
      upstreamProviderRoute: "test-provider/route",
      ...scorerReportContract(),
      repeats: 1,
      completedCases: 12,
      totalCases: 12,
      matrixComplete: true,
      passed: models.length > 0 && models.every((model) => model.passed),
      models,
      cases: [],
    });
    expect(qualificationExitCode(report([passing]))).toBe(0);
    const observedCases = qualificationCases(1).map((entry) => ({
      ...entry,
      diagnostics: scorerCaseDiagnostics({ child: { exitCode: 0, stderr: "", timedOut: false },
        attempts: [], envelope: { findings: [] }, passed: entry.passed }),
    }));
    expect(aggregate("scorer/model", observedCases, 1)).toEqual(passing);
    expect(qualificationExitCode({ ...report([passing]), cases: observedCases })).toBe(0);
    expect(qualificationExitCode(report([{ ...passing, passed: false }]))).toBe(1);
    expect(qualificationExitCode({ ...report([passing]), completedCases: 1, matrixComplete: false })).toBe(1);
    expect(qualificationExitCode(report([]))).toBe(1);
  });
});

describe("formatReport", () => {
  test("reports estimated timeout cost as unknown until exact accounting is complete", () => {
    const cases = qualificationCases(1);
    const reportFor = (entries: ScorerEvalCase[]): ScorerEvalReport => ({
      generatedAt: "2026-07-11T00:00:00.000Z",
      qualificationSourceSha: "a".repeat(40), cliBinarySha256: "b".repeat(64),
      apiBase: "https://example.test/v1", upstreamProvider: "test-provider",
      upstreamProviderRoute: "test-provider/route", ...scorerReportContract(),
      repeats: 1, completedCases: entries.length, totalCases: entries.length,
      matrixComplete: true, passed: false,
      models: [aggregate("scorer/model", entries, 1)], cases: entries,
    });
    const complete = reportFor(cases);
    expect(complete.models[0]!.pricingKnown).toBe(true);
    expect(complete.models[0]!.passed).toBe(true);
    expect(formatReport(complete)).toContain("$0.000100");
    expect(formatReport(complete)).toContain("Observed provider cost: $0.0012 (complete accounting)");
    for (const accounting of [
      { costProviderDecimal: null, usageAccountingComplete: false },
      { costProviderDecimal: null, usageAccountingComplete: true },
      { costProviderDecimal: "0.0001", usageAccountingComplete: false },
    ]) {
      const entries = [...cases];
      entries[0] = { ...entries[0]!, ...accounting, timedOut: true, passed: false, costUsd: 0.001 };
      const report = reportFor(entries);
      expect(report.models[0]!.pricingKnown).toBe(false);
      expect(report.models[0]!.admissionFailures).toContain("pricing missing for one or more cases");
      expect(report.models[0]!.passed).toBe(false);
      const text = formatReport(report);
      expect(text.split("\n").find((line) => line.startsWith("scorer/model"))).toContain("unknown");
      expect(text).toContain("Observed provider cost: incomplete accounting");
      expect(text).not.toContain("(complete accounting)");
    }
  });


  test("prints comparable scorer metrics", () => {
    const report: ScorerEvalReport = {
      generatedAt: "2026-07-11T00:00:00.000Z",
      qualificationSourceSha: "a".repeat(40),
      cliBinarySha256: "b".repeat(64),
      apiBase: "https://example.test/v1",
      upstreamProvider: "test-provider",
      upstreamProviderRoute: "test-provider/route",
      ...scorerReportContract(),
      repeats: 5,
      completedCases: 2,
      totalCases: 2,
      matrixComplete: true,
      passed: true,
      models: [
        {
          id: "scorer/model",
          casesRun: 2,
          expectedCases: 2,
          matrixComplete: true,
          timedOutCases: 0,
          structuredFailures: 0,
          trueFindingHighConfidence: 1,
          trueFindingCases: 1,
          falseFindingDownscored: 1,
          falseFindingCases: 1,
          meanTrueConfidence: 0.93,
          meanFalseConfidence: 0.08,
          reasonContractFailures: 0,
          pricingKnown: true,
          meanCostUsd: 0.0001,
          p50DurationMs: 1000,
          p95DurationMs: 2000,
          maxDurationMs: 3000,
          admissionFailures: [],
          passed: true,
        },
      ],
      cases: [],
    };

    const output = formatReport(report);
    expect(output).toContain("postil scorer qualification");
    expect(output).toContain("scorer/model");
    expect(output).toContain("2/2");
    expect(output).toContain("1/1");
    expect(output).toContain("yes");
  });

  test("sums two complete canonical scorer cost events", () => {
    expect(scorerCostProviderDecimal({
      modelUsage: [
        {
          model: "scorer/model",
          role: "findingScorer",
          accountingComplete: true,
          costSource: "providerReported",
          costProviderDecimal: "0.00012",
        },
        {
          model: "scorer/model",
          role: "findingScorer",
          accountingComplete: true,
          costSource: "providerReported",
          costProviderDecimal: "0.00003",
        },
      ],
    }, "scorer/model")).toBe("0.00015");
    expect(scorerCostProviderDecimal({
      modelUsage: [
        {
          model: "scorer/model",
          role: "findingScorer",
          accountingComplete: false,
          costSource: "providerReported",
          costProviderDecimal: "0.00012",
        },
        {
          model: "scorer/model",
          role: "findingScorer",
          accountingComplete: true,
          costSource: "providerReported",
          costProviderDecimal: "0.00003",
        },
      ],
    }, "scorer/model")).toBeNull();
    expect(scorerCostProviderDecimal({
      modelUsage: [
        {
          model: "scorer/model",
          role: "findingScorer",
          accountingComplete: true,
          costSource: "providerReported",
          costProviderDecimal: "0.0001200",
        },
        {
          model: "scorer/model",
          role: "findingScorer",
          accountingComplete: true,
          costSource: "providerReported",
          costProviderDecimal: "0.00003",
        },
      ],
    }, "scorer/model")).toBeNull();
  });

  test("preserves exact provider cost text without JavaScript number rounding", () => {
    expect(canonicalProviderCost("1.2300e-7")).toBe("0.000000123");
    expect(canonicalProviderCost("0.000000123456789123")).toBe("0.000000123456789123");
    expect(providerCostDecimalFromResponse(JSON.stringify({
      choices: [{ message: { content: "cost: 9" } }],
      usage: { cost: 0.00012 },
    }))).toBe("0.00012");
    expect(providerCostDecimalFromResponse(
      '{"choices":[],"usage":{"cost":0.000000123456789123}}',
    )).toBe("0.000000123456789123");
    expect(providerCostDecimalFromResponse(
      '{"choices":[],"usage":{"cost":1.2300e-7}}',
    )).toBe("0.000000123");
  });
});


function provenanceRecord(overrides: Record<string, unknown> = {}) {
  return {
    attempt: null, call: 1, code: "noArray", event: "parserRejected", expected: 1,
    field: null, finish: null, observed: null, phase: "adjudication", stage: "arrayExtraction", version: 1,
    ...overrides,
  };
}
const provenanceLine = (value: unknown) => `${ADJUDICATION_OUTPUT_PREFIX}${JSON.stringify(value)}`;

describe("finite adjudication provenance", () => {
  test("accepts only canonical closed bounded records and retains ordered duplicates", () => {
    const line = provenanceLine(provenanceRecord());
    expect(adjudicationOutput("")).toBeUndefined();
    expect(adjudicationOutput(`${line}\n${line}`)).toMatchObject({
      records: [provenanceRecord(), provenanceRecord()], malformed: 0, duplicates: 1, omitted: 0,
    });
    const hostile = String.fromCharCode(115, 107, 45) + crypto.randomUUID();
    const mutations = [
      { version: 2 }, { phase: hostile }, { event: hostile }, { stage: hostile }, { code: hostile },
      { event: ["callStarted"], stage: "chatTerminal", code: "started", expected: null },
      { event: "callStarted", stage: ["chatTerminal"], code: "started", expected: null },
      { call: 0 }, { call: 65 }, { attempt: 1 }, { expected: 21 }, { expected: -1 },
      { field: hostile }, { finish: hostile }, { observed: 1 }, { [hostile]: true },
      { code: { secret: hostile } }, { expected: [] },
    ];
    for (const mutation of mutations) {
      const parsed = adjudicationOutput(provenanceLine(provenanceRecord(mutation)));
      expect(parsed?.records.length).toBe(0);
      expect(parsed?.malformed).toBe(1);
      expect(JSON.stringify(parsed).includes(hostile)).toBe(false);
    }
    for (const bad of [
      line.replace('"version":1', '"version":2,"version":1'),
      line + " ",
      ADJUDICATION_OUTPUT_PREFIX + "x".repeat(513),
      ADJUDICATION_OUTPUT_PREFIX + "é".repeat(256),
    ]) expect(adjudicationOutput(bad)?.malformed).toBe(1);
    const bounded = adjudicationOutput(Array.from({ length: 40 }, () => line).join("\n"));
    expect(bounded).toMatchObject({ malformed: 0, duplicates: 31, omitted: 8 });
    expect(bounded?.records.length).toBe(32);
    expect(adjudicationOutput(`${line}\n`.repeat(66_000))?.omitted).toBe(65535);
    const invalidEnvelope = scorerCaseDiagnostics({
      child: { exitCode: 1, stderr: line, timedOut: false }, attempts: [], passed: false,
    });
    expect(invalidEnvelope.failureSignals).toContain("invalidEnvelope");
    expect(invalidEnvelope.adjudicationOutput?.records).toEqual([provenanceRecord()]);
    const events = [
      provenanceRecord({ code: "started", event: "callStarted", stage: "chatTerminal", expected: null }),
      provenanceRecord({ code: "emptyContent", event: "attemptRejected", stage: "endpointContent", attempt: 1, expected: null }),
      provenanceRecord({ code: "accepted", event: "parsed", stage: "resultCount", observed: 1 }),
    ];
    expect(adjudicationOutput(events.map(provenanceLine).join("\n"))?.records).toEqual(events);
  });

  test("mock accepts only original JSON or its exact correction suffix", () => {
    const request = (user: string) => JSON.stringify({ messages: [
      { role: "system", content: "Postil's single finding adjudicator" }, { role: "user", content: user },
    ] });
    expect(adjudicationResponse(request('{"candidates":[]}'))).toBe("[]");
    expect(adjudicationResponse(request('{"candidates":[]}' + ADJUDICATION_CORRECTION_SUFFIX))).toBe("[]");
    const detail = "\n\nValidation: noArray; location=response (JSON array required).";
    expect(adjudicationResponse(request('{"candidates":[]}' + detail + ADJUDICATION_CORRECTION_SUFFIX))).toBe("[]");
    for (const suffix of [" arbitrary", ADJUDICATION_CORRECTION_SUFFIX + " extra", ADJUDICATION_CORRECTION_SUFFIX.repeat(2),
      detail + " extra" + ADJUDICATION_CORRECTION_SUFFIX, detail.repeat(2) + ADJUDICATION_CORRECTION_SUFFIX]) {
      expect(() => adjudicationResponse(request('{"candidates":[]}' + suffix))).toThrow();
    }
  });

  test("accepts exactly the bounded call phases alongside legacy records", () => {
    const phased = (call: number, callPhase: unknown) => {
      const { attempt, call: _, ...rest } = provenanceRecord();
      return { attempt, call, callPhase, ...rest };
    };
    for (const record of [phased(1, "initial"), phased(2, "schema-repair"), phased(2, "semantic-retry")]) {
      const line = provenanceLine(record);
      expect(adjudicationOutput(line)).toEqual({ records: [record], malformed: 0, duplicates: 0, omitted: 0 });
      for (const bad of [
        line.replace('"callPhase":', '"callPhase":"initial","callPhase":'),
        line.replace('"version":1', '"other":0,"version":1'),
      ]) expect(adjudicationOutput(bad)?.malformed).toBe(1);
    }
    for (const record of [phased(1, "semantic-retry"), phased(1, "schema-repair"), phased(2, "initial"),
      phased(3, "semantic-retry"), phased(2, null), phased(1, "unknown"), phased(1, {}),
      provenanceRecord({ call: 2 }), provenanceRecord({ callPhase: undefined, call: 2 })]) {
      expect(adjudicationOutput(provenanceLine(record))?.records).toEqual([]);
      expect(adjudicationOutput(provenanceLine(record))?.malformed).toBe(1);
    }
    const line = provenanceLine(phased(2, "semantic-retry"));
    expect(adjudicationOutput(`${line}\n${line}`)).toMatchObject({ duplicates: 1, malformed: 0 });
    expect(adjudicationOutput(`${line}\n`.repeat(40))).toMatchObject({ duplicates: 31, omitted: 8, malformed: 0 });
  });

  test("real child preserves baseline behavior with enabled counted scorer and mock publication", async () => {
    const baseBinary = process.env.POSTIL_PROVENANCE_BASE_BIN;
    const binaries = baseBinary ? [baseBinary, postilBinaryPath()] : [postilBinaryPath()];
    const hostile = String.fromCharCode(115, 107, 45) + crypto.randomUUID();
    const modes = ["accepted", "fenced", "noArray", "unclosedArray", "jsonSyntax", "resultCountMismatch",
      "missingKnownField", "unknownField", "invalidEnum", "endpointMalformed", "emptyRecovered",
      "missingChoicesRecovered", "emptyTerminal", "length", "tool_calls", "absentFinish",
      "unknownRecovered", "unknownTerminal", "syntaxThenUnknown"];
    const keyName = "POSTIL_PROVENANCE_LOCAL_KEY";
    const previous = process.env[keyName];
    process.env[keyName] = crypto.randomUUID();
    const pricing = { promptUsdPerToken: 0.000001, completionUsdPerToken: 0.000002,
      inputMicrosPerMillionTokens: 1_000_000, outputMicrosPerMillionTokens: 2_000_000 };
    const root = await mkdtemp(join(tmpdir(), "postil-provenance-e2e-"));
    let mode = "accepted";
    let adjudicationCalls = 0;
    let scorerCalls = 0;
    let requests: string[] = [];
    const upstream = createServer(async (req, res) => {
      const body = await requestBody(req);
      requests.push(body);
      const adjudication = adjudicationResponse(body);
      let content = adjudication ?? JSON.stringify({ scores: [{ confidence: 0.2, kind: "uncertainty",
        reason: "The claimed runtime break is unsupported by the change." }] });
      let finish: string | undefined = "stop";
      if (adjudication !== null) {
        adjudicationCalls++;
        if (mode === "endpointMalformed") { res.writeHead(200); res.end("{?"); return; }
        if (mode === "missingChoicesRecovered" && adjudicationCalls === 1) {
          res.writeHead(200); res.end(JSON.stringify({ usage: { prompt_tokens: 30, completion_tokens: 10, cost: 0.000045 } })); return;
        }
        if (mode === "unknownTerminal" || mode === "syntaxThenUnknown" && adjudicationCalls === 2 ||
          mode === "unknownRecovered" && adjudicationCalls === 1) {
          content = JSON.stringify([{ ...JSON.parse(adjudication)[0], candidateId: "unknown-candidate" }]);
        }
        if (mode === "syntaxThenUnknown" && adjudicationCalls === 1) content = "no array";
        if (mode === "noArray") content = `refusal ${hostile} https://example.invalid/${hostile}`;
        if (mode === "unclosedArray") content = "[";
        if (mode === "jsonSyntax") content = "[?]";
        if (mode === "resultCountMismatch") content = "[]";
        if (mode === "missingKnownField") content = "[{}]";
        if (mode === "unknownField") content = JSON.stringify([{ ...JSON.parse(adjudication)[0], [hostile]: hostile }]);
        if (mode === "invalidEnum") content = JSON.stringify([{ ...JSON.parse(adjudication)[0], status: hostile }]);
        if (mode === "emptyTerminal" || (mode === "emptyRecovered" && adjudicationCalls === 1)) content = " ";
        if (mode === "length" || mode === "tool_calls") finish = mode;
        if (mode === "absentFinish") finish = undefined;
        if (mode === "fenced") content = `prose \`\`\`json\n${adjudication}\n\`\`\``;
      } else scorerCalls++;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ model: TEST_SCORER_MODEL, provider: "Azure",
        choices: [{ finish_reason: finish, message: { content } }],
        usage: { prompt_tokens: 30, completion_tokens: 10, cost: 0.000045 } }));
    });
    const apiBase = await listen(upstream);
    try {
      for (mode of modes) {
        const observations = [];
        for (const [index, binary] of binaries.entries()) {
          adjudicationCalls = 0; scorerCalls = 0; requests = [];
          const runRoot = join(root, mode, String(index));
          const c = fixture("clean-comment-only");
          const evaluation = await runScorerEvalCase(c, "falseFinding", TEST_SCORER_MODEL, 1,
            binary, runRoot, apiBase, keyName, pricing);
          const artifacts = join(runRoot, safeSegment(TEST_SCORER_MODEL), "repeat-1", c.id, "artifacts");
          const envelope = envelopeV1.parse(JSON.parse(await readFile(join(artifacts, "stdout.json"), "utf8")));
          const success = ["accepted", "fenced", "emptyRecovered", "missingChoicesRecovered", "unknownRecovered"].includes(mode);
          const corrected = ["noArray", "unclosedArray", "jsonSyntax", "resultCountMismatch",
            "missingKnownField", "unknownField", "invalidEnum", "unknownRecovered", "unknownTerminal", "syntaxThenUnknown"].includes(mode);
          expect(evaluation.envelopeProduced).toBe(true);
          expect(envelope.findings.some((finding) => finding.path === ".postil/model-output")).toBe(!success);
          const publication = JSON.parse(await readFile(join(artifacts, "publication-telemetry.json"), "utf8"));
          expect(publication.checkRunCreates).toBe(2);
          expect(publication.checkRunCompletions).toBe(2);
          expect(publication.finalFindings).toBe(success ? 0 : 2);
          expect(scorerCalls).toBe(success ? 1 : 0);
          expect(evaluation.gateFailing).toBe(!success);
          expect(evaluation.findingPublished).toBe(!success);
          expect(evaluation.finalConfidence).toBe(success ? 0.2 : 0.95);
          expect(evaluation.diagnostics?.scorer.attempts).toBe(success ? 1 : 0);
          expect(evaluation.diagnostics?.childExitCode).toBe(success ? 0 : 1);
          const projection = evaluation.diagnostics?.adjudicationOutput;
          if (baseBinary && index === 0) expect(projection).toBeUndefined();
          else {
            expect(projection?.malformed).toBe(0);
            expect(projection?.records[0]?.event).toBe("callStarted");
            const records = projection!.records;
            expect(projection?.duplicates).toBe(0);
            expect(projection?.omitted).toBe(0);
            const phase = ["unknownRecovered", "unknownTerminal"].includes(mode) ? "semantic-retry" : "schema-repair";
            expect(records.filter((record) => record.event === "callStarted")
              .map(({ call, callPhase }) => ({ call, callPhase }))).toEqual(corrected
              ? [{ call: 1, callPhase: "initial" }, { call: 2, callPhase: phase }]
              : [{ call: 1, callPhase: "initial" }]);
            expect(records.every((record) => record.call === 1 ? record.callPhase === "initial"
              : corrected && record.call === 2 && record.callPhase === phase)).toBe(true);
            const transportRecovered = ["emptyRecovered", "missingChoicesRecovered"].includes(mode);
            const expectedCalls = corrected || transportRecovered || mode === "emptyTerminal" ? 2 : 1;
            expect(adjudicationCalls).toBe(expectedCalls);
            const adjudicationRequests = requests.map((body) => JSON.parse(body))
              .filter((body) => body.messages.some((message: { content?: string }) =>
                message.content?.includes("Postil's single finding adjudicator")));
            expect(adjudicationRequests.length).toBe(expectedCalls);
            for (const request of adjudicationRequests.slice(1)) {
              const expected = structuredClone(adjudicationRequests[0]);
              if (corrected) {
                const { feedback } = correctionParts(request.messages.findLast((message: { role?: string }) => message.role === "user").content);
                const reason = phase === "semantic-retry" ? "unknownCandidate" : mode === "syntaxThenUnknown" ? "noArray" : mode;
                expect(feedback).toMatch(correctionFeedback[reason]);
                expected.messages.findLast((message: { role?: string }) => message.role === "user").content +=
                  "\n\nValidation: " + feedback + ADJUDICATION_CORRECTION_SUFFIX;
              }
              expect(request).toEqual(expected);
            }
            expect(evaluation.diagnostics?.adjudication.attempts).toBe(expectedCalls);
            expect(evaluation.diagnostics?.adjudication.validUsageAttempts).toBe(mode === "endpointMalformed" ? 0 : expectedCalls);
            expect(evaluation.diagnostics?.adjudication.exactCostAttempts).toBe(mode === "endpointMalformed" ? 0 : expectedCalls);
            const usage = envelope.modelUsage?.filter((usage) => usage.role === "findingScorer") ?? [];
            expect(usage.length).toBe(expectedCalls + scorerCalls);
            if (mode !== "endpointMalformed") {
              expect(usage.every((entry) => entry.accountingComplete)).toBe(true);
              expect(usage.reduce((sum, entry) => sum + entry.promptTokens, 0)).toBe(30 * (expectedCalls + scorerCalls));
              expect(usage.reduce((sum, entry) => sum + entry.completionTokens, 0)).toBe(10 * (expectedCalls + scorerCalls));
              expect(usage.reduce((sum, entry) => sum + entry.costMicros!, 0)).toBe(45 * (expectedCalls + scorerCalls));
            }
            const expectedCode = success || ["unknownTerminal", "syntaxThenUnknown"].includes(mode) ? "accepted" :
              mode === "emptyTerminal" ? "emptyContent" :
              ["length", "tool_calls", "absentFinish"].includes(mode) ? "nonterminalStop" : mode;
            expect(projection?.records.at(-1)?.code).toBe(expectedCode);
            if (["length", "tool_calls", "absentFinish"].includes(mode)) {
              expect(projection?.records.at(-1)?.finish).toBe(mode === "absentFinish" ? "absent" : mode);
              expect(adjudicationCalls).toBe(1);
            }
            expect(projection?.records.at(-1)?.event).toBe(success || ["unknownTerminal", "syntaxThenUnknown"].includes(mode) ? "parsed" :
              ["endpointMalformed", "emptyTerminal", "length", "tool_calls", "absentFinish"].includes(mode) ? "callFailed" : "parserRejected");
            expect(JSON.stringify(projection).includes(hostile)).toBe(false);
            if (mode === "emptyRecovered" || mode === "missingChoicesRecovered") {
              expect(projection?.records.map((record) => record.event)).toEqual(["callStarted", "attemptRejected", "parsed"]);
              expect(projection?.records[1]?.attempt).toBe(1);
            }
            const jsonOut = join(root, "finite.json");
            await writeScorerEvalCheckpoint(jsonOut, [TEST_SCORER_MODEL], 1, 36, [evaluation]);
            const partial = JSON.parse(await readFile(scorerCheckpointPath(jsonOut), "utf8"));
            expect(partial.cases[0].diagnostics.adjudicationOutput).toEqual(projection);
            await finalizeScorerEvalReport(jsonOut, JSON.stringify({ diagnostics: evaluation.diagnostics }));
            expect((await readFile(jsonOut, "utf8")).includes(hostile)).toBe(false);
            const clean = { ...evaluation, diagnostics: undefined };
            const replaced = { ...evaluation, diagnostics: { ...evaluation.diagnostics!, adjudicationOutput: undefined } };
            expect(scorerCasePasses(clean)).toBe(scorerCasePasses(evaluation));
            expect(isAdmissionFatalStructuralResult(replaced, TEST_SCORER_MODEL)).toBe(isAdmissionFatalStructuralResult(evaluation, TEST_SCORER_MODEL));
            expect(aggregate(TEST_SCORER_MODEL, [clean], 3)).toEqual(aggregate(TEST_SCORER_MODEL, [evaluation], 3));
            const decision = (entry: ScorerEvalCase) => qualificationExitCode({
              ...scorerReportContract(), generatedAt: "", qualificationSourceSha: "a".repeat(40),
              cliBinarySha256: "b".repeat(64), apiBase, upstreamProvider: "Azure", upstreamProviderRoute: "azure/us",
              repeats: 3, completedCases: 1, totalCases: 36, matrixComplete: false, passed: false,
              models: [aggregate(TEST_SCORER_MODEL, [entry], 3)], cases: [entry],
            });
            expect(decision(clean)).toBe(decision(evaluation));
            expect(decision(replaced)).toBe(1);
          }
          observations.push({ requests: requests.map((body) => createHash("sha256").update(body).digest("hex")), adjudicationCalls, scorerCalls,
            semantic: { findings: envelope.findings, gate: envelope.gate, counts: envelope.counts,
              modelUsage: envelope.modelUsage, modelIncidents: envelope.modelIncidents,
              usage: envelope.usage, publication, publicationValid: evaluation.publicationValid } });
        }
        if (baseBinary) expect(observations[1]).toEqual(observations[0]);
      }
    } finally {
      if (previous === undefined) delete process.env[keyName]; else process.env[keyName] = previous;
      await close(upstream);
      await rm(root, { recursive: true, force: true });
    }
  }, 240_000);
});


test("diagnostic custody rejects dirty, stale and mismatched inputs before generation and uses the strict route locally", async () => {
  const exec = promisify(execFileCallback);
  const repositoryRoot = resolve(import.meta.dir, "..", "..");
  const sourceSha = (await exec("git", ["rev-parse", "HEAD"], { cwd: repositoryRoot })).stdout.trim();
  const paths = (await exec("git", ["ls-files", "-z", "--", "bench/src", "bench/fixtures",
    "bench/evaluator-contract-sources.json", "bench/review-contract-sources.json", "bench/package.json",
    "bench/bun.lock", "config.toml", "provisional-models.json"], { cwd: repositoryRoot })).stdout.split("\0").filter(Boolean);
  const evaluatorSha256 = scorerEvaluatorDigest(await Promise.all(paths.map(async (path) => ({ path,
    contents: await readFile(join(repositoryRoot, path)) }))));
  const binary = postilBinaryPath();
  const cliBinarySha256 = createHash("sha256").update(await readFile(binary)).digest("hex");
  const input = { binary, sourceSha, evaluatorSha256, cliBinarySha256, keyName: "POSTIL_API_KEY" };
  const pricedModels = [...new Set([GENERATOR_MODEL, ...(await loadEmbeddedScorerDefaults()).qualification_candidates])];
  const keyPrevious = process.env.POSTIL_API_KEY;
  process.env.POSTIL_API_KEY = crypto.randomUUID();
  const dirty = await mkdtemp(join(tmpdir(), "postil-diagnostic-dirty-"));
  await exec("git", ["init", dirty]);
  await writeFile(join(dirty, "source.rs"), "dirty source\n");
  const originalFetch = globalThis.fetch;
  let calls = 0;
  let pricingCalls = 0;
  let adjudicationCalls = 0;
  let scorerCalls = 0;
  let identityFailures = 0;
  let identityMode = "valid";
  const requests: string[] = [];
  const upstream = createServer(async (req, res) => {
    const body = await requestBody(req);
    requests.push(body);
    const adjudication = adjudicationResponse(body);
    if (adjudication !== null) adjudicationCalls++; else scorerCalls++;
    const omitIdentity = adjudication !== null && (identityMode === "missingTerminal" ||
      identityMode === "missingRecovered" && adjudicationCalls === 1);
    if (omitIdentity) identityFailures++;
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ...(omitIdentity ? {} : { model: JSON.parse(body).model, provider: "Azure" }),
      choices: [{ finish_reason: "stop", message: { content: adjudication ?? JSON.stringify({
        scores: [{ confidence: 0.2, kind: "uncertainty", reason: "The claimed runtime break is unsupported by the change." }],
      }) } }], usage: { prompt_tokens: 30, completion_tokens: 10, cost: 0.000045 } }));
  });
  const localBase = await listen(upstream);
  globalThis.fetch = (async (url: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const target = String(url);
    if (new URL(target).origin === "https://openrouter.ai" && new URL(target).pathname === "/api/v1/endpoints/zdr") {
      calls++; pricingCalls++;
      return Response.json({ data: pricedModels.map(model_id => ({ model_id, provider_name: "Azure", tag: "azure/us", status: 0,
        supported_parameters: ["max_tokens", "max_completion_tokens", "reasoning", "reasoning_effort", "temperature", "response_format", "structured_outputs"],
        pricing: { prompt: "0.000001", completion: "0.000002" } })) });
    }
    if (new URL(target).origin === "https://openrouter.ai" && new URL(target).pathname === "/api/v1/chat/completions") {
      calls++;
      return originalFetch(`${localBase}/chat/completions`, init);
    }
    // Mock forge/capture traffic is loopback; no other destination is allowed.
    if (new URL(target).hostname !== "127.0.0.1") throw new Error("unexpected diagnostic destination");
    return originalFetch(url, init);
  }) as typeof fetch;
  try {
    await expect(assertScorerDiagnosticCustody({ ...input, repositoryRoot: dirty })).rejects.toThrow();
    await expect(runScorerDiagnostic({ ...input, sourceSha: "0".repeat(40) })).rejects.toThrow();
    await expect(runScorerDiagnostic({ ...input, evaluatorSha256: "0".repeat(64) })).rejects.toThrow();
    await expect(runScorerDiagnostic({ ...input, cliBinarySha256: "0".repeat(64) })).rejects.toThrow();
    expect(calls).toBe(0);
    for (identityMode of ["valid", "missingRecovered", "missingTerminal"]) {
      adjudicationCalls = 0; scorerCalls = 0; identityFailures = 0;
      const diagnostic = await runScorerDiagnostic(input);
      expect(diagnostic).toMatchObject({ diagnosticOnly: true, matrixComplete: false,
        fixture: "clean-comment-only", scenario: "falseFinding", repeat: 1,
        upstreamTimeoutMs: 30_000, childTimeoutMs: 65_000,
        custody: { qualificationSourceSha: sourceSha, cliBinarySha256, evaluatorSha256 },
        providerContract: { upstreamProviderIdentity: "Azure", upstreamProviderRoute: "azure/us",
          dataCollection: "deny", zeroDataRetention: true, allowFallbacks: false },
      });
      expect(diagnostic.diagnostics?.adjudicationOutput?.malformed).toBe(0);
      const records = diagnostic.diagnostics?.adjudicationOutput?.records ?? [];
      expect(records.at(-1)?.event).toBe(identityMode === "missingTerminal" ? "callFailed" : "parsed");
      expect(scorerCalls).toBe(identityMode === "missingTerminal" ? 0 : 1);
      expect(identityFailures).toBe(identityMode === "valid" ? 0 : identityMode === "missingRecovered" ? 1 : 3);
      expect(diagnostic.findingPublished).toBe(identityMode === "missingTerminal");
      expect(diagnostic.gateFailing).toBe(identityMode === "missingTerminal");
      if (identityMode === "missingRecovered") expect(records[1]).toMatchObject({
        event: "attemptRejected", code: "identityMissing", attempt: 1, call: 1,
      });
    }
    expect(pricingCalls).toBe(3);
    expect(requests.length).toBeGreaterThan(0);
  } finally {
    globalThis.fetch = originalFetch;
    if (keyPrevious === undefined) delete process.env.POSTIL_API_KEY; else process.env.POSTIL_API_KEY = keyPrevious;
    await close(upstream);
    await rm(dirty, { recursive: true, force: true });
  }
}, 120_000);


test("real diff-file child retains authentic adjudication measurements through live reporting", async () => {
  const root = await mkdtemp(join(tmpdir(), "postil-capture-child-"));
  const c = fixture("clean-comment-only");
  let mode = "firstValid", calls = 0;
  const requests: string[] = [];
  const server = createServer(async (req, res) => {
    const body = await requestBody(req);
    requests.push(body);
    const adjudication = adjudicationResponse(body);
    const finding = falseFinding(c);
    const findings = mode === "zeroCandidates" ? [] : mode === "promptFailure"
      ? Array.from({ length: 20 }, (_, index) => ({ ...finding, title: `${finding.title} ${String.fromCharCode(97 + index)}`,
        body: `${finding.body} ${String.fromCharCode(97 + index)} ${"界".repeat(1000)}.` })) : [finding];
    let content = JSON.stringify({ summary: mode === "zeroCandidates" ? "" : "Local capture fixture", findings });
    if (adjudication !== null) {
      calls++;
      content = adjudication;
      if ((mode === "schemaRepair" && calls === 1) || mode === "terminalFailure") content = "not an array";
      if (mode === "semanticRetry" && calls === 1) content = JSON.stringify([{ ...JSON.parse(adjudication)[0], candidateId: "unknown-candidate" }]);
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ choices: [{ finish_reason: "stop", message: { content } }],
      usage: { prompt_tokens: 30, completion_tokens: 10, cost: 0.000045 } }));
  });
  const apiBase = await listen(server);
  const previousKey = process.env.MODEL_API_KEY;
  const previousBase = process.env.POSTIL_API_BASE;
  const previousNonce = process.env.POSTIL_BENCH_ADJUDICATION_NONCE;
  process.env.MODEL_API_KEY = crypto.randomUUID();
  process.env.POSTIL_API_BASE = apiBase;
  const inheritedNonce = crypto.randomUUID().replaceAll("-", "");
  process.env.POSTIL_BENCH_ADJUDICATION_NONCE = inheritedNonce;
  const binary = join(root, "local-child");
  await writeFile(binary, `#!/bin/sh\nexport POSTIL_ALLOW_PRIVATE_API_BASE=1\nexec '${postilBinaryPath()}' "$@"\n`, { mode: 0o700 });
  try {
    const execution = { kind: "github-sigstore-v1", repository: "postil-dev/postil-cli",
      signerWorkflow: ".github/workflows/release.yml", sourceSha: "b".repeat(40),
      sourceRef: "refs/tags/v1.0.0", runId: "123", runAttempt: "1" } as const;
    const screeningProfilePath = resolve(import.meta.dir, "../../provisional-models.json");
    const manifest = await createCohortManifest({ purpose: "release", binaryPath: binary, screeningProfilePath,
      runPrefix: "local-capture", execution });
    const manifestPath = join(root, "manifest.json");
    await writeFile(manifestPath, JSON.stringify(manifest));
    const slotOptions = { manifestPath, slot: 1, binaryPath: binary, screeningProfilePath,
      environment: { GITHUB_REPOSITORY: execution.repository, GITHUB_SHA: execution.sourceSha,
        GITHUB_REF: execution.sourceRef, GITHUB_RUN_ID: execution.runId, GITHUB_RUN_ATTEMPT: execution.runAttempt } };
    for (mode of ["firstValid", "schemaRepair", "semanticRetry", "terminalFailure", "zeroCandidates", "promptFailure"]) {
      calls = 0; requests.length = 0;
      const runId = mode === "firstValid" ? manifest.slots[0]!.runId : mode;
      let report: LiveReport;
      if (mode === "firstValid") {
        await reserveCohortSlot(slotOptions);
        expect(await executeReservedCohortSlot({ ...slotOptions, executeBenchmark: async ({ reportPath, runId }) => {
          report = await runLive([c], { binary, model: "test/model", rootDir: root, runId, concurrency: 1, retries: 0 });
          await writeFile(reportPath, JSON.stringify(report));
          return report.results[0]!.scored ? 0 : 1;
        } })).toBe(0);
        const paths = cohortSlotPaths(manifestPath, 1);
        const { receipt } = await readCohortReceipt(paths.receiptPath);
        const raw = await readFile(paths.reportPath);
        expect(receipt.state).toBe("completed");
        expect(receipt.state === "completed" && receipt.reportRawSha256).toBe(sha256(raw));
        report = JSON.parse(raw.toString());
        const mutated = structuredClone(report);
        delete mutated.results[0]!.adjudicationAttempts;
        expect(() => assertAdjudicationCapture(mutated as unknown as LiveReportForComparison, 1)).toThrow("missing capture capability");
        expect(reportSemanticSha256(mutated)).not.toBe(reportSemanticSha256(report));
        expect(sha256(JSON.stringify(mutated))).not.toBe(receipt.state === "completed" && receipt.reportRawSha256);
        const originalCalls = requests.length;
        await expect(executeReservedCohortSlot(slotOptions)).rejects.toThrow("already completed");
        expect(requests).toHaveLength(originalCalls);
      } else {
        report = await runLive([c], { binary, model: "test/model", rootDir: root,
          runId, concurrency: 1, retries: 0 });
      }
      const result = report.results[0]!;
      const attempt = result.adjudicationAttempts![0]!;
      const caseDirectory = (await readdir(join(root, "live", runId), { withFileTypes: true })).find((entry) => entry.isDirectory())!.name;
      const artifacts = join(root, "live", runId, caseDirectory, "attempt-1");
      const stderr = await readFile(join(artifacts, "stderr.log"), "utf8");
      if (mode === "promptFailure") {
        expect(calls).toBe(0);
        expect(result.scored).toBe(false);
        expect(attempt).toMatchObject({ captureStatus: "notObserved", phaseStart: "unknown", attemptResult: "failed" });
        expect(attempt.summary).toBeUndefined();
        expect(stderr).toContain("finding adjudication input exceeded its admitted bound");
        continue;
      }
      const alphabet = "!#$%&()*+,-./:;<";
      const prefix = "\x1e" + [...Buffer.from("postil: adjudication-metrics ")].map((byte) => alphabet[byte >> 4]! + alphabet[byte & 15]!).join("");
      const encodedNonce = stderr.split(prefix)[1]?.slice(0, 32);
      const nonce = encodedNonce && [...encodedNonce].map((char) => alphabet.indexOf(char).toString(16)).join("");
      expect(nonce).toBeDefined();
      expect(nonce).not.toBe(inheritedNonce);
      expect(stderr.split(prefix)).toHaveLength(2);
      expect(attempt.captureStatus).toBe("valid");
      const decoded = decodeAdjudicationCapture(stderr, nonce!);
      expect(decoded.evidence.summary).toEqual(attempt.summary);
      expect(decoded.classifierStderr).not.toContain(encodedNonce!);
      expect(stderr).not.toContain(nonce!);
      expect(JSON.stringify(report)).not.toContain(nonce!);
      expect(requests.every((body) => !body.includes(nonce!) && !body.includes(inheritedNonce))).toBe(true);
      expect(attempt.summary?.outcome).toBe(mode === "zeroCandidates" ? "notRequired" : mode === "terminalFailure" ? "failed" : "validated");
      expect(calls).toBe(mode === "zeroCandidates" ? 0 : mode === "firstValid" ? 1 : 2);
      expect(attempt.summary?.callsStarted).toBe(calls);
      expect(attempt.summary?.correctionKind).toBe(mode === "semanticRetry" ? "semanticRetry" :
        mode === "schemaRepair" || mode === "terminalFailure" ? "schemaRepair" : null);
      expect(result.scored, `${mode}: ${result.error ?? "no operational failure"}`).toBe(mode !== "terminalFailure");
      if (mode !== "terminalFailure") expect(() => assertAdjudicationCapture(report as unknown as LiveReportForComparison, 1)).not.toThrow();
      if (mode === "schemaRepair" || mode === "semanticRetry") expect(attempt.summary?.incidents).toEqual([
        { phase: "scorer", category: "invalidOutput", recovered: true, recovery: "repair" },
      ]);
      if (mode !== "zeroCandidates") expect(attempt.summary?.promptTokens).toBe(30 * calls);
    }
    // The same binary's ordinary invocation carries no added frame.
    const noCapture = join(root, "ordinary-child");
    await writeFile(noCapture, `#!/bin/sh\nunset POSTIL_BENCH_ADJUDICATION_NONCE\nexport POSTIL_ALLOW_PRIVATE_API_BASE=1\nexec '${postilBinaryPath()}' "$@"\n`, { mode: 0o700 });
    mode = "zeroCandidates";
    const report = await runLive([c], { binary: noCapture, model: "test/model", rootDir: root,
      runId: "capture-disabled", concurrency: 1, retries: 0 });
    expect(report.results[0]!.scored).toBe(true);
    expect(report.results[0]!.adjudicationAttempts![0]!.captureStatus).toBe("notObserved");
    expect(() => assertAdjudicationCapture(report as unknown as LiveReportForComparison, 1)).toThrow("missing complete successful final capture");
  } finally {
    if (previousKey === undefined) delete process.env.MODEL_API_KEY; else process.env.MODEL_API_KEY = previousKey;
    if (previousBase === undefined) delete process.env.POSTIL_API_BASE; else process.env.POSTIL_API_BASE = previousBase;
    if (previousNonce === undefined) delete process.env.POSTIL_BENCH_ADJUDICATION_NONCE; else process.env.POSTIL_BENCH_ADJUDICATION_NONCE = previousNonce;
    await close(server);
    await rm(root, { recursive: true, force: true });
  }
}, 45_000);
