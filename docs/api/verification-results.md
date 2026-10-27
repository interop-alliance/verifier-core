# Verification results

> Consumer reference for `CredentialVerificationResult` and
> `PresentationVerificationResult`. Covers the `results[]` array, the `id`
> namespace, the `SuiteSummary` rollup, and a UI rendering recipe.
>
> **Audience.** UI/integration teams building on top of `verifier-core`,
> primarily `dcc-transaction-service`. The §8 prompt-ready appendix is written
> to be copy-pasted as the seed of an LLM prompt.
>
> **See also.** For per-check / per-suite / per-call timing data on every
> result, see [`timing.md`](./timing.md).

## Table of Contents

1. [Overview](#overview)
2. [Presentation vs credential scopes](#presentation-vs-credential-scopes)
3. [Phase model](#phase-model)
4. [`SuiteSummary` reference](#suitesummary-reference)
5. [`id` namespace reference](#id-namespace-reference)
6. [UI rendering recipe](#ui-rendering-recipe)
7. [Backwards compatibility](#backwards-compatibility)
8. [Prompt-ready appendix](#prompt-ready-appendix)

## Overview

`results[]` carries every check: the ones that passed, the ones that were
skipped (with the reason), and the ones that were not run because an earlier
fatal failure halted the pipeline. `summary[]` is the per-suite rollup over
those rows.

A successful single-credential verification:

```jsonc
{
  "verified": true,
  "verifiableCredential": { "...parsed credential..." },
  "results": [
    { "id": "cryptographic.core.context-exists",
      "suite": "core",
      "outcome": { "status": "success", "message": "..." },
      "fatal": true },
    { "id": "cryptographic.core.vc-context",      /* success */ },
    { "id": "cryptographic.core.vc-structure",    /* success */ },
    { "id": "cryptographic.core.credential-id",   /* success */ },
    { "id": "cryptographic.core.proof-exists",    /* success */ },
    { "id": "recognition.profile",
      "suite": "recognition",
      "outcome": { "status": "skipped",
                   "reason": "no recognizers configured" },
      "fatal": false },
    { "id": "cryptographic.proof.signature",      /* success */ },
    { "id": "cryptographic.proof.unsupported-proofs", /* success */ },
    { "id": "cryptographic.proof.validity-period", /* success */ },
    { "id": "trust.registry.issuer",              /* success, with a RegistryCheckPayload */ },
    { "id": "cryptographic.status.bitstring",
      "suite": "status",
      "outcome": { "status": "skipped",
                   "reason": "Credential has no credentialStatus." },
      "fatal": true },
    { "id": "cryptographic.status.list-issuer",
      "suite": "status",
      "outcome": { "status": "skipped",
                   "reason": "No status list was checked.",
                   "code": "no-list-checked" },
      "fatal": false }
  ],
  "summary": [
    { "id": "cryptographic.core",     "phase": "cryptographic",
      "suite": "core",     "status": "success", "verified": true,
      "message": "5 of 5 checks passed",
      "counts": { "passed": 5, "failed": 0, "skipped": 0 } },
    { "id": "recognition",            "phase": "recognition",
      "suite": "recognition", "status": "skipped", "verified": true,
      "message": "0 of 1 check passed (1 skipped)",
      "counts": { "passed": 0, "failed": 0, "skipped": 1 } },
    { "id": "cryptographic.proof",    "phase": "cryptographic",
      "suite": "proof",   "status": "success", "verified": true,
      "message": "3 of 3 checks passed",
      "counts": { "passed": 3, "failed": 0, "skipped": 0 } },
    { "id": "trust.registry",         "phase": "trust",
      "suite": "registry","status": "success", "verified": true,
      "message": "1 of 1 check passed",
      "counts": { "passed": 1, "failed": 0, "skipped": 0 } },
    { "id": "cryptographic.status",   "phase": "cryptographic",
      "suite": "status",  "status": "skipped", "verified": true,
      "message": "0 of 2 checks passed (2 skipped)",
      "counts": { "passed": 0, "failed": 0, "skipped": 2 } }
  ]
}
```

Each row carries its namespaced `id` and its `suite` id. `suite` cannot be
recovered from `id`, because a suite id may itself contain dots.

## Presentation vs credential scopes

`verifyPresentation` returns **both** a `presentationResults` array and a
`credentialResults` array. `presentationResults` holds **VP-level** checks (the
presentation envelope’s structure and proof/signature, and any suite whose
`applies` accepts a `verifiablePresentation`). `credentialResults` has **one
entry per embedded verifiable credential**, each with its own `results` and
`summary` for per-credential phases (structural/core, recognition,
per-credential proof and status, registry, and other VC-scoped suites).

A `verifyPresentation(...)` result carries **two distinct scopes** of
verification, plus a derived top-level verdict. Knowing where to look for what
makes the difference between "the presentation envelope was tampered with" and
"one of the embedded credentials was revoked".

| Scope             | Lives on                                                                     | Suites that contribute                                                                                                                                                                                            | How `verified` aggregates                                                                         |
| ----------------- | ---------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| Presentation-only | `result.presentationResults`, `result.summary`                               | `coreSuite` (only `core.vp-structure` applies to a VP) and `proofSuite`, each run **once** against the VP envelope itself, plus any `additionalSuites` whose `applies` accepts a `verifiablePresentation` subject | — (see top-level row)                                                                             |
| Per credential    | `result.credentialResults[i].results`, `result.credentialResults[i].summary` | `core`, `recognition`, `proof`, `registry`, `status` (defaults) plus any `additionalSuites` whose `applies` accepts the VC subject                                                                                | `credentialResults[i].verified === no fatal failures across the per-credential checks`            |
| Top-level         | `result.verified`                                                            | derived                                                                                                                                                                                                           | `presentationResults` has no fatal failures **AND** every `credentialResults[i].verified` is true |

When verifying a VP, `cryptographic.proof.signature` runs once at the VP level
(against the VP’s own proof) and once per embedded VC (against each VC’s proof).
Consumers **must** distinguish these by where the result appears —
`presentationResults` vs the matching `credentialResults[i].results` — not by
the check id alone.

### The two `cryptographic.proof.signature` checks

The same check id, `cryptographic.proof.signature`, can appear in **both**
`presentationResults` and `credentialResults[i].results` — and they verify
**different artifacts**:

- In `presentationResults`: the **holder's** signature on the VP envelope
  (typically `proofPurpose: 'authentication'`).
- In `credentialResults[i].results`: the **issuer's** signature on embedded VC
  `i` (typically `proofPurpose: 'assertionMethod'`).

A failure in one does not imply a failure in the other. A VP with a broken
holder signature can still contain perfectly valid VCs; a VP with a valid holder
signature can still contain a credential whose issuer's signature is invalid.

### One iterable view: `flattenPresentationResults`

When you want a single flat array of every check that ran — VP-level plus all
embedded-VC-level — use `flattenPresentationResults(result)`. It is re-exported
from the package barrel (`src/index.ts`). It returns a `FlattenedCheckResult[]`
where each entry tags scope provenance via a `source` field (`'presentation'` vs
`'credential'`, with `credentialIndex` when the row comes from an embedded
credential):

```ts
type FlattenedCheckResult =
  | { source: 'presentation'; result: CheckResult }
  | { source: 'credential'; credentialIndex: number; result: CheckResult };
```

Reach for `flattenPresentationResults` when you don't care about scope (e.g., a
debug dump of every problem). Stick with the structured `presentationResults` /
`credentialResults[i].results` split for any UI that needs to attribute failures
to either the VP or a specific embedded credential.

## Phase model

Every built-in suite carries a `phase` tag from
`SuitePhase = 'cryptographic' | 'trust' | 'recognition' | 'semantic'`. Suites
without a `phase` tag are reported as `'unknown'` on `SuiteSummary.phase` (a
separate type, `SuiteSummaryPhase`).

| Phase           | Default suites            | Opt-in suites                                                                                                |
| --------------- | ------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `cryptographic` | `core`, `proof`, `status` | —                                                                                                            |
| `trust`         | `registry`                | —                                                                                                            |
| `recognition`   | `recognition`             | —                                                                                                            |
| `semantic`      | --                        | `openBadgesSemanticSuite` (`/openbadges`); `openBadgesSuite`, `openBadgesSchemaSuite` (`/openbadges/schema`) |
| `unknown`       | —                         | any caller-supplied suite without a `phase` tag                                                              |

The phase is the natural top-level grouping for a UI. See
[§6 UI rendering recipe](#ui-rendering-recipe). For two-pass verification
(running only a subset of phases), see the README's
[Credential recognition + two-pass verification](../../README.md#advanced-credential-recognition--two-pass-verification).

A credential's `recognizedProfile` (when set) tells the UI _what_ the credential
is at the recognition phase — e.g. `'obv3p0.openbadge'` — distinct from the
recognition suite's verified outcome. See the README's recognition section.

## `SuiteSummary` reference

```ts
interface SuiteSummary {
  /** Dot-separated id mirroring CheckResult.id without a check segment. */
  id: string;
  /** Suite's declared phase, or 'unknown' when untagged. */
  phase: SuiteSummaryPhase; // SuitePhase | 'unknown'
  /** Suite id (matches VerificationSuite.id). */
  suite: string;
  status: 'success' | 'failure' | 'skipped' | 'mixed';
  /** True unless a check marked `fatal` failed in this suite. */
  verified: boolean;
  message: string;
  counts: { passed: number; failed: number; skipped: number };
  /**
   * The fully-qualified id of the first check in this suite that
   * failed fatally, if any. More than one summary can carry it (a
   * fatal check with `halts: false` does not stop later suites).
   * The top-level `verified` is false exactly when any summary does.
   */
  fatalFailureAt?: string;
}
```

### `message` format

| Scenario                   | Format                                                                                   |
| -------------------------- | ---------------------------------------------------------------------------------------- |
| Any run                    | `"<p> of <n> checks passed"` followed by the non-zero counts in parentheses              |
| Parenthetical              | `(<k> failed)`, `(<k> skipped)`, `(<r> not run after fatal)`, comma-joined in that order |
| Halted by an earlier suite | `"<suite-id> not run: <check-id> failed"` (every check in the suite was halted)          |
| Explicit `applies` skip    | `"<suite-id> not applicable: <reason>"`                                                  |

The message always reads in one direction: passed out of total. Examples:

- `4 of 4 checks passed`
- `0 of 1 check passed (1 skipped)`
- `0 of 1 check passed (1 failed)`
- `3 of 4 checks passed (1 failed)`
- `1 of 4 checks passed (1 failed, 2 not run after fatal)`
- `proof not run: core.proof-exists failed`

> Singular `check` is used when the total is 1.

The total `<n>` counts every row the suite emitted. "Not run" rows are the
`skipped` results `runSuites` emits, with code `NOT_RUN_AFTER_FATAL`, `haltedBy`
naming the failed check, and reason `Not run: <check-id> failed`, for checks
halted by a fatal failure. They count toward `counts.skipped` but not toward the
"skipped" wording: the message reports them as "not run after fatal" instead. A
suite whose every row is such a skip reads
`<suite-id> not run: <check-id> failed` and has `status: 'skipped'` and
`verified: true`; the fatal failure itself is on the earlier suite's
`fatalFailureAt`.

### Per-status badge recommendations

| `status`  | Glyph | Color | Meaning                                                     |
| --------- | ----- | ----- | ----------------------------------------------------------- |
| `success` | ✓     | green | Every check that ran in this suite passed                   |
| `failure` | ✗     | red   | Every check in this suite failed (or only failures + skips) |
| `mixed`   | ⚠     | amber | At least one pass and at least one failure in the suite     |
| `skipped` | —     | gray  | Suite was acknowledged but produced no run checks           |

`SuiteSummary.verified` is true unless a check marked `fatal` failed in that
suite. The top-level `result.verified` uses the same rule. Non-fatal failures
(for example `recognition.profile` or `registry.issuer`) leave `verified` true.
They still appear in `results[]` and in `status` and `counts`. So a suite can
have `status: 'failure'` with `verified: true` when the failing check is
non-fatal. A presentation's `result.verified` is the AND of every credential's
`result.verified` AND no presentation-level fatal failures.

### Notable outcomes

- `registry.issuer` outcomes carry a `RegistryCheckPayload`
  (`{ matches, uncheckedRegistries }`) on `outcome.payload`, on success and on
  failure alike, whenever the lookup ran. Each match pairs the registry (`name`,
  `type`, `url`) with the registry's own record of the issuer under `entity`.
  `dcc-legacy` and `vc-recognition` matches carry an `entity`; `oidf` matches do
  not yet. Registry names are data, not something to parse from `message`, which
  joins names with `, `.
- `registry.issuer` fails with only `REGISTRY_UNCHECKED` (detail
  `Issuer registration could not be determined: ...`) when no configured
  registry could be checked. `ISSUER_NOT_REGISTERED` is emitted only when at
  least one registry answered; when others could not be checked, its detail says
  how many answered and a `REGISTRY_UNCHECKED` problem names the rest.
- `recognition.profile` is skipped with `no recognizers configured` when
  `recognizers` is empty. The reason is `no recognizer matched` when recognizers
  exist but none applies.
- `proof.signature` fails with title `No Proof` (detail
  `Subject has no proof to verify.`) when a credential has no `proof`. It does
  so before consulting crypto services. The cause is already reported by
  `core.proof-exists`.
- A presentation with no proof fails `proof.signature` with
  `Presentation Not Signed` (detail
  `The presentation has no proof. Pass unsignedPresentation: true to accept an unsigned presentation.`).
  With `unsignedPresentation: true` the check is `skipped` with
  `code: SIGNATURE_SKIP_CODES.unsignedPresentation` (`'unsigned-presentation'`)
  and `verified` stays true. Branch on the `code`, not the prose `reason`.
- `proof.signature` fails with title `Challenge Required` when a presentation is
  verified with a `domain` but no `challenge`, or with an empty-string
  `challenge`. `verifyPresentation` rejects these options before any suite runs,
  so the failure does not depend on the input document.
- `proof.signature` fails with type `PROOF_PURPOSE_MISMATCH` when a presentation
  proof does not bind to the request: `Challenge Mismatch` or `Domain Mismatch`.
  The signature itself may be valid; it is not reported as `Invalid Signature`.
  A proof made for a purpose other than the one checked (for example an
  `assertionMethod` proof when a `challenge` was supplied) is
  `PROOF_UNSUPPORTED` instead; see
  [Proof sets](#proof-sets-and-cryptographicproofunsupported-proofs).
- `proof.validity-period` fails with `CREDENTIAL_EXPIRED` or
  `CREDENTIAL_NOT_YET_VALID` for an authentic credential outside its validity
  period, judged at `VerificationContext.now`. VC 2.0 reads `validFrom` /
  `validUntil` and VC 1.x reads `issuanceDate` / `expirationDate`, chosen by the
  first `@context` entry. Every fault is reported. The check is fatal with
  `halts: false`: `verified` is false, and later checks still run. It is not run
  after a failed `proof.signature`, so a tampered and expired credential reads
  as `INVALID_SIGNATURE`. When the first `@context` entry is not a VC context,
  or a stated date is not a date, the check is `skipped` with a `code` from
  `VALIDITY_PERIOD_SKIP_CODES` (`'unknown-vc-version'`, `'unparseable-date'`);
  in the default chain `core.vc-structure` has already failed the credential.
  Every success and failure outcome carries a `payload` of type
  `ValidityPeriodPayload`: the credential's stated dates as `start` and `end`
  (`issuanceDate` / `expirationDate` for v1, `validFrom` / `validUntil` for v2),
  each absent when not stated. A consumer showing an expiry, or the date an
  expired credential ended, reads `payload.end` rather than the credential's
  dates itself; an empty payload means no period was stated.
- `status.bitstring` is fatal with `halts: false`. After a revocation,
  suspension or a list that could not be trusted, `status.list-issuer` still
  runs. It compares each list whose proof verified, or was rejected only for its
  validity dates, so a revocation read from a list signed by someone other than
  the issuer reports both failures. A list that could not be loaded or whose
  proof did not verify is not compared. With no mismatch elsewhere, the check is
  skipped with code `list-not-verified`.

### Proof sets and `cryptographic.proof.unsupported-proofs`

A credential, presentation or status list credential may carry a proof set:
several proofs in its `proof` array, often in different cryptosuites so that
different verifiers can each check one they support. Each proof is verified on
its own, and `cryptographic.proof.signature` succeeds only when every proof a
registered suite can check verified (VC Data Integrity section 4.5). One broken
proof fails the check, and halts, even when the others verified. Its problem's
`detail` names the proof, for example
`Proof 2 of 2 (DataIntegrityProof, eddsa-rdfc-2022): ...`. The prefix appears
only when the document carries two or more proofs.

A proof this verifier cannot check does not fail the signature when another
proof verified. That covers a proof whose cryptosuite no registered suite
supports, and one made for a different proof purpose. The non-fatal
`cryptographic.proof.unsupported-proofs` check, which runs right after the
signature check, reports it instead. It fails with one `PROOF_UNSUPPORTED`
problem per such proof, so the credential stays `verified: true` and the proof
suite shows a warning. The check succeeds with `Every proof was checked.` when
there is nothing to report, including for a single-proof document. It is skipped
for an unsigned presentation accepted through `unsignedPresentation`, and not
run when the signature check failed. A document whose only proofs are
unsupported has nothing verified to warn beside, so it fails
`cryptographic.proof.signature` with `PROOF_UNSUPPORTED`. Unsupported proofs on
a status list credential are not reported.

## `id` namespace reference

Every `CheckResult` has a required `id` of the form
`<phase>.<suite>.<localPart>`. Every `SuiteSummary` has the matching
`<phase>.<suite>` prefix (no trailing local part). Built-in ids:

```
cryptographic.core
  cryptographic.core.context-exists
  cryptographic.core.vc-context
  cryptographic.core.vc-structure
  cryptographic.core.vp-structure                (presentations only)
  cryptographic.core.credential-id
  cryptographic.core.proof-exists
cryptographic.proof
  cryptographic.proof.signature
  cryptographic.proof.unsupported-proofs
  cryptographic.proof.validity-period            (credentials only)
cryptographic.status
  cryptographic.status.bitstring
  cryptographic.status.list-issuer
trust.registry
  trust.registry.issuer
recognition
  recognition.profile
semantic.openbadges                             (openBadgesSuite)
  semantic.openbadges.schema.obv3.result-ref
  semantic.openbadges.schema.obv3.achieved-level
  semantic.openbadges.schema.obv3.missing-result-status
  semantic.openbadges.schema.obv3.unknown-achievement-type
  semantic.openbadges.schema.obv3.json
  semantic.openbadges.schema.obv3.declared
semantic.openbadges.semantic                    (openBadgesSemanticSuite)
  semantic.openbadges.semantic.schema.obv3.result-ref
  semantic.openbadges.semantic.schema.obv3.achieved-level
  semantic.openbadges.semantic.schema.obv3.missing-result-status
  semantic.openbadges.semantic.schema.obv3.unknown-achievement-type
semantic.openbadges.schema                      (openBadgesSchemaSuite)
  semantic.openbadges.schema.schema.obv3.json
  semantic.openbadges.schema.schema.obv3.declared
```

### Computation rules

`computeId(phase, suite, localCheckId)` (also exported from the package barrel)
builds these strings. Rules:

1. **Suite-prefix dedupe.** If `localCheckId` starts with `<suite>.`, strip it.
   (`computeId('cryptographic', 'core', 'core.proof-exists')` →
   `cryptographic.core.proof-exists`.)
2. **Phase-equals-suite collapse.** When `phase === suite`, emit a single
   `<phase>.<localPart>` instead of `<phase>.<phase>.<localPart>`.
   (`computeId('recognition', 'recognition', 'recognition.profile')` →
   `recognition.profile`.)
3. **Untagged suites.** When the suite has no `phase`, the segment becomes
   `'unknown'`.
4. **Suite summaries.** Pass `localCheckId === ''` to drop the trailing segment.
   (`computeId('cryptographic', 'core', '')` → `cryptographic.core`.)
5. **Synthetic `applies` skips.** A suite whose `applies` predicate returns
   false against an explicitly-queued credential emits a single `CheckResult`
   with check id `<suite>.applies`, producing `<phase>.<suite>.applies` (e.g.
   `semantic.openbadges.applies`).
6. **Parse errors.** A parse failure produces one summary entry at
   `cryptographic.parsing` plus one detail row at
   `cryptographic.parsing.envelope`.

Two consequences worth remembering when consuming:

- **A summary's children always start with `summary.id + '.'`.** Filter
  `cr.results` with that prefix, and by `outcome.status === 'failure'`, to find
  the failure detail rows for a given summary entry. Passes and skips share the
  prefix. (See §6 step 3.)
- **Suite ids do not need to match phases.** The OB suites all live under phase
  `'semantic'`, but their checks still carry their authored ids (e.g.
  `schema.obv3.result-ref`), so the resulting ids read
  `semantic.openbadges.schema.obv3.result-ref`. Long, but prefix-stable.

## UI rendering recipe

Reproduces the layout described in
[`docs/plans/2026-04-18-suite-result-folding/00-ui-use-case.md`](../plans/2026-04-18-suite-result-folding/00-ui-use-case.md).

```ts
import type {
  CredentialVerificationResult,
  PresentationVerificationResult,
  SuiteSummary
} from '@interop/verifier-core';

const PHASE_ORDER: SuiteSummary['phase'][] = [
  'cryptographic',
  'trust',
  'recognition',
  'semantic',
  'unknown'
];

// 1. Top-level verdict (presentation case)
function verdict(result: PresentationVerificationResult) {
  const verifiedCount = result.credentialResults.filter(c => c.verified).length;
  const totalCount = result.credentialResults.length;
  return {
    overall: result.verified,
    label: `${verifiedCount} of ${totalCount} credentials verified`
  };
}

// 2. Per-credential summaries grouped by phase
function groupByPhase(cr: CredentialVerificationResult) {
  const groups = new Map<SuiteSummary['phase'], SuiteSummary[]>();
  for (const phase of PHASE_ORDER) groups.set(phase, []);
  for (const s of cr.summary) groups.get(s.phase)!.push(s);
  return groups;
}

// 3. For a failing phase row, find detail (the failure CheckResult entries)
function failureDetail(
  cr: CredentialVerificationResult,
  failing: SuiteSummary
) {
  // Passes and skips share the prefix, so narrow by status too.
  return cr.results.filter(
    r => r.id.startsWith(failing.id + '.') && r.outcome.status === 'failure'
  );
}

// 4. Recognized profile label (from the recognition pipeline)
function profileLabel(cr: CredentialVerificationResult) {
  return cr.recognizedProfile; // e.g. 'obv3p0.openbadge', or undefined
}
```

A presentation with two credentials where one has non-fatal failures in trust
and semantic gets rendered as follows. The failing rows use the suite `status`.
The credential stays verified because no failing check is fatal.

```
Presentation: ✓ (2 of 2 credentials verified)
├─ VP signature: ✓
├─ Credential 1 (obv3p0.openbadge): ✓
│   ├─ cryptographic ✓ (4 + 3 + 1 = 8 checks passed)
│   ├─ trust         ✓
│   ├─ recognition   ✓
│   └─ semantic      ✓ (5 of 5 checks passed)   [openBadgesSuite]
└─ Credential 2 (obv3p0.openbadge): ⚠ (verified, with non-fatal failures)
    ├─ cryptographic ✓
    ├─ trust         ✗ 0 of 1 check passed (1 failed)
    │   └─ trust.registry.issuer — Issuer Not Registered
    ├─ recognition   ✓
    └─ semantic      ⚠ 4 of 5 checks passed (1 failed)
        └─ semantic.openbadges.schema.obv3.result-ref — Invalid Result Reference
```

The `└─` rows under each failing phase row come from `failureDetail()`.
Lazy-expand them — most users only want the verdict + per-phase status.

## Backwards compatibility

- **Required `id`.** `CheckResult.id` is required, and `runSuites` populates it.
  The verifier no longer sets it afterward. Code that constructs a `CheckResult`
  by hand must supply an `id`.
- **`check` removed.** `CheckResult.check` is gone. Match on `CheckResult.id`,
  which carries the phase: `proof.signature` is now
  `cryptographic.proof.signature`, and a check in a suite with no `phase` has an
  id beginning `unknown.`. `CheckResult.suite` stays.
- **`verbose` removed.** `results[]` always lists every check, so the option is
  gone from `VerifierConfig` and the per-call arguments. `foldCheckResults`
  takes no options.
- **`flattenPresentationResults`** is unchanged. Use it as the "give me one
  array of every check" escape hatch when you don't want to walk
  `credentialResults[].results`.
- **Migration recipe for code that filtered/found by `check`:** switch to `id`
  and prefix-matching against the summary rollup. See §6 step 3 for the
  canonical pattern.

## Prompt-ready appendix

Copy the fenced block below as the seed of an LLM prompt for the
dcc-transaction-service UI implementation.

> Given the JSON shape and `SuiteSummary` type below, produce a React component
> that renders a presentation verification result. Group per-credential
> summaries by phase (`cryptographic` → `trust` → `recognition` → `semantic` →
> `unknown`). Show failure detail rows (from `results[]` filtered by `id` prefix
> and `outcome.status === 'failure'`) under the failing phase row,
> lazy-expanded.
>
> The result is the return value of
> `verifier.verifyPresentation({ presentation })` from `@interop/verifier-core`.
> `results[]` carries every check, including passes and skips. The example below
> elides the passing rows for brevity.

---

**JSON example (passing rows elided).**

```jsonc
{
  "verified": true,
  "verifiablePresentation": {/* parsed VP */},
  "presentationResults": [/* every check passed; rows elided */],
  "summary": [
    {
      "id": "cryptographic.proof",
      "phase": "cryptographic",
      "suite": "proof",
      "status": "success",
      "verified": true,
      "message": "2 of 2 checks passed",
      "counts": { "passed": 2, "failed": 0, "skipped": 0 }
    }
  ],
  "credentialResults": [
    {
      "verified": true,
      "verifiableCredential": {/* good VC */},
      "recognizedProfile": "obv3p0.openbadge",
      "results": [/* every check passed; rows elided */],
      "summary": [
        {
          "id": "cryptographic.core",
          "phase": "cryptographic",
          "suite": "core",
          "status": "success",
          "verified": true,
          "message": "5 of 5 checks passed",
          "counts": { "passed": 5, "failed": 0, "skipped": 0 }
        },
        {
          "id": "recognition",
          "phase": "recognition",
          "suite": "recognition",
          "status": "success",
          "verified": true,
          "message": "1 of 1 check passed",
          "counts": { "passed": 1, "failed": 0, "skipped": 0 }
        },
        {
          "id": "cryptographic.proof",
          "phase": "cryptographic",
          "suite": "proof",
          "status": "success",
          "verified": true,
          "message": "3 of 3 checks passed",
          "counts": { "passed": 3, "failed": 0, "skipped": 0 }
        },
        {
          "id": "trust.registry",
          "phase": "trust",
          "suite": "registry",
          "status": "success",
          "verified": true,
          "message": "1 of 1 check passed",
          "counts": { "passed": 1, "failed": 0, "skipped": 0 }
        }
      ]
    },
    {
      "verified": true,
      "verifiableCredential": {/* VC with a non-fatal registry failure */},
      "recognizedProfile": "obv3p0.openbadge",
      "results": [
        /* passing rows elided */
        {
          "id": "trust.registry.issuer",
          "suite": "registry",
          "outcome": {
            "status": "failure",
            "problems": [
              {
                "type": "https://www.w3.org/TR/vc-data-model#ISSUER_NOT_REGISTERED",
                "title": "Issuer Not Registered",
                "detail": "Issuer DID not in any registry."
              }
            ],
            "payload": { "matches": [], "uncheckedRegistries": [] }
          },
          "fatal": false
        }
      ],
      "summary": [
        {
          "id": "cryptographic.core",
          "phase": "cryptographic",
          "suite": "core",
          "status": "success",
          "verified": true,
          "message": "5 of 5 checks passed",
          "counts": { "passed": 5, "failed": 0, "skipped": 0 }
        },
        {
          "id": "recognition",
          "phase": "recognition",
          "suite": "recognition",
          "status": "success",
          "verified": true,
          "message": "1 of 1 check passed",
          "counts": { "passed": 1, "failed": 0, "skipped": 0 }
        },
        {
          "id": "cryptographic.proof",
          "phase": "cryptographic",
          "suite": "proof",
          "status": "success",
          "verified": true,
          "message": "3 of 3 checks passed",
          "counts": { "passed": 3, "failed": 0, "skipped": 0 }
        },
        {
          "id": "trust.registry",
          "phase": "trust",
          "suite": "registry",
          "status": "failure",
          "verified": true,
          "message": "0 of 1 check passed (1 failed)",
          "counts": { "passed": 0, "failed": 1, "skipped": 0 }
        }
      ]
    }
  ]
}
```

**`SuiteSummary` type.**

```ts
type SuiteSummaryPhase =
  'cryptographic' | 'trust' | 'recognition' | 'semantic' | 'unknown';

interface SuiteSummary {
  id: string;
  phase: SuiteSummaryPhase;
  suite: string;
  status: 'success' | 'failure' | 'skipped' | 'mixed';
  verified: boolean;
  message: string;
  counts: { passed: number; failed: number; skipped: number };
  fatalFailureAt?: string;
}
```

**Grouping snippet.**

```ts
const PHASE_ORDER: SuiteSummary['phase'][] = [
  'cryptographic',
  'trust',
  'recognition',
  'semantic',
  'unknown'
];

function groupByPhase(cr: CredentialVerificationResult) {
  const groups = new Map<SuiteSummary['phase'], SuiteSummary[]>();
  for (const phase of PHASE_ORDER) groups.set(phase, []);
  for (const s of cr.summary) groups.get(s.phase)!.push(s);
  return groups;
}

function failureDetail(
  cr: CredentialVerificationResult,
  failing: SuiteSummary
) {
  // Passes and skips share the prefix, so narrow by status too.
  return cr.results.filter(
    r => r.id.startsWith(failing.id + '.') && r.outcome.status === 'failure'
  );
}
```

**Layout reference.**

```
Presentation: ✓ (2 of 2 credentials verified)
├─ VP signature: ✓
├─ Credential 1 (obv3p0.openbadge): ✓
│   ├─ cryptographic ✓
│   ├─ trust         ✓
│   ├─ recognition   ✓
│   └─ semantic      ✓
└─ Credential 2 (obv3p0.openbadge): ⚠ (verified, with non-fatal failures)
    ├─ cryptographic ✓
    ├─ trust         ✗ 0 of 1 check passed (1 failed)
    │   └─ trust.registry.issuer — Issuer Not Registered
    ├─ recognition   ✓
    └─ semantic      ✓
```
