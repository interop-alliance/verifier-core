# Architecture

> Internal architecture guide for developers, agents, and downstream consumers.
> For the public API and usage examples, see the [README](../README.md).

## Library overview

`@interop/verifier-core` verifies
[W3C Verifiable Credentials](https://www.w3.org/TR/vc-data-model-2.0/) (v1,
v1.1, and v2) across Node.js, browsers, and React Native. It checks structure,
cryptographic signatures, revocation/suspension status, issuer trust, and schema
conformance — then returns a structured report that lets consumers decide what
"valid" means for their use case.

The library has one entry point (`src/index.ts`), and two modes:

- **Standalone wrappers** — `verifyCredential` and `verifyPresentation` for
  one-shot use. Each call constructs a fresh verifier internally; convenient
  when you only need a single verification.
- **Factory** — `createVerifier(config)` returns a `Verifier` whose
  `verifyCredential` and `verifyPresentation` methods share long-lived
  dependencies (HTTP, cache, crypto, document loader, registries). Use this for
  batch or repeated verification so issuer DID documents, status list
  credentials, and JSON-LD contexts are fetched once and reused.

## Directory structure

```
src/
├── index.ts                         Public API barrel (all exports)
├── verifier.ts                      createVerifier(config) factory + internal context builder (composition root)
├── verify-suite.ts                  Standalone verifyCredential / verifyPresentation wrappers over createVerifier
├── default-suites.ts                Internal: defaultSuites array (core → recognition → proof → registry → status); Open Badges suites are opt-in via the `/openbadges` and `/openbadges/schema` submodules
├── default-services.ts              Internal: lazy factories for default httpGetService, cryptoServices, documentLoader (memoized) + per-call createDefaultCacheService
├── run-suites.ts                    Suite orchestration engine
├── crypto-dispatch.ts               Shared CryptoService selection + invocation, one proof at a time for proof sets (proof suite and status suite)
├── extract-credentials-from.ts      Normalize VP's embedded credentials to array
├── flatten-presentation-results.ts  flattenPresentationResults helper + FlattenedCheckResult provenance-tagged union
├── problem-types.ts                 ProblemTypes const map + ProblemType union (catalog of built-in ProblemDetail.type URIs)
├── declarations.d.ts                Ambient type declarations for untyped DCC packages
├── schemas/                         Minimal Zod envelope gates (structure is judged by the core suite)
│   ├── index.ts                     Re-exports parseCredential, parsePresentation
│   ├── credential.ts                VC gate: @context, type, issuer, credentialSubject; rejects enveloped credentials
│   ├── presentation.ts              VP gate: @context, type, holder
│   ├── issuer.ts                    Issuer: a string, or an object with a string id
│   ├── holder.ts                    Holder: a string, or an object with a string id
│   └── messages.ts                  withMessage: one plain message per gate schema
├── services/                        Ports and adapters for injectable dependencies
│   ├── cache-service/               CacheService port + InMemoryCacheService adapter
│   ├── http-get-service/            HttpGetService port + BuiltinHttpGetService (fetch adapter with URL policy, deadline and byte cap)
│   │   └── url-policy.ts            checkUrl: https only, no localhost / private / link-local / reserved addresses (applied per visible redirect hop)
│   ├── data-integrity-crypto.ts     Default CryptoService implementation (Data Integrity / Linked Data Proofs)
│   ├── registry-lookup.ts           createRegistryLookup factory: builds a LookupIssuers from handlers + cache
│   └── registry-handlers/           Per-type registry handlers behind a port
│       ├── types.ts                 RegistryHandler, RegistryHandlerMap, RegistryHandlerContext, HandlerResult (a `found` result may carry the registry's `entity`)
│       ├── dcc-legacy-handler.ts    DCC legacy DID-list registry
│       ├── oidf-handler.ts          OpenID Federation registry: verifies the entity configuration and subordinate statement (ES256/EdDSA), `iss` / `sub` / `exp`
│       ├── jws-verify.ts            Compact JWS verification against a JWK Set with the shipped key packages
│       ├── jwt-payload-decode.ts    Portable base64url / JWT payload decoding (`@scure/base`, no Buffer)
│       ├── vc-recognition-handler.ts Recognition VC registry (recursively verified via the parent Verifier)
│       └── cache-ttl.ts             TTL helpers (Cache-Control, validUntil)
├── suites/                          Verification suite implementations (default + opt-in suites)
│   ├── core/                        Structure checks (context, VC context, VC structure, VP structure, credential id, proof exists)
│   ├── recognition/                 Pluggable recognizer dispatch; produces normalized credential form
│   ├── proof/                       Signature verification of every proof (dispatches to CryptoService), unsupported proofs, validity period
│   ├── status/                      BitstringStatusList revocation/suspension; non-fatal list-issuer binding check
│   ├── registry/                    Issuer DID lookup via context.lookupIssuers
│   └── trust/                       Opt-in: createIssuerDetailsSuite factory (rich issuer registry metadata via injected lookupDid)
├── openbadges/                      Opt-in submodule (published as `@interop/verifier-core/openbadges`); loads no AJV
│   ├── index.ts                     Curated barrel: semantic suite, individual checks, factory, recognition helpers, problem-type catalog, vocabulary
│   ├── openbadges-suite.ts          openBadgesSemanticSuite (phase: 'semantic', OpenBadgeCredential only)
│   ├── openbadges-zod.ts            Internal tolerant Zod shapes (CredentialSubject / Achievement / Result / ResultDescription)
│   ├── recognize.ts                 isOpenBadgeCredential / isEndorsementCredential predicates (also consumed by schema/)
│   ├── recognizers.ts               obv3p0Recognizer + obv3p0EndorsementRecognizer (RecognizerSpec implementations)
│   ├── problem-types.ts             Obv3ProblemTypes catalog (also exported as OpenBadgesProblemTypes)
│   ├── known-achievement-types.ts   OB_3_0_ACHIEVEMENT_TYPES set + KNOWN_ACHIEVEMENT_TYPES default alias + ACHIEVEMENT_TYPE_EXT_PREFIX
│   ├── result-ref-check.ts          Result.resultDescription → declared ResultDescription.id reference check
│   ├── achieved-level-check.ts      Result.achievedLevel → RubricCriterionLevel.id reference check
│   ├── missing-result-status-check.ts  Result.status presence check when ResultDescription.resultType is 'Status'
│   ├── unknown-achievement-type-check.ts  AchievementType vocabulary check (+ createObv3UnknownAchievementTypeCheck factory)
│   ├── schema/                      Opt-in submodule (published as `@interop/verifier-core/openbadges/schema`); AJV JSON Schema validation
│   │   ├── index.ts                 Barrel: openBadgesSuite, openBadgesSchemaSuite, obv3SchemaCheck, obv3DeclaredSchemaCheck
│   │   ├── schema-suites.ts         openBadgesSchemaSuite + openBadgesSuite (phase: 'semantic', OpenBadgeCredential and EndorsementCredential)
│   │   ├── obv3-schema-check.ts     schema.obv3.json: validates against the vendored schema for the OB type and VC version (Ajv2020, compiled once per process)
│   │   ├── obv3-declared-schema-check.ts  schema.obv3.declared: non-fatal report on a declared credentialSchema that does not fit
│   │   ├── select-schema.ts         getObType / selectObSchema (never reads credentialSchema)
│   │   ├── known-schema-urls.ts     The purl-published and spec-embedded OB 3.0 schema URLs, with the OB type and VC versions each fits
│   │   └── json-schema/             The four OB 3.0 credential JSON Schemas from the spec appendix, generated by scripts/refresh-ob-schemas.mjs
│   └── schemas/                     Strict OB 3.0 envelope Zod schemas (recognition pipeline)
│       ├── fields-v3p0.ts           Shared field builders (IriString, JsonLdTypeField, Obv3p0ContextArray, zodErrorToProblems)
│       ├── classes-v3p0.ts          Inner class schemas (Image, Profile, Achievement, AchievementSubject, Result, ResultDescription, RubricCriterionLevel) + ProfileRefField + ImageField
│       ├── openbadge-credential-v3p0.ts  Strict envelope + parseObv3p0OpenBadgeCredential
│       └── endorsement-credential-v3p0.ts  Strict envelope + parseObv3p0EndorsementCredential
├── types/                           TypeScript type definitions
│   ├── verifier.ts                  Verifier, VerifierConfig (incl. `recognizers`, `phases`), VerifyCredentialCall, VerifyPresentationCall
│   ├── options.ts                   VerifyCredentialOptions / VerifyPresentationOptions = VerifierConfig & VerifyXCall (compat aliases)
│   ├── check.ts                     CheckOutcome, CheckResult, VerificationCheck, VerificationSuite (incl. `applies`, `phase`), SuitePhase
│   ├── context.ts                   VerificationContext, DocumentLoader
│   ├── crypto-service.ts            CryptoService port
│   ├── crypto-suite.ts              CryptoSuite types (legacy LDP / Data Integrity)
│   ├── recognition.ts               RecognizerSpec, RecognitionResult (recognition plugin contract)
│   ├── result.ts                    CredentialVerificationResult / PresentationVerificationResult (incl. `normalizedVerifiableCredential`, `recognizedProfile`, `partial`)
│   ├── http.ts                      HttpGetResult
│   ├── subject.ts                   VerificationSubject
│   ├── problem-detail.ts            ProblemDetail (RFC 9457-inspired; carries `instance` JSON Pointer)
│   └── registry.ts                  EntityIdentityRegistry, LookupIssuers, RegistryLookupResult, RegistryCheckPayload (RegistryMatch / RegistryReference / RegistryEntity)
└── util/                            Internal helpers
    ├── document-loader-from-http-get.ts  Build a JSON-LD loader backed by an HttpGetService; did:web via DidWebResolver's fetchDocument
    ├── registry-cache-key.ts             Stable cache key for a registry list (the sorted ids, JSON-encoded)
    └── json-pointer.ts                   formatJsonPointer (RFC 6901) for ProblemDetail.instance values
```

```
test/
├── fixtures/                            Golden VC objects for smoke / select integration tests
├── verify-credential.spec.ts            End-to-end credential verification
├── verify-presentation.spec.ts          End-to-end presentation verification
├── verifier-cache-sharing.spec.ts       Pins the perf claim: one Verifier shares caches across calls
├── smoke.spec.ts                        Networked interop regression (npm run test:smoke)
├── run-suites.spec.ts                   Suite orchestration tests
├── types.spec.ts                        Type validation tests
├── schemas.spec.ts                      Zod envelope gate tests
├── spec-legal-inputs.spec.ts            Offline real-crypto: spec-legal inputs verify; structure failures fail at core
├── factories/
│   ├── data/                            CredentialFactory + helpers for synthesizing test VCs
│   └── services/                        Service test doubles (FakeCryptoService, FakeHttpGetService, …)
│       ├── build-test-context.ts        buildTestContext: assemble a VerificationContext for suite unit tests
│       ├── fake-verifier.ts             Verifier test double (vc-recognition recursion seam)
│       ├── fake-http-get-service.ts     HttpGetService test double; also counts fetches per URL
│       └── …                            other Fake* factories
├── services/registry-handlers/          Handler unit tests + registry-lookup spec
├── suites/                              Suite-by-suite unit tests (default suites only)
├── openbadges/                          OpenBadges submodule unit + integration specs
│   ├── result-ref-check.spec.ts
│   ├── achieved-level-check.spec.ts
│   ├── missing-result-status-check.spec.ts
│   ├── unknown-achievement-type-check.spec.ts
│   ├── openbadges-submodule.spec.ts     Integration spec: package.json#exports resolution, default-path invariant, opt-in path, factory composition
│   ├── openbadges-no-ajv.spec.ts        /openbadges imports with every AJV module mocked to throw
│   ├── schema/                          Zod class schemas, JSON Schema checks, declared-schema check, schema suites on endorsements
│   ├── schema-files/                    Vendored-schema pins ($id, SHA-256, clean compile) + purl-published twins for the drift test
│   └── fixtures/                        TS-module fixtures for the OB integration spec
└── util/                                Util unit tests
```

## Verification pipeline

```
   ┌──────────────────────────────┐
   │    createVerifier(config)    │  builds httpGetService, cacheService, cryptoServices,
   │      (composition root)      │  documentLoader, lookupIssuers — all reused per call
   └──────────────┬───────────────┘
                  │ verifier.verifyCredential(call)
                  ▼
            ┌──────────┐
            │  Parse   │  minimal Zod envelope gate → pass | parse error
            └────┬─────┘
                 │
                 ▼
            ┌──────────────────┐
            │ Internal context │  per-call build merges long-lived deps + per-call inputs
            │  (per call)      │  (registries override, additionalSuites, challenge, …)
            └────┬─────────────┘
                 │
                 ▼
            ┌──────────┐
            │  Suites  │  runSuites() → CheckResult[]
            └────┬─────┘  core → recognition → proof → registry → status (+ additionalSuites)
                 │        (phase filter applied first; `applies` predicates gate next)
                 ▼
            ┌──────────┐
            │  Report  │  { verified, verifiableCredential,
            │          │    normalizedVerifiableCredential?, recognizedProfile?,
            │          │    results: CheckResult[], partial? }
            └──────────┘
```

**Compose.** `createVerifier(config)` runs once per `Verifier` instance. It
resolves long-lived dependencies — `httpGetService`, `cacheService`,
`cryptoServices`, `documentLoader`, `registries`, per-type `registryHandlers` —
falling back to internal lazy-memoized factories from `default-services.ts` when
the caller omits them. It then builds a single `lookupIssuers` keyed to those
services, and returns a `Verifier` whose methods share all of the above.

**Parse.** A minimal Zod gate (`schemas/credential.ts`) checks only what the
pipeline needs to run safely: that `@context`, `type`, `issuer` and
`credentialSubject` are present and readable. For a presentation,
`schemas/presentation.ts` checks `@context`, `type` and, when present, `holder`.
The gate also rejects enveloped credentials (`EnvelopedVerifiableCredential`,
i.e. VC-JOSE-COSE), which this verifier does not support. A parse failure
produces a synthetic `parsing.envelope` check result with a `PARSING_ERROR`
`ProblemDetail` whose detail is the gate's plain message. The credential is
`unknown` on entry; callers don't need to pre-validate. The gate is not a VC
Data Model validator: structure is judged by `core.vc-structure` /
`core.vp-structure`, which report every violation as a `MALFORMED_VALUE_ERROR`
with a JSON Pointer `instance`. The parse is a gate only: its output is
discarded, and the caller's original object is what the suites verify and what
comes back as `verifiableCredential` / `verifiablePresentation`. Zod rewrites
what it parses (nested objects lose unknown keys, a transform can turn scalars
into arrays), and any rewrite changes the canonicalized N-Quads and breaks the
proof. Suites therefore tolerate raw JSON-LD shapes: `@context` and `type` may
each be a string or an array.

**Context.** Each `verifyCredential` / `verifyPresentation` call builds an
internal `VerificationContext` from the verifier's long-lived services plus
per-call inputs (the parsed credential or presentation, optional
`additionalSuites`, optional `registries` override, optional `challenge` /
`domain` / `unsignedPresentation` for VPs). The context is the seam the suites
consume; it is not a public composition point. Because `documentLoader` and
`cacheService` live on the verifier, they're shared across every call on the
same instance — this is what makes batch verification reuse fetches.

**Suites.** `runSuites()` in `run-suites.ts` iterates suites in order, running
each check sequentially. The default suite order is: **core, recognition, proof,
registry, status**. The proof suite runs `proof.signature`,
`proof.unsupported-proofs` and `proof.validity-period`, in that order. The
informational `registry` suite runs before the `status` suite.
`status.bitstring` and `proof.validity-period` are fatal but set `halts: false`,
so an expired or revoked credential still reports its issuer lookup, its status
list issuer and any caller-added suites. A failed `proof.signature` still halts
everything after it. Each suite carries a `phase` tag
(`'cryptographic' | 'trust' | 'recognition' | 'semantic'`) that drives the
optional phase filter (see
[Phases and two-pass verification](#phases-and-two-pass-verification)) and may
declare an `applies` predicate that gates execution against the current subject
(see [The `applies` predicate](#the-applies-predicate)). Callers can append
custom suites via `additionalSuites`. Open Badges 3.0 verification ships in the
opt-in `/openbadges` and `/openbadges/schema` submodules (see
[Vertical submodules](#vertical-submodules-openbadges-and-beyond)).

**Report.** The result is a `CredentialVerificationResult`: a `verified` boolean
(true if no check marked `fatal` failed) plus a flat `CheckResult[]` array.
Non-fatal failures stay in `results` and `summary` but leave `verified` true.
Each `CheckResult.id` is required and is populated by `runSuites`. `results`
contains every check that ran, was skipped, or was not run after a fatal
failure.

### Presentation flow

`verifyPresentation` follows the same pipeline with two additions:

1. The VP itself runs the `core` suite, where only `core.vp-structure` applies
   to a presentation, and then the proof suite, which verifies its signature
   with a presentation-specific proof purpose. The default crypto service checks
   only the VP's own proof, via `@interop/vc` `verify` with
   `verifyCredentials: false`. That call still checks the VP shape (VC context
   and `VerifiablePresentation` type). Embedded credentials are not verified a
   second time there. A supplied `challenge` selects
   `AuthenticationProofPurpose` with that challenge (and `domain`, if given),
   whatever `proofPurpose` the VP claims. A challenge or domain mismatch is
   reported as `PROOF_PURPOSE_MISMATCH`, not `INVALID_SIGNATURE`. A proof made
   for another purpose is not checked and is reported as `PROOF_UNSUPPORTED`. A
   proof set is verified one proof at a time, like a credential's. Without a
   challenge, an `authentication` proof is verified under a
   `ControllerProofPurpose` with the `authentication` term (signature and key
   authorization only, no challenge or domain comparison). Any other proof uses
   `AssertionProofPurpose`. `verifyPresentation` rejects a `domain` without a
   `challenge`, and an empty-string `challenge`, before any suite runs, with a
   synthetic `proof.signature` failure (`Challenge Required`).
2. Each embedded credential is extracted (`extractCredentialsFrom`) and verified
   individually by recursing into the **same `Verifier` instance**
   (`this.verifyCredential(...)`), so the cache, document loader, crypto
   services, and registries are automatically shared across every embedded VC.

The result is a `PresentationVerificationResult` with `verifiablePresentation`
(the parsed VP), `presentationResults` (VP-level check results), and
`credentialResults` (one `CredentialVerificationResult` per embedded VC). The
`flattenPresentationResults` helper in `src/flatten-presentation-results.ts`
returns a single provenance-tagged `FlattenedCheckResult[]` view when callers
want to iterate every check that ran without losing which credential a check
came from.

### Signature error classification

The default crypto service does not surface `@interop/vc` rejections as a single
`INVALID_SIGNATURE`. `classifySignatureError` in
`src/services/data-integrity-crypto.ts` unwraps the `VerificationError`
aggregate (its `errors[]` keeps each sub-error object, so `name` and other
properties survive) and maps each sub-error onto a `ProblemDetail` type, in this
order:

| Signal                                                                                        | Problem type                                      |
| --------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| A plain `Error` (no `errors[]`) carrying `@interop/vc`'s full validity-date message           | `CREDENTIAL_EXPIRED` / `CREDENTIAL_NOT_YET_VALID` |
| A `jsonld` validation error                                                                   | `PARSING_ERROR`                                   |
| An HTTP error whose URL is the issuer's did:web document                                      | `DID_WEB_UNRESOLVED`                              |
| Any other HTTP error                                                                          | `HTTP_ERROR`                                      |
| `DIDResolutionError` with code `notFound` or `internalError` (a DID driver could not resolve) | `DID_WEB_UNRESOLVED`                              |
| The issuer / controller mismatch message                                                      | `ISSUER_PROOF_MISMATCH`                           |
| The "no driver for this DID method" message                                                   | `VERIFICATION_METHOD_UNRESOLVED`                  |
| `VerificationMethodError` (any code), or a matching message                                   | `VERIFICATION_METHOD_ERROR`                       |
| A challenge or domain mismatch message                                                        | `PROOF_PURPOSE_MISMATCH`                          |
| Anything else                                                                                 | `INVALID_SIGNATURE`                               |

The two typed matches use `name` (and, for `DIDResolutionError`, `code`) rather
than `instanceof`, since a duplicated package copy in `node_modules` would
defeat the latter. Both error classes are defined in
`@interop/data-integrity-core`. `DIDResolutionError` is thrown by the DID
drivers when the DID itself does not resolve. `VerificationMethodError` means
the DID resolved but the method cannot back the proof:
`@interop/jsonld-signatures` throws `notFound` from
`LinkedDataSignature.getVerificationMethod` and `notAuthorized` / `invalidId`
from `ControllerProofPurpose.validate`, and the did:key, did:web and did:webvh
drivers throw `notFound` for a fragment the DID document does not have.
`src/util/verification-method-messages.ts` keeps the libraries' English messages
as a fallback for builds that still throw plain `Error`s.

The library checks validity dates only after the proof verified, and reports a
date failure as a plain `Error`. So the date match requires a plain `Error`, not
a `VerificationError` and with no `errors[]`, whose message matches the
library's wording in full. A date phrase inside a wrapped proof error never
counts. `proof.signature` reads a rejection made only of date problems as a
verified signature, and `proof.validity-period` reports the dates.

Before classifying, the service checks for jsonld-signatures' "no proof matched"
failure: a `VerificationError` wrapping exactly one `NotFoundError` with the
library's full message (`src/util/jsigs-no-match.ts`). That proof was not
checked at all, so it is reported as `PROOF_UNSUPPORTED`. The `detail` says
whether no registered suite supports the cryptosuite or the proof was made for
another purpose.

Each proof of a proof set is dispatched and classified on its own (see
`dispatchProofSetVerification` in `src/crypto-dispatch.ts`). A failing proof's
problems are prefixed with its position and label, such as "Proof 2 of 2
(DataIntegrityProof, eddsa-rdfc-2022): ...".

## The Verifier factory

`createVerifier(config)` returns a `Verifier` with two methods. The split
between configuration and per-call inputs is the core of the design:

| Lives on the verifier (`VerifierConfig`)           | Per call (`VerifyCredentialCall` / `VerifyPresentationCall`)                                        |
| -------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `httpGetService`, `cacheService`, `cryptoServices` | `credential` (or `presentation`)                                                                    |
| `documentLoader`, `registries`, `registryHandlers` | `additionalSuites`, `registries` (per-call override), `challenge`, `domain`, `unsignedPresentation` |

Hold a `Verifier` whenever you'll perform more than one verification. The cache
reuse covers issuer DID documents (via the `CachedResolver` baked into the
document loader), DCC-legacy registry payloads, OIDF entity statements, and any
data the registry handlers store under `cacheService`.

Registry caching is bounded. The OIDF handler caches only the raw entity
statement JWTs, never a verdict: a cached statement is re-verified on every hit
and refetched if it no longer verifies, and its TTL never outlives its `exp`. A
recognition credential is cached for at most an hour, or until its `validUntil`
if sooner. A DID-level lookup result that includes an unchecked registry is
cached for 60 s instead of an hour, so a transient outage is retried soon.

The `cryptoServices` passed to `createVerifier` is the complete and only set
governing proof verification — for presentations, for credentials, and for the
BitstringStatusListCredentials fetched during a status check.

Each `createVerifier()` without an explicit `cacheService` gets a fresh
`InMemoryCacheService`. The default cache is no longer process-wide; two
verifiers built from defaults isolate their cache contents. The default
`BuiltinHttpGetService` is still memoized because the adapter itself is
stateless, and the default crypto stack and document loader are also memoized
for the same reason — only the cache, which holds caller-visible mutable state,
is per-instance by default. To deliberately share cache state across verifiers,
construct one `InMemoryCacheService` (or any `CacheService` adapter) and pass it
as `createVerifier({ cacheService })` to each.

#### Default document loader routing

`defaultDocumentLoaderFor(httpGetService)` always builds the JSON-LD document
loader via `documentLoaderFromHttpGet(httpGetService)` — the same path used when
callers pass their own `httpGetService`. Every remote fetch (JSON-LD contexts,
`did:web` documents, status list credentials) therefore flows through the
verifier's HTTP service, giving caller-installed mocks, retries, and (future)
caches a single chokepoint to observe.

That chokepoint is also where the network policy lives. With the default
`BuiltinHttpGetService`, every fetch (unbundled contexts included) is https-only
and refuses `localhost` and private addresses on every redirect hop it can see
(all of them on Node; only the first and final URLs where the runtime follows
redirects itself, as browsers and React Native do). It also has a deadline and a
byte cap, and it reports failures with fixed text that does not quote the
response. The `allowInsecure` option relaxes only the URL policy, for local
development. The policy does not resolve DNS, so a public name that resolves to
a private address is not caught. A caller-supplied `httpGetService` or
`documentLoader` replaces that policy along with the fetch. See the README's
"Network policy of the built-in HTTP service".

To avoid re-allocating the loader's `CachedResolver` and DID drivers on every
call, the per-service loader is memoized via a module-local
`WeakMap<HttpGetService, DocumentLoader>`. The default service is itself
memoized, so its loader persists for the process; caller services map to one
loader each, GC'd when the caller drops the service. The standalone
`verifyCredential` / `verifyPresentation` wrappers (which build a fresh verifier
per call) reuse the same loader for the default service via this map.

```ts
import { createVerifier } from '@interop/verifier-core';

const verifier = createVerifier({ registries: myRegistries });
for (const credential of batch) {
  const result = await verifier.verifyCredential({ credential });
  // ... handle ...
}
```

### Recursion through the verifier

The `vc-recognition` registry handler needs to recursively verify the
recognition credential it fetches — and it must do so through the _same_
`Verifier` so the recursive call shares caches. That creates a chicken-and-egg
between `createVerifier` (which needs `lookupIssuers` to build its context) and
`createRegistryLookup` (which wants the verifier to thread into handlers).

The fix: `createVerifier` forward-declares the verifier reference, then passes
`createRegistryLookup` a `getVerifier` thunk that closes over a mutable slot.
After the verifier object is built, the slot is filled. Handlers receive the
verifier through `RegistryHandlerContext`, together with the verifier's
`TimeService` (the clock for OIDF `exp` checks), and `vc-recognition` passes
`registries: []` to its recursive `verifier.verifyCredential(...)` as a
recursion guard. Status-list credential proofs do **not** take this path: they
go through `dispatchProofSetVerification` against `cryptoServices` (see the
status suite) rather than a recursive `Verifier.verifyCredential` call.

## Suites and checks

A **suite** is a named, ordered collection of **checks**. A **check** is an
async function that receives a `VerificationSubject` and `VerificationContext`
and returns a `CheckOutcome`.

```
VerificationCheck.execute(subject, context)
       │
       ▼
CheckOutcome
  ├── { status: 'success', message, payload? }
  ├── { status: 'failure', problems: ProblemDetail[], payload? }
  └── { status: 'skipped', reason, code?, haltedBy? }
       │
       ▼
CheckResult: { id, suite, outcome, fatal?, halts?, timing? }
```

`timing` is opt-in: present on every `CheckResult`, `SuiteSummary`, and
top-level result only when the producing call ran with `timing: true`. Additive
— no consumer reads break when the flag is left at its default (`false`). See
[`docs/api/timing.md`](./api/timing.md).

### Key behaviors

- **`appliesTo`** limits a check to credential-only or presentation-only
  subjects. If unset, the check runs for both.
- **`fatal`** on a check means a failure makes `verified` false and halts every
  remaining check for the subject, in that suite and in all later suites. Once
  the subject is known to be invalid, later checks would only report misleading
  follow-on failures or do needless network I/O. Each check that would have run
  still appears in the report, as `skipped` with code `NOT_RUN_AFTER_FATAL`
  (exported as `RUN_SUITES_SKIP_CODES.notRunAfterFatal`), `haltedBy` naming the
  failed check, and reason `Not run: <check-id> failed`, so the report stays
  complete. Suites that would not have run anyway (phase filter, `applies`
  false) stay silent.
- **`halts`** defaults to `fatal`. A fatal check with `halts: false` still makes
  `verified` false when it fails, but later checks run. Use it when the failure
  leaves later checks meaningful. A throwing `applies` predicate on a suite with
  a fatal check halts whatever `halts` says, since every check in that suite is
  then unknown.
- **Throws are contained.** A check whose `execute` throws yields a `failure`
  carrying `CHECK_ERROR` (detail `Check "<id>" threw: <message>`), keeping the
  check's own `fatal` flag. A suite whose `applies` predicate throws yields a
  `<suite-id>.applies` `CHECK_ERROR` failure, fatal when the suite has a fatal
  check that applies to the subject. After a halt, a throwing `applies` is not
  reported; the suite's checks are listed as not run. A
  `CryptoService.canVerify` that throws is reported by the crypto dispatch as
  `threw`. Verification never rejects because a check threw.
- `proof.signature` reports `No Proof` (detail
  `Subject has no proof to verify.`) for an unsigned credential, before it
  consults any crypto service. In the default pipeline the fatal
  `core.proof-exists` halts first, so this outcome only appears when the proof
  suite runs without `core`. A presentation with no proof fails with
  `Presentation Not Signed`, unless the call sets `unsignedPresentation: true`.
  In that case the check is `skipped` and `verified` stays true. A proof that is
  present is always verified, whatever the flag says. `CryptoVerifyOptions`
  carries no `unsignedPresentation`: a `CryptoService` is only asked to verify a
  proof that exists.
- **Failures** carry `ProblemDetail[]` — RFC 9457-inspired structured errors
  with `type` (URI), `title`, and `detail`.
- **Skips** carry a `reason` string explaining why (e.g. "Credential has no
  credentialStatus").
- **`payload`** is an optional, check-specific data result on a `success` or
  `failure` outcome. It is what the check learned, so consumers need not parse
  it back out of the prose. `registry.issuer` emits a `RegistryCheckPayload`;
  `proof.validity-period` emits a `ValidityPeriodPayload` (the stated dates as
  `start` / `end`, each absent when not stated) on every success and failure.

### Default suites

| Suite              | ID            | Phase           | Checks                                                                                                                                                      | Fatal    | Purpose                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| ------------------ | ------------- | --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Core Structure     | `core`        | `cryptographic` | `core.context-exists`, `core.vc-context`, `core.vc-structure`, `core.credential-id`, `core.proof-exists` (credentials); `core.vp-structure` (presentations) | Yes      | Validates basic VC / VP structure before crypto. Runs for presentations too, ahead of `proof`. `core.vc-structure` and `core.vp-structure` check the VC Data Model's structural requirements and report every violation as a `MALFORMED_VALUE_ERROR` with a JSON Pointer `instance`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| Recognition        | `recognition` | `recognition`   | `recognition.profile`                                                                                                                                       | No       | Pluggable recognizer dispatch; produces normalized credential form. Skipped with `no recognizers configured` when none are set, and `no recognizer matched` when none applies.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| Proof Verification | `proof`       | `cryptographic` | `proof.signature`, `proof.unsupported-proofs`, `proof.validity-period` (credentials only)                                                                   | Yes / No | Cryptographic signature verification dispatched via `CryptoService`. A proof set is verified one proof at a time (`dispatchProofSetVerification` hands each `CryptoService` call a shallow copy carrying a single proof), and `proof.signature` passes only when every proof a registered suite can check verified (VC Data Integrity section 4.5). The signature libraries alone accept a set when any one proof verifies. A proof no registered suite supports, or made for another proof purpose, is `PROOF_UNSUPPORTED`; a proof no `CryptoService` takes at all (`canVerify` false) counts the same. Beside a verified proof either is a warning on the non-fatal `proof.unsupported-proofs`, which reads the verification `proof.signature` recorded for the run (`beginProofRun` / `verifyProofSet`, the same per-run shape as `beginStatusListRun`). When no proof could be checked it fails `proof.signature`. A definite rejection of one proof is reported ahead of another proof's thrown error. The crypto service reports a date-only rejection as `CREDENTIAL_EXPIRED` / `CREDENTIAL_NOT_YET_VALID` with `CryptoResult.proofVerified: true`; `proof.signature` reads that flag, not the problem types, as a verified signature. `proof.validity-period` (fatal, `halts: false`) then judges the dates at `VerificationContext.now`, so an authentic but out-of-date credential fails there rather than as `INVALID_SIGNATURE`, and later checks still run. Does **not** check credential status -- see the status suite.                                                                                                                                                                                                                                                                                                                                                                                                   |
| Credential Status  | `status`      | `cryptographic` | `status.bitstring`, `status.list-issuer`                                                                                                                    | Yes / No | Revocation/suspension via BitstringStatusList. **Sole owner** of status verification. `status.bitstring` is fatal with `halts: false`: the credential is authentic by then, so the list issuer, the registry and caller-added suites are still reported after a status failure. A list's proof set is verified proof by proof, so one bad proof makes a bad list. A missing/invalid/expired/not-yet-valid status list, a wrong-typed list, or a set revocation/suspension bit all fail the credential. Only `BitstringStatusListEntry` entries with purpose `revocation` or `suspension` are checked; other entries (legacy types, other purposes such as `refresh`) are ignored, their lists are not fetched, and the outcome names them. A malformed entry (not an object, no string `type`, or a Bitstring entry without a string `statusPurpose`) fails with a `MALFORMED_VALUE_ERROR` pointing at the entry. Each set bit is its own `CREDENTIAL_REVOKED` / `CREDENTIAL_SUSPENDED` problem naming the list URL and index. The status list credential's own proof is verified through the injected `CryptoService`s, same dispatch as any other credential. A Bitstring entry listing more than one `type` is malformed too, since the status list library ignores it. `status.list-issuer` (non-fatal) then compares each list whose proof verified (or was rejected only for its validity dates) with the credential's `issuer` id, including a list that marks the credential revoked, and reports `STATUS_LIST_ISSUER_MISMATCH` per differing list; `verified` is unchanged, since some status services sign every tenant's list with one DID of their own. A list that could not be loaded or whose proof did not verify is not compared; with no mismatch elsewhere the check is skipped. It reads the lists `status.bitstring` verified in the same run, so it only reports in a pass that includes the `cryptographic` phase. |
| Issuer Registry    | `registry`    | `trust`         | `registry.issuer`                                                                                                                                           | No       | Lookup issuer DID in known registries via `context.lookupIssuers`. Outcomes carry a `RegistryCheckPayload` (`matches`, `uncheckedRegistries`) on `outcome.payload`, on success and on failure. Fails with only `REGISTRY_UNCHECKED` when no registry could be checked.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |

Open Badges 3.0 verification (semantic checks and JSON Schema conformance) is no
longer in the default list. It ships as two opt-in submodules (see
[Vertical submodules](#vertical-submodules-openbadges-and-beyond)). The OB suite
bundles are tagged `phase: 'semantic'`.

### Opt-in suites (main entry)

Generic (non-vertical) suites can ship from the **main** entry point while
staying out of `defaultSuites`: they are exported from `src/index.ts` alongside
the built-in suites, and a consumer passes them via a verify call's
`additionalSuites`. Unlike a vertical submodule, they carry no extra
dependencies, so exporting them from the main entry costs nothing for consumers
who don't use them.

| Suite        | ID      | Phase   | Checks                 | Fatal | Purpose                                             |
| ------------ | ------- | ------- | ---------------------- | ----- | --------------------------------------------------- |
| Issuer Trust | `trust` | `trust` | `trust.issuer-details` | No    | Surfaces rich issuer registry metadata on `payload` |

- **`createIssuerDetailsSuite({ lookupDid })`** (`src/suites/trust/`) -- a
  factory for a non-fatal check that surfaces the full issuer registry metadata
  (logo, legal name, homepage, registry org, etc.) on the check outcome's
  `payload` for a UI to consume, unlike the built-in `registry.issuer` check's
  found/not-found verdict. The lookup is injected as a
  `(did) => Promise<{ matchingIssuers }>` function, so the library takes on no
  concrete registry-client dependency; the `matchingIssuers` element type is a
  generic inferred from the caller's `lookupDid`, letting an app keep its own
  richer issuer type end-to-end. The individual `createIssuerDetailsCheck` is
  also exported for a la carte suite composition.

### Phases and two-pass verification

Every built-in suite carries a `phase` tag drawn from
`SuitePhase = 'cryptographic' | 'trust' | 'recognition' | 'semantic'`. The phase
is consumed by the optional `phases?: SuitePhase[]` filter on `VerifierConfig`
(or per-call on `VerifyCredentialCall` / `VerifyPresentationCall`):

- **No `phases:`** — every suite runs (default behavior; the phase tag is
  effectively ignored). `partial` is unset on the result.
- **`phases:` provided** — only suites whose `phase` is in the list run. Suites
  without a `phase` tag bypass the filter and always run, so a custom suite that
  omits `phase` cannot be accidentally skipped by a phase request. All built-in
  suites are explicitly tagged.
- **Auto-include rule** — requesting `'semantic'` automatically adds
  `'recognition'` to the effective phase set so semantic suites can consume the
  normalized credential form.
- **`partial: true`** is set on `CredentialVerificationResult` and
  `PresentationVerificationResult` whenever the consumer passed an explicit
  `phases:` value. Downstream code can use this flag to recognize that the
  result intentionally covers only a subset of the pipeline.

The two-pass workflow this enables: run a full pipeline once
(`verifyPresentation` with no phase filter) to perform cryptographic + trust +
recognition + semantic checks; then later, when the consumer wants to re-run
deeper semantic analysis (e.g. re-deriving a UI summary from a normalized
credential), call `verifyCredential` with `phases: ['semantic']` to skip the
crypto and trust passes while still receiving a normalized form. The union of a
crypto-and-trust pass and a semantic pass is equivalent to a single full pass.

Phase filtering happens **before** the `applies` predicate, and a phase-excluded
suite is invisible — it does not emit a synthetic skipped result even when
explicitly queued via `additionalSuites`.

### Recognition pipeline

The `recognition` suite (id `recognition`, phase `recognition`) runs a single
check, `recognition.profile`, that iterates each `RecognizerSpec` configured on
`VerifierConfig.recognizers` in registration order. The first recognizer whose
`applies(subject)` returns true wins; subsequent recognizers are not consulted.

A `RecognizerSpec` declares:

```ts
interface RecognizerSpec {
  id: string; // e.g. 'obv3p0.openbadge'
  name: string; // human-readable
  applies: (subject: VerificationSubject) => boolean;
  parse: (credential: unknown) => RecognitionResult;
}

type RecognitionResult =
  | { status: 'recognized'; profile: string; normalized: unknown }
  | { status: 'malformed'; profile: string; problems: ProblemDetail[] };
```

The check returns success on `'recognized'` and failure on `'malformed'`. On
success, the normalized credential and profile id flow through a side channel on
the check payload so `verifier.ts` can lift them onto
`CredentialVerificationResult.normalizedVerifiableCredential` and
`CredentialVerificationResult.recognizedProfile`. Consumers narrow on
`recognizedProfile` to access a typed view of the normalized credential.

When no recognizers are configured, `recognition.profile` is skipped with the
reason `no recognizers configured`. When recognizers exist but none applies, the
reason is `no recognizer matched`. Open Badges checking is opt-in, and the skip
reason makes the "never asked" case visible. The `recognition` suite is in
`defaultSuites` so OB recognition only requires passing recognizers via
`VerifierConfig.recognizers` — there is no separate suite to wire in.

Open Badges 3.0 ships two recognizers: `obv3p0Recognizer` (for
`OpenBadgeCredential` / `AchievementCredential`) and
`obv3p0EndorsementRecognizer` (for `EndorsementCredential`). They have mutually
exclusive `applies` predicates so configuring both is safe.

### The `applies` predicate

A `VerificationSuite` may declare an `applies(subject, context)` predicate that
the orchestrator consults after the phase filter. Behavior:

- **Implicit (default suite list):** `applies` returning false silently skips
  the suite — no entries appear in `results`.
- **Explicit (suite passed via `additionalSuites`):** `applies` returning false
  emits a single synthetic `<suite-id>.applies` `'skipped'` `CheckResult` so the
  consumer sees their explicit request was acknowledged but not actionable.

This is what lets a consumer queue `openBadgesSuite` against any credential type
and still receive a clean signal in the result when the credential isn't an Open
Badge — without the OB checks running and producing noise.

### `ProblemDetail.instance` (RFC 9457 + RFC 6901)

`ProblemDetail` carries an optional `instance` field aligned with
[RFC 9457](https://datatracker.ietf.org/doc/html/rfc9457). Failure-outcome
problems from semantic and envelope checks populate `instance` with an
[RFC 6901 JSON Pointer](https://datatracker.ietf.org/doc/html/rfc6901)
identifying the offending portion of the credential — built via the
`formatJsonPointer` helper in `src/util/json-pointer.ts`.

All four refactored OB semantic checks (`OB_INVALID_RESULT_REFERENCE`,
`OB_INVALID_ACHIEVED_LEVEL`, `OB_MISSING_RESULT_STATUS`,
`OB_UNKNOWN_ACHIEVEMENT_TYPE`) emit JSON Pointers (e.g.
`/credentialSubject/result/0/resultDescription`). The strict OB envelope schemas
convert each `ZodIssue.path` into a JSON Pointer via the shared
`zodErrorToProblems` helper in `src/openbadges/schemas/fields-v3p0.ts`, so
malformed-envelope problems are also pinpointed to the failing field.

### Adding a custom suite

```typescript
import { createVerifier, VerificationSuite } from '@interop/verifier-core';

const myCustomSuite: VerificationSuite = {
  id: 'custom',
  name: 'My Custom Checks',
  checks: [
    {
      id: 'custom.my-check',
      name: 'My Check',
      fatal: false,
      execute: async (subject, context) => {
        // ... your logic ...
        return { status: 'success', message: 'Check passed.' };
      }
    }
  ]
};

const verifier = createVerifier();
const result = await verifier.verifyCredential({
  credential,
  additionalSuites: [myCustomSuite]
});
```

## Vertical submodules (OpenBadges, and beyond)

Some verification logic only matters to a subset of credential consumers. Rather
than ship that logic in the default suite list — and pay its cost on every
verification — the library exposes it as an **opt-in submodule** under a
dedicated `package.json#exports` subpath. The first such vertical is Open
Badges, published as `@interop/verifier-core/openbadges` and
`@interop/verifier-core/openbadges/schema`.

A vertical submodule has three properties:

1. **It is not part of `defaultSuites`.** Consumers wire it in explicitly via
   `additionalSuites` on a verify call. Verifiers that don't import the
   submodule pay zero cost for its checks.
2. **It owns its own problem-type catalog.** OB-specific URIs live in
   `src/openbadges/problem-types.ts` (re-exported from the submodule barrel as
   both `OpenBadgesProblemTypes` and `Obv3ProblemTypes`). The core
   `src/problem-types.ts` no longer mirrors these entries; consumers branching
   on OB problems import the submodule's catalog directly.
3. **Heavy dependencies sit behind their own subpath.** AJV and the bundled OB
   3.0 JSON Schemas (about 270 KB) load only from
   `@interop/verifier-core/openbadges/schema` (`src/openbadges/schema/`).
   `src/openbadges/index.ts` imports nothing from `schema/`, so importing
   `/openbadges` loads neither. This matters where a bundler does not tree-shake
   (Metro), and under a Content Security Policy that forbids `unsafe-eval`,
   since AJV compiles with `new Function`. The dependency runs from `schema/` to
   `openbadges/` (recognition helpers, the semantic suite), and the reverse
   import is not allowed.

The `/openbadges` submodule exports `openBadgesSemanticSuite` (tagged
`phase: 'semantic'` and gated by an `applies` predicate that returns true only
for OpenBadgeCredential), individual semantic checks, a factory for
caller-augmented vocabulary (`createObv3UnknownAchievementTypeCheck`),
recognition helpers, two `RecognizerSpec`s (`obv3p0Recognizer`,
`obv3p0EndorsementRecognizer`) plus their strict envelope Zod schemas
(`Obv3p0OpenBadgeCredentialSchema`, `Obv3p0EndorsementCredentialSchema`, along
with their `parseObv3p0…` entry points), the OB-specific problem-type catalog,
and version-scoped `AchievementType` vocabulary (`OB_3_0_ACHIEVEMENT_TYPES`, the
moving `KNOWN_ACHIEVEMENT_TYPES` alias, and the spec-sanctioned
`ACHIEVEMENT_TYPE_EXT_PREFIX = 'ext:'`). The schemas are version-pinned to OB
3.0 so a future OB 3.1 schema can be introduced side-by-side with its own
recognizer rather than mutating the 3.0 shape.

The `/openbadges/schema` submodule exports `openBadgesSchemaSuite` and
`openBadgesSuite` (the semantic checks plus the schema checks). Both are tagged
`phase: 'semantic'` and apply to OpenBadgeCredential and EndorsementCredential.
Inside `openBadgesSuite` the semantic checks skip an endorsement. It also
exports the two checks:

- `obv3SchemaCheck` (`schema.obv3.json`) validates against the OB 3.0 JSON
  Schema for the credential's type and VC version: E.2.1.2
  AchievementCredential, E.2.1.34 AchievementCredentialv1p1, E.2.1.7
  EndorsementCredential or E.2.1.36 EndorsementCredentialv1p1. The schemas are
  copied from the spec appendix into `src/openbadges/schema/json-schema/` by the
  hand-run `scripts/refresh-ob-schemas.mjs`. Nothing is fetched. A module-scope
  `Ajv2020` compiles each schema once per process. The credential's
  `credentialSchema` does not choose the schema.
- `obv3DeclaredSchemaCheck` (`schema.obv3.declared`, non-fatal) compares each
  declared `credentialSchema` entry with that schema. It reports
  `OB_DECLARED_SCHEMA_MISMATCH` for a known OB 3.0 schema URL that does not fit
  and `OB_DECLARED_SCHEMA_NOT_CHECKED` for any other URL, with `instance`
  pointing at the entry.

See the README's
[Open Badges 3.0 verification](../README.md#open-badges-30-verification-opt-in-submodule)
and
[Credential recognition + two-pass verification](../README.md#credential-recognition--two-pass-verification)
sections for the consumer-facing API.

Future verticals (e.g. EU DCC, jurisdiction-specific trust frameworks, or
issuer-specific extensions) follow the same pattern: a directory under
`src/<vertical>/`, a `package.json#exports` entry (`./<vertical>`), one or more
suite bundles in the curated barrel, and an opt-in admission via
`additionalSuites`. The default verifier surface stays small; consumers compose
the verticals they actually need.

## Type system

How the public types connect:

```
VerifierConfig                       (long-lived deps: http, cache, crypto, registries, handlers, loader)
  → createVerifier()
    → Verifier
      → verifyCredential(VerifyCredentialCall)         (per-call: credential, additionalSuites, registries override)
        → internal VerificationContext                  (built per call, not exposed)
          → VerificationSubject ({ verifiableCredential })
          → VerificationSuite[]
            → VerificationCheck.execute(subject, context)
              → CheckOutcome (success | failure | skip)
                → CheckResult (id, suite, outcome, fatal?, halts?, timing?)
        → CredentialVerificationResult                  ({ verified, verifiableCredential, results })
```

`verifyPresentation(VerifyPresentationCall)` follows the same shape, returning a
`PresentationVerificationResult`. Standalone `verifyCredential(opts)` /
`verifyPresentation(opts)` accept `VerifyCredentialOptions` /
`VerifyPresentationOptions`, which are simple type aliases for
`VerifierConfig & VerifyXCall`.

**`ProblemDetail`** is the structured error shape, inspired by RFC 9457 but
without `status` (this is not an HTTP context). Every failure carries one or
more `ProblemDetail` entries with a `type` URI, `title`, and `detail`. An
optional `instance` field carries an RFC 6901 JSON Pointer locating the
offending portion of the credential — see
[`ProblemDetail.instance`](#problemdetailinstance-rfc-9457--rfc-6901).

**`EntityIdentityRegistry`** is a discriminated union (`oidf` | `dcc-legacy` |
`vc-recognition`) configuring which issuer registries to check. The `oidf`
variant uses OpenID Federation trust anchors; `dcc-legacy` uses the older
URL-based DCC registry format; `vc-recognition` consumes a recognition VC issued
by a trust authority.

**`RegistryLookupResult`** is what `LookupIssuers` returns: `found`, plus the
two lists that make up **`RegistryCheckPayload`**, `matches` and
`uncheckedRegistries`. A `RegistryMatch` pairs a `RegistryReference` (`name`,
`type`, and the `url` the registry is read from, which is `trustAnchorEC` for
`oidf`) with an optional `RegistryEntity`, the registry's own record of the
issuer (`name`, `url`, and a copy of the `raw` entry). Because the lookup stops
at the first registry that matches unless run with `exhaustive`, `matches`
normally holds at most one entry. The registry check returns the payload on its
outcome, on success and on failure; a handler supplies the `entity` on its
`found` result. Only the `dcc-legacy` handler fills one in today.

## Result models

`verifyCredential` returns a `CredentialVerificationResult`:

```ts
{
  verified: boolean;
  verifiableCredential: VerifiableCredential;
  results: CheckResult[];
  summary: SuiteSummary[];                   // per-suite rollup (since v2.0.0)
  normalizedVerifiableCredential?: unknown;  // populated when a recognizer matched
  recognizedProfile?: string;                // recognizer id (e.g. 'obv3p0.openbadge')
  partial?: boolean;                         // true when caller passed `phases:`
}
```

`verifyPresentation` returns a `PresentationVerificationResult`:

```ts
{
  verified: boolean;
  verifiablePresentation: VerifiablePresentation;
  presentationResults: CheckResult[];
  credentialResults: CredentialVerificationResult[];
  summary: SuiteSummary[];
  partial?: boolean;
}
```

### Per-suite summaries

`results[]` (on both result types, and on each embedded `credentialResults[i]`)
carries every check that ran, was skipped, or was not run after a fatal failure.
The per-suite rollup lives in `summary[]`. It is computed by a pure helper,
`foldCheckResults` / `computeId` in `src/fold-results.ts`, which is also
exported from the package barrel for consumers that append late results and want
to recompute summaries. Checks halted by a fatal failure are explicit `skipped`
rows with code `NOT_RUN_AFTER_FATAL`, which the summary message reports as "not
run after fatal" (see
[`message` format](api/verification-results.md#message-format)).

Each row carries its namespaced `id` and its `suite` id. `suite` cannot be
recovered from `id`, because a suite id may itself contain dots.

`SuiteSummary.verified` follows the same rule as the top-level `verified`. It is
true unless a check marked `fatal` failed in that suite. A suite can therefore
have `status: 'failure'` with `verified: true` when the failing check is
non-fatal. `fatalFailureAt` names the first fatal failure in a suite. Because a
fatal check with `halts: false` does not stop later suites, more than one
summary can carry it. The top-level `verified` is false exactly when any does.

See [`docs/api/verification-results.md`](api/verification-results.md) for the
full reference, including the `id` namespace, rendering recipes, and the LLM
prompt appendix for downstream UIs.

Both shapes use the suite-based `CheckResult[]` model. Each `CheckResult`
carries a discriminated `CheckOutcome` (`success | failure | skipped`) plus
provenance (suite, check id, fatal flag) and a required `id`, which `runSuites`
populates (the verifier does not set it afterward). It may also carry a
`timing: TaskTiming` populated when the producing call ran with `timing: true`.
The result objects are intentionally lean — no top-level flattened aggregate, no
denormalized lists — so they remain cheap to persist (e.g. into Redis as part of
a long-lived exchange) and to transit over the wire. Field names mirror the
wire-level VC/VP property names so the result can be spread directly into a
downstream variables object whose templates resolve properties by path.

When a single iterable view of every check is convenient,
`flattenPresentationResults(result)` returns a `FlattenedCheckResult[]` that
tags each entry with its provenance (`'presentation'` or
`{ source: 'credential', credentialIndex }`) — see the README for an example.

### Problem-type catalog

`src/problem-types.ts` exports a flat const map of every built-in
`ProblemDetail.type` URI plus a derived `ProblemType` union. The map
deliberately mixes two provenance categories: a small number of W3C VC Data
Model 2.0 §7.1 Verification error identifiers (`PARSING_ERROR` and
`MALFORMED_VALUE_ERROR`) and a larger number of synthesized placeholders that
share the same `https://www.w3.org/TR/vc-data-model#…` prefix as a stable opaque
key but are not defined by the spec. Each entry has per-token JSDoc calling out
its provenance.

Vertical / opt-in problem catalogs live next to their owning vertical and are
re-exported from that vertical's submodule barrel — they are **not** mirrored
into the core `ProblemTypes` map. The first such catalog is
`OpenBadgesProblemTypes` (also exported as `Obv3ProblemTypes`) in
`src/openbadges/problem-types.ts`, surfaced via
`@interop/verifier-core/openbadges`. Current OB entries:
`OB_INVALID_RESULT_REFERENCE`, `OB_INVALID_ACHIEVED_LEVEL`,
`OB_MISSING_RESULT_STATUS`, `OB_UNKNOWN_ACHIEVEMENT_TYPE`,
`OB_DECLARED_SCHEMA_MISMATCH`, `OB_DECLARED_SCHEMA_NOT_CHECKED`. The wire URIs
use the `…#OB_*` shape so they remain stable across OB version updates.
Failure-outcome problems from these checks (and from the strict OB envelope
schemas) populate `ProblemDetail.instance` with an RFC 6901 JSON Pointer
locating the offending field.

`ProblemDetail.type` itself stays typed as `string` so callers writing custom
suites can emit their own URIs without requiring an entry in any catalog.

## Dependencies

### Runtime

| Package                             | Role                                                                         |
| ----------------------------------- | ---------------------------------------------------------------------------- |
| `@interop/vc`                       | Core VC signature verification (used inside `DataIntegrityCryptoService`)    |
| `@interop/jsonld-signatures`        | VP proof verification, Linked Data Proof purposes                            |
| `@interop/data-integrity-core`      | Shared `IDocumentLoader`, key/DID document types, purpose helpers            |
| `@interop/data-integrity-proof`     | DataIntegrityProof wrapper                                                   |
| `@interop/ed25519-signature`        | Ed25519Signature2020 crypto suite + `eddsaRdfc2022` cryptosuite              |
| `@interop/ecdsa-signature`          | `ecdsaRdfc2019` cryptosuite (P-256 / P-384)                                  |
| `@interop/mldsa-signature`          | `mldsa44Jcs2024`, `mldsa65Jcs2024`, `mldsa87Jcs2024` verify cryptosuites     |
| `@interop/mldsa-multikey`           | ML-DSA key deserialization for the document loader's did:key driver          |
| `@interop/ed25519-verification-key` | Ed25519 key deserialization (`from`) for the document loader                 |
| `@interop/security-document-loader` | Bundled JSON-LD context resolution                                           |
| `@interop/did-io`                   | `CachedResolver` and the `DidMethodDriver` interface for DID resolution      |
| `@interop/did-method-key`           | did:key resolution driver used by the document loader                        |
| `@interop/did-web-resolver`         | did:web resolution driver used by the document loader                        |
| `@interop/did-method-webvh`         | did:webvh resolution driver, fed through the injected `HttpGetService`       |
| `@interop/vc-bitstring-status-list` | Status list loading, purpose matching, bitstring decoding, and index reading |
| `zod`                               | Minimal input envelope gate; strict OB 3.0 envelopes (`/openbadges`)         |
| `ajv` / `ajv-formats`               | JSON Schema validation for OBv3 schema checks (`/openbadges/schema` only)    |
| `klona`                             | Deep clone of cached registry lookup results                                 |

### Test

Vitest for unit tests (v8 coverage), Playwright for browser testing, ESLint +
Prettier for lint and formatting.

## Testing

**Runner.** Vitest, running TypeScript directly (no compile step). `pnpm test`
runs lint plus the offline unit suite; `pnpm run test-coverage` adds v8
coverage; `pnpm run test:smoke` runs the networked interop regression; browser
tests run separately via `pnpm run test-browser` (Playwright).

**Structure.** Top-level specs test the public API end-to-end
(`verify-credential.spec.ts`, `verify-presentation.spec.ts`,
`verifier-cache-sharing.spec.ts`). Suite-focused specs in `test/suites/` test
individual checks in isolation against a hand-built context via
`buildTestContext` (test-only helper at
`test/factories/services/build-test-context.ts`).

**Fixtures.** `test/fixtures/` holds curated golden credentials for
`smoke.spec.ts` and a few integration cases. Suite tests use composable
factories under `test/factories/` with fake crypto and loaders so the default
unit run stays offline.

## Architectural direction

The codebase is built around a
[hexagonal architecture](https://alistair.cockburn.us/hexagonal-architecture/)
(ports and adapters). The goal is a library that is environment-agnostic,
thoroughly testable without network dependencies, and composable — consumers
wire in exactly the behavior they need.

### What's already hexagonal

- **`createVerifier(...)` is the composition root.** All concrete adapters
  (`HttpGetService`, `CacheService`, `CryptoService[]`, `DocumentLoader`,
  `RegistryHandlerMap`, `TimeService`) are injectable on `VerifierConfig`;
  defaults live in internal lazy factories (`default-services.ts`) and are not
  exported.
- **`TimeService` is the clock seam.** Wall-clock and monotonic time both flow
  through `VerificationContext.timeService` (default `RealTimeService`). The
  orchestrator (`runSuites`) uses it to populate `TaskTiming` when
  `timing: true`. `createVerifier(...)` reads it once per verify call into
  `VerificationContext.now`; `proof.signature` and `status.bitstring` pass that
  instant to the crypto service as `CryptoVerifyOptions.now`, so credential and
  status list validity are judged at the same instant however long the list
  fetches take, and a `FakeTimeService` moves both. `proof.validity-period`
  judges the credential's dates at the same instant. The default crypto service
  compares dates exactly against it (zero clock skew), so the two agree, and it
  reports an authentic but out-of-date document as `CREDENTIAL_EXPIRED` /
  `CREDENTIAL_NOT_YET_VALID` rather than `INVALID_SIGNATURE`, with
  `CryptoResult.proofVerified: true`. `proof.signature` reads that flag as a
  verified signature; `status.bitstring` maps the problems onto
  `STATUS_LIST_EXPIRED` / `STATUS_LIST_NOT_YET_VALID` and records a flagged list
  for `status.list-issuer`. A custom `CryptoService` that judges dates reports
  the same two URIs and sets the flag only once the proof verified; without it
  the rejection is a signature failure. Checks may use the clock for any other
  time-sensitive decision (key rotation). Tests pass `FakeTimeService` for
  deterministic exact-value assertions on every `TaskTiming` field.
- **Suites are plugins** with a uniform `VerificationCheck` interface. Adding a
  new check or suite requires no changes to the core orchestration; callers
  append via `additionalSuites`.
- **`VerificationContext` carries injected services** (document loader, crypto
  services, cache, registries, `lookupIssuers`). Built per call by the verifier;
  not a public composition point.
- **`CheckOutcome` is a clean discriminated union** (success | failure | skip) —
  no exceptions for verification failures.
- **`lookupIssuers` is built per-`Verifier`** and threaded into handlers via
  `RegistryHandlerContext`, including the verifier itself (via a thunk) so
  `vc-recognition` can recursively verify the recognition VC through the same
  instance with a `registries: []` recursion guard.
- **`RegistryHandler` is a port.** Callers can override or extend the per-type
  handler map by passing `registryHandlers` on `VerifierConfig`.
- **No dynamic imports in `src/`.** The proof suite is statically wired;
  recursion through the verifier replaced the old dynamic-import seam from
  `vc-recognition-handler` into `verify-suite`.

### What's not yet hexagonal

- **Proof suite** dispatches via `CryptoService.canVerify(...)` (a port), but
  the default implementation embeds `@interop/vc` and
  `@interop/jsonld-signatures` directly inside `DataIntegrityCryptoService`.
  Replacing the default crypto service requires understanding the LD-Proofs /
  Data Integrity internals. The default crypto service verifies signatures only.
  Credential status checking is the sole responsibility of the status suite
  (P-E, 2026-04-19).
- **Status suite** consumes `@interop/vc-bitstring-status-list` for status list
  loading, purpose matching, bitstring decoding, and index reading. The status
  list credential's proof is injected through that library's
  `verifyStatusListCredential` hook and verified through the injected
  `CryptoService`s via `src/crypto-dispatch.ts` -- the same dispatch, one proof
  at a time, that presentations and credentials use. The hook records each list
  whose proof verified (or was rejected only for its validity dates) in a
  `WeakMap` keyed by the `VerificationContext` of the current `status.bitstring`
  run (the run starts by dropping any earlier record on that context), and the
  non-fatal `status.list-issuer` check takes those lists back out, so a list is
  fetched once per run and nothing is kept across runs on a reused context.
  Because of that hand-off the issuer check sits in the `cryptographic` phase
  next to `status.bitstring`; a `phases: ['trust']` pass does not report it. The
  list's `issuer` is the proven signer only when the crypto service binds issuer
  to signing key, as the default `DataIntegrityCryptoService` does. Recursively
  calling `Verifier.verifyCredential` on the status list credential is deferred
  (it needs a recursion guard the status suite cannot currently express without
  a suite-suppression API).
- **Registry handlers** (`dcc-legacy`, `oidf`, `vc-recognition`) consume
  third-party clients and parsing libraries inline rather than through narrower
  ports -- though they do share the verifier's `httpGetService`, `cacheService`
  and `timeService`, so caching, HTTP and clock behavior are uniform. The OIDF
  handler's JWS verification (`jws-verify.ts`) is wired directly to the
  `@interop/ecdsa-multikey` and `@interop/ed25519-verification-key` packages;
  the ES256 path verifies through WebCrypto, so React Native needs a WebCrypto
  polyfill for it.
- **OBv3 schema check** uses AJV directly, through a module-scope `Ajv2020` that
  compiles each vendored schema once per process. A `JsonSchemaValidator` port
  would let consumers swap in a different validator. (The check already lives in
  the opt-in `/openbadges/schema` submodule, so consumers who don't care about
  Open Badges JSON Schema validation pay zero cost for it.)
- **Cache TTL math bypasses the clock seam.** `TimeService` is the clock seam
  for verification decisions (see above) and reaches the registry handlers
  through `RegistryHandlerContext`, where the OIDF handler reads it for `exp`
  checks and `exp`-bounded TTLs, and the `vc-recognition` handler passes its
  reading to `ttlFromValidUntil` (`services/registry-handlers/cache-ttl.ts`).
  The in-memory cache's expiry comparison
  (`services/cache-service/in-memory-cache-service.ts`) still reads `Date.now()`
  directly, so a verifier built on a `FakeTimeService` computes TTLs on the fake
  clock but ages its cache entries against the real system clock.

### Direction

With `HttpGetService`, `CacheService`, `CryptoService`, and `RegistryHandler`
ports in place, the remaining hexagonal work is:

1. Wrap AJV behind a `JsonSchemaValidator` port. (The "lift the OBv3 schema
   check into a separate vertical" half of this item is done. See the
   `/openbadges/schema` submodule.)
2. Thread the existing `TimeService` seam through the caching layer so TTL and
   cache-expiry behavior is testable on the same clock as verification.
3. Support proof chains (`previousProof`). The `CryptoService` port already sees
   one proof at a time: `dispatchProofSetVerification` splits a proof set before
   dispatch, so a new service needs no proof-set logic of its own. A proof chain
   needs each proof checked against the ones before it, which neither the
   per-proof dispatch nor the underlying libraries do yet.

This is a direction, not a mandate. Progress is incremental — each change that
moves a concrete dependency behind an interface moves the library closer to the
target architecture.
