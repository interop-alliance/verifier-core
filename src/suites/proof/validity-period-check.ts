import { VerificationCheck, CheckOutcome } from '../../types/check.js';
import { ProblemDetail } from '../../types/problem-detail.js';
import { VerificationSubject } from '../../types/subject.js';
import { VerificationContext } from '../../types/context.js';
import { VALIDITY_PROPERTIES, vcVersionOf } from '../../util/vc-contexts.js';
import { dateRejectionProblem } from '../../util/vc-date-messages.js';

/**
 * Machine-readable `code` values carried on this check's `'skipped'`
 * outcomes. Branch on these rather than on the prose `reason`.
 */
export const VALIDITY_PERIOD_SKIP_CODES = {
  /** The first `@context` entry is neither VC context, so the date names are unknown. */
  unknownVersion: 'unknown-vc-version',
  /** A stated date is not a string naming a date. */
  unparseableDate: 'unparseable-date'
} as const;

/**
 * What `proof.validity-period` read: the credential's stated start and
 * end dates, as the credential wrote them, under one name per bound
 * whichever VC version named them. A bound the credential does not state
 * is absent, so a consumer deciding whether to show an expiry reads `end`
 * here rather than the credential's own dates. Carried on every success
 * and failure outcome, so an expired credential's end date is here too.
 */
export type ValidityPeriodPayload = { start?: string; end?: string };

/**
 * The date `value` names, with the string as the credential wrote it:
 * `undefined` when the property is absent, `null` when it is present but
 * is not a string naming a date.
 */
function dateOf(
  value: unknown
): { stated: string; date: Date } | undefined | null {
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== 'string') {
    return null;
  }
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : { stated: value, date };
}

/**
 * Validity period check: the credential's own dates against
 * {@link VerificationContext.now}, the instant `proof.signature` and
 * `status.bitstring` judge at too.
 *
 * The version comes from the first `@context` entry, as in `@interop/vc`
 * and `core.vc-structure`: v1 reads `issuanceDate` / `expirationDate`, v2
 * `validFrom` / `validUntil`. The comparisons are the library's: expired
 * once the clock is past the end, not yet valid while it is before the
 * start. Every fault is reported, not only the first.
 *
 * A credential whose version cannot be read, or whose stated date does
 * not parse, is skipped with a {@link VALIDITY_PERIOD_SKIP_CODES} code
 * rather than passed: there is no validity period to judge. In the
 * default chain `core.vc-structure` has already failed the credential for
 * either, so the skip is seen only when this check runs on its own.
 *
 * Every success and failure outcome carries a {@link ValidityPeriodPayload}:
 * the stated dates under `start` / `end`, each absent when the credential
 * states none. A pass with an empty payload stated no validity period.
 *
 * It runs after `proof.signature`, so by the time it runs the credential
 * is authentic. Being out of date makes it unusable, so the check is
 * fatal (`verified: false`). Whether it was also revoked, and whether its
 * issuer is registered, still matter to a verifier, so it does not halt
 * the checks after it (`halts: false`).
 */
export const validityPeriodCheck: VerificationCheck = {
  id: 'proof.validity-period',
  name: 'Validity Period',
  description:
    "Checks the credential's validity dates against the verifier's clock.",
  fatal: true,
  halts: false,
  appliesTo: ['verifiableCredential'],
  execute: async (
    subject: VerificationSubject,
    context: VerificationContext
  ): Promise<CheckOutcome> => {
    const credential = subject.verifiableCredential as
      Record<string, unknown> | undefined;
    if (!credential) {
      return {
        status: 'skipped',
        reason: 'No verifiable credential found in subject.'
      };
    }

    const version = vcVersionOf(credential['@context']);
    if (!version) {
      return {
        status: 'skipped',
        reason:
          'The first @context entry is not a VC context, so the validity period cannot be read.',
        code: VALIDITY_PERIOD_SKIP_CODES.unknownVersion
      };
    }
    const properties = VALIDITY_PROPERTIES[version];
    const start = dateOf(credential[properties.start]);
    const end = dateOf(credential[properties.end]);
    if (start === null || end === null) {
      const field = start === null ? properties.start : properties.end;
      return {
        status: 'skipped',
        reason: `${field} is not a date, so the validity period cannot be judged.`,
        code: VALIDITY_PERIOD_SKIP_CODES.unparseableDate
      };
    }
    const payload: ValidityPeriodPayload = {};
    if (start) {
      payload.start = start.stated;
    }
    if (end) {
      payload.end = end.stated;
    }

    const { now } = context;
    const problems: ProblemDetail[] = [];
    if (end && now > end.date) {
      problems.push(
        dateRejectionProblem('expired', credential, now, properties.end)
      );
    }
    if (start && now < start.date) {
      problems.push(
        dateRejectionProblem('not-yet-valid', credential, now, properties.start)
      );
    }

    if (problems.length > 0) {
      return { status: 'failure', problems, payload };
    }
    const message =
      start || end
        ? 'The credential is within its validity period.'
        : 'No validity period stated.';
    return { status: 'success', message, payload };
  }
};
