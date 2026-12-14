/**
 * The default crypto suites verify ML-DSA Data Integrity proofs
 * (mldsa44/65/87-jcs-2024). Credentials are signed with real ML-DSA keys. The
 * did:key issuer is resolved by the default document loader.
 */

import { describe, it, expect } from 'vitest';
import { issue } from '@interop/vc';
import { DataIntegrityProof } from '@interop/data-integrity-proof';
import * as MldsaMultikey from '@interop/mldsa-multikey';
import {
  mldsa44Jcs2024,
  mldsa65Jcs2024,
  mldsa87Jcs2024
} from '@interop/mldsa-signature';
import { verifyCredential } from '../src/index.js';
import {
  credentialTemplate,
  documentLoader,
  expectSignatureSuccess,
  signatureResult,
  tamper
} from './factories/services/offline-signing.js';

const cases = [
  { algorithm: 'ML-DSA-44', cryptosuite: mldsa44Jcs2024 },
  { algorithm: 'ML-DSA-65', cryptosuite: mldsa65Jcs2024 },
  { algorithm: 'ML-DSA-87', cryptosuite: mldsa87Jcs2024 }
] as const;

describe('default crypto suites: ML-DSA', () => {
  for (const { algorithm, cryptosuite } of cases) {
    describe(cryptosuite.name, () => {
      async function signedCredential() {
        const keyPair = await MldsaMultikey.generate({ algorithm });
        const signer = keyPair.didKeySigner();
        const [did] = signer.id.split('#');
        return (await issue({
          credential: credentialTemplate(did),
          suite: new DataIntegrityProof({
            signer,
            cryptosuite: cryptosuite.createSignCryptosuite()
          }),
          documentLoader
        })) as Record<string, unknown>;
      }

      it('verifies a signed credential', async () => {
        const signed = await signedCredential();
        expect((signed.proof as Record<string, unknown>).cryptosuite).toBe(
          cryptosuite.name
        );
        const result = await verifyCredential({ credential: signed });
        expectSignatureSuccess(result.results);
      });

      it('fails a tampered credential', async () => {
        const signed = await signedCredential();
        const tampered = {
          ...signed,
          credentialSubject: { id: 'did:example:other' }
        };
        const badProof = {
          ...signed,
          proof: tamper(signed.proof as Record<string, unknown>)
        };
        for (const credential of [tampered, badProof]) {
          const result = await verifyCredential({ credential });
          expect(signatureResult(result.results)?.outcome.status).toBe(
            'failure'
          );
        }
      });
    });
  }
});
