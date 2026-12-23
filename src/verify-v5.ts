import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import { b64urlToBytes } from "./base64.js";
import { parseStrictRfc3339UtcOrNaN } from "./date.js";
import { pushErrorOnce } from "./error-utils.js";
import { verifyEs384 } from "./es384.js";
import { assertValidNow } from "./input-validation.js";
import { canonicalBytes } from "./jcs.js";
import { keysetSha256 } from "./keyset.js";
import {
  keyV2Covers,
  retainedKeysV2,
  type Es384KeysetKey,
  type MlDsaKeysetV2Key,
} from "./keyset-v2.js";
import {
  isProofV5,
  isProofV6,
  type ProofV5,
  type ProofV6,
} from "./schema-v5.js";
import type { ProofV7 } from "./schema-v7.js";
import {
  assuranceReasons,
  type VerifyErrorCode,
  type VerifyOptions,
  type VerifyResult,
} from "./verify.js";
import { hasProofV4Coherence } from "./verify-v4.js";

/** Contexte FIPS 204 des preuves v5 et v6 — distinct de celui des v1 à v4 :
 *  une signature ML-DSA-65 d'une génération ne vaut jamais pour l'autre. */
export const ML_DSA_CONTEXT_V2 = new TextEncoder().encode(
  "hcs-witness:proof:v2",
);
const MLDSA_SIG_BYTES = 3309;

function verifyMlDsa65(
  signature: string,
  payload: Uint8Array,
  publicKey: string,
): boolean {
  const sig = b64urlToBytes(signature);
  const pub = b64urlToBytes(publicKey);
  if (sig?.length !== MLDSA_SIG_BYTES || pub === null) return false;
  try {
    return ml_dsa65.verify(sig, payload, pub, { context: ML_DSA_CONTEXT_V2 });
  } catch {
    return false;
  }
}

/**
 * Règles communes v5 et v6, une fois le document conforme à son schéma.
 * SCHEMA_INVALID et KEYSET_INVALID sont terminaux : aucune cryptographie
 * n'est exécutée sur une entrée non validée. Ensuite les erreurs
 * s'accumulent.
 */
export function verifySigned(
  p: ProofV5 | ProofV6 | ProofV7,
  keyset: unknown,
  opts: VerifyOptions | undefined,
): VerifyResult {
  const errors: VerifyErrorCode[] = [];
  const reasons: string[] = [];
  const only = (code: VerifyErrorCode): VerifyResult => ({
    valid: false,
    errors: [code],
    proof_id: p.proof_id,
  });

  const sig = p.sig;
  const unsigned = { ...p } as Record<string, unknown>;
  delete unsigned.sig;
  delete unsigned.anchor;
  let payload: Uint8Array;
  try {
    payload = canonicalBytes(unsigned);
  } catch {
    return only("SCHEMA_INVALID");
  }
  const keys = retainedKeysV2(keyset);
  if (keys === null) return only("KEYSET_INVALID");

  if (
    opts?.expectedKeysetSha256 !== undefined &&
    opts.expectedKeysetSha256 !== keysetSha256(keyset)
  ) {
    pushErrorOnce(errors, "KEYSET_PIN_MISMATCH");
  }

  const issuedMs = parseStrictRfc3339UtcOrNaN(p.issued_at);
  const expiresMs = parseStrictRfc3339UtcOrNaN(p.expires_at);
  if (expiresMs <= issuedMs) pushErrorOnce(errors, "TIMESTAMPS_INCOHERENT");

  const authErrorsStart = errors.length;
  const esKey = keys.find(
    (k): k is Es384KeysetKey => k.alg === "ES384" && k.kid === sig.es384.kid,
  );
  const mlKey = keys.find(
    (k): k is MlDsaKeysetV2Key =>
      k.alg === "ML-DSA-65" && k.kid === sig.mldsa65.kid,
  );
  if (esKey === undefined) pushErrorOnce(errors, "ES384_KID_UNKNOWN");
  if (mlKey === undefined) pushErrorOnce(errors, "MLDSA_KID_UNKNOWN");
  for (const key of [esKey, mlKey]) {
    if (key !== undefined && !keyV2Covers(key, issuedMs)) {
      pushErrorOnce(errors, "KEY_NOT_VALID_AT_ISSUANCE");
    }
  }
  if (esKey !== undefined) {
    const outcome = verifyEs384(sig.es384.value, payload, esKey);
    if (outcome === "high_s") pushErrorOnce(errors, "ES384_HIGH_S");
    if (outcome === "invalid") pushErrorOnce(errors, "ES384_SIG_INVALID");
  }
  if (
    mlKey !== undefined &&
    !verifyMlDsa65(sig.mldsa65.value, payload, mlKey.pub)
  ) {
    pushErrorOnce(errors, "MLDSA_SIG_INVALID");
  }

  if ((p.v === 5 || p.v === 7) && errors.length === authErrorsStart) {
    reasons.push(...assuranceReasons(p.human_factor, p.assurance));
    if (reasons.length > 0) pushErrorOnce(errors, "ASSURANCE_INCONSISTENT");
  }
  if (opts?.now !== undefined && opts.now.getTime() > expiresMs) {
    pushErrorOnce(errors, "PROOF_EXPIRED");
  }
  return {
    valid: errors.length === 0,
    errors,
    proof_id: p.proof_id,
    ...(reasons.length === 0 ? {} : { reasons }),
  };
}

function rejected(document: unknown, expected: number): VerifyResult {
  const record =
    typeof document === "object" && document !== null
      ? (document as Record<string, unknown>)
      : {};
  const versionMismatch = record.v !== undefined && record.v !== expected;
  return {
    valid: false,
    errors: [versionMismatch ? "UNSUPPORTED_VERSION" : "SCHEMA_INVALID"],
    ...(typeof record.proof_id === "string"
      ? { proof_id: record.proof_id }
      : {}),
  };
}

/** Vérifie une preuve individuelle v5 contre la liste de clés v2. */
export function verifyProofV5(
  proof: unknown,
  keyset: unknown,
  opts?: VerifyOptions,
): VerifyResult {
  assertValidNow(opts?.now, "verifyProofV5");
  if (!isProofV5(proof)) return rejected(proof, 5);
  const result = verifySigned(proof, keyset, opts);
  /* Les preuves v5 n'ont pas de bloc browserguard_presence (seule v7
   *  en porte) : l'exigence d'attestation les refuse toujours. */
  if (opts?.requirePresenceAttestation === true) {
    const errors: VerifyErrorCode[] = [...result.errors];
    pushErrorOnce(errors, "BROWSERGUARD_ATTESTATION_REQUIRED");
    return { ...result, valid: false, errors };
  }
  return result;
}

/**
 * Vérifie une enveloppe v6 seule. Ne vérifie PAS les membres : utiliser
 * verifyDocument pour une décision complète.
 */
export function verifyProofV6(
  envelope: unknown,
  keyset: unknown,
  opts?: VerifyOptions,
): VerifyResult {
  assertValidNow(opts?.now, "verifyProofV6");
  return isProofV6(envelope) && hasProofV4Coherence(envelope)
    ? verifySigned(envelope, keyset, opts)
    : rejected(envelope, 6);
}
