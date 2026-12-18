import { createPublicKey, verify as cryptoVerify } from "node:crypto";

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import { b64urlToBytes } from "./base64.js";
import { parseStrictRfc3339UtcOrNaN } from "./date.js";
import { pushErrorOnce } from "./error-utils.js";
import { assertValidNow } from "./input-validation.js";
import { canonicalBytes } from "./jcs.js";
import {
  isKeyset,
  keysetSha256,
  type Keyset,
  type Es256KeysetKey,
  type MlDsaKeysetKey,
} from "./keyset.js";
import { isProofV4, type ProofV4 } from "./schema.js";
import {
  ML_DSA_CONTEXT,
  type VerifyErrorCode,
  type VerifyOptions,
  type VerifyResult,
} from "./verify.js";

const ES256_SIG_BYTES = 64;
const MLDSA_SIG_BYTES = 3309;
/** Ordre du groupe P-256 (secp256r1) — constante publique NIST. */
const P256_ORDER =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

function parseTime(value: string): number {
  return parseStrictRfc3339UtcOrNaN(value);
}

function keyCoversIssuance(
  key: Keyset["keys"][number],
  issuedMs: number,
): boolean {
  const nb = parseTime(key.not_before);
  if (Number.isNaN(nb) || issuedMs < nb) return false;
  const na = key.not_after === undefined ? undefined : parseTime(key.not_after);
  if (na === undefined) return true;
  return !Number.isNaN(na) && issuedMs <= na;
}

function objectValues(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

/**
 * Cohérence structurelle v4 non exprimable dans le schéma JSON.
 * Suit l'implémentation plateforme : pour « approved », les références
 * couvrent à la fois tous les sujets et le seuil requis.
 */
export function hasProofV4Coherence(p: Omit<ProofV4, "v" | "sig">): boolean {
  if (!p.proof_id.startsWith("ggp_")) return false;
  const subjects = p.subject_refs;
  if (
    subjects.length === 0 ||
    subjects.length > 5 ||
    subjects.some((r) => r.length === 0) ||
    new Set(subjects).size !== subjects.length
  ) {
    return false;
  }
  const entries = p.approvals;
  if (entries.length === 0 || entries.length > 5) return false;
  const approvalIds = new Set<string>();
  const proofIds = new Set<string>();
  for (const entry of entries) {
    if (approvalIds.has(entry.approval_id) || proofIds.has(entry.proof_id)) {
      return false;
    }
    approvalIds.add(entry.approval_id);
    proofIds.add(entry.proof_id);
  }
  if (subjects.length < p.required_approvals) return false;
  if (p.decision !== "approved") return true;
  return (
    entries.length >= p.required_approvals && entries.length >= subjects.length
  );
}

/**
 * Vérifie l'authenticité et la cohérence d'une enveloppe v4 seule.
 * Ceci ne vérifie PAS les membres du lot : utiliser verifyDocument pour
 * une décision complète. Ne jette jamais pour une entrée JSON malformée.
 */
export function verifyProofV4(
  envelope: unknown,
  keyset: unknown,
  opts?: VerifyOptions,
): VerifyResult {
  assertValidNow(opts?.now, "verifyProofV4");
  const errors: VerifyErrorCode[] = [];
  const done = (proofId?: string): VerifyResult => ({
    valid: errors.length === 0,
    errors,
    ...(proofId === undefined ? {} : { proof_id: proofId }),
  });
  const obj = objectValues(envelope);
  if (obj === null) {
    return { valid: false, errors: ["SCHEMA_INVALID"] };
  }
  const proofId = typeof obj.proof_id === "string" ? obj.proof_id : undefined;
  if (obj.v !== 4) {
    return {
      valid: false,
      errors: [obj.v === undefined ? "SCHEMA_INVALID" : "UNSUPPORTED_VERSION"],
      ...(proofId === undefined ? {} : { proof_id: proofId }),
    };
  }
  if (!isProofV4(envelope)) {
    return {
      valid: false,
      errors: ["SCHEMA_INVALID"],
      ...(proofId === undefined ? {} : { proof_id: proofId }),
    };
  }
  const p: ProofV4 = envelope;
  if (!hasProofV4Coherence(p)) {
    pushErrorOnce(errors, "SCHEMA_INVALID");
  }

  const issuedMs = parseTime(p.issued_at);
  const expiresMs = parseTime(p.expires_at);
  if (Number.isNaN(issuedMs) || Number.isNaN(expiresMs)) {
    pushErrorOnce(errors, "SCHEMA_INVALID");
  } else if (expiresMs <= issuedMs) {
    pushErrorOnce(errors, "TIMESTAMPS_INCOHERENT");
  }

  if (!isKeyset(keyset)) {
    pushErrorOnce(errors, "KEYSET_INVALID");
    return done(p.proof_id);
  }
  const ks: Keyset = keyset;
  if (
    opts?.expectedKeysetSha256 !== undefined &&
    opts.expectedKeysetSha256 !== keysetSha256(ks)
  ) {
    pushErrorOnce(errors, "KEYSET_PIN_MISMATCH");
  }

  const esKey = ks.keys.find(
    (k): k is Es256KeysetKey => k.alg === "ES256" && k.kid === p.sig.es256.kid,
  );
  const mlKey = ks.keys.find(
    (k): k is MlDsaKeysetKey =>
      k.alg === "ML-DSA-65" && k.kid === p.sig.mldsa65.kid,
  );
  if (esKey === undefined) pushErrorOnce(errors, "ES256_KID_UNKNOWN");
  if (mlKey === undefined) pushErrorOnce(errors, "MLDSA_KID_UNKNOWN");
  if (
    !Number.isNaN(issuedMs) &&
    ((esKey !== undefined && !keyCoversIssuance(esKey, issuedMs)) ||
      (mlKey !== undefined && !keyCoversIssuance(mlKey, issuedMs)))
  ) {
    pushErrorOnce(errors, "KEY_NOT_VALID_AT_ISSUANCE");
  }

  const unsigned = { ...p } as Record<string, unknown>;
  delete unsigned.sig;
  delete unsigned.anchor;
  // La canonisation JCS refuse les demi-paires de substitution isolées
  // (RFC 8785) : un tel document ne peut pas avoir de signature valide
  // — même traitement qu'en v1/v2/v3, jamais d'exception non rattrapée.
  let payload: Uint8Array;
  try {
    payload = canonicalBytes(unsigned);
  } catch {
    pushErrorOnce(errors, "SCHEMA_INVALID");
    return done(p.proof_id);
  }

  if (esKey !== undefined) {
    const sig = b64urlToBytes(p.sig.es256.value);
    if (sig?.length !== ES256_SIG_BYTES) {
      pushErrorOnce(errors, "ES256_SIG_INVALID");
    } else {
      const s = BigInt(
        `0x${[...sig.subarray(32)].map((b) => b.toString(16).padStart(2, "0")).join("")}`,
      );
      if (s > P256_ORDER / 2n) {
        pushErrorOnce(errors, "ES256_HIGH_S");
      } else {
        let ok = false;
        try {
          const pub = createPublicKey({
            key: {
              kty: "EC",
              crv: "P-256",
              x: esKey.x,
              y: esKey.y,
            },
            format: "jwk",
          });
          ok = cryptoVerify(
            "sha256",
            payload,
            { key: pub, dsaEncoding: "ieee-p1363" },
            sig,
          );
        } catch {
          ok = false;
        }
        if (!ok) pushErrorOnce(errors, "ES256_SIG_INVALID");
      }
    }
  }

  if (mlKey !== undefined) {
    const sig = b64urlToBytes(p.sig.mldsa65.value);
    const pub = b64urlToBytes(mlKey.pub);
    if (sig?.length !== MLDSA_SIG_BYTES) {
      pushErrorOnce(errors, "MLDSA_SIG_INVALID");
    } else {
      let ok = false;
      try {
        ok =
          pub === null
            ? false
            : ml_dsa65.verify(sig, payload, pub, {
                context: ML_DSA_CONTEXT,
              });
      } catch {
        ok = false;
      }
      if (!ok) pushErrorOnce(errors, "MLDSA_SIG_INVALID");
    }
  }

  if (
    opts?.now !== undefined &&
    !Number.isNaN(expiresMs) &&
    opts.now.getTime() > expiresMs
  ) {
    pushErrorOnce(errors, "PROOF_EXPIRED");
  }
  return done(p.proof_id);
}
