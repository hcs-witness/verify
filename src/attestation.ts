import { slh_dsa_sha2_192s } from "@noble/post-quantum/slh-dsa.js";

import { b64urlToBytes } from "./base64.js";
import { checkSchema, type JsonSchema } from "./check.js";
import { RFC3339_UTC_PATTERN } from "./date.js";
import { canonicalBytes, hasLoneSurrogate } from "./jcs.js";

/**
 * Attestation de lot détachée (ADR 0078) : signature SLH-DSA-SHA2-192s
 * de la racine Merkle d'un lot d'ancrage, dans un document versionné
 * distinct de la preuve — le format de preuve v4 est inchangé.
 *
 * Le message signé est la sérialisation JCS (RFC 8785) du contenu
 * {format, batch_id, merkle_root, created_at}, avec le paramètre de
 * contexte FIPS 205 « gateguard:anchor:v1 » — jamais réutilisé par les
 * preuves (contexte FIPS 204 « gateguard:proof:v1 »).
 */

export const ATTESTATION_FORMAT_V1 = "hcs-witness-batch-attestation/v1";
export const SLH_DSA_ALG = "SLH-DSA-SHA2-192s";
export const SLH_DSA_CONTEXT = new TextEncoder().encode("gateguard:anchor:v1");
export const SLH_DSA_SIG_BYTES = 16_224;
export const SLH_DSA_PUB_BYTES = 48;

const hex64: JsonSchema = { type: "string", pattern: "^[0-9a-f]{64}$" };
const b64url: JsonSchema = { type: "string", pattern: "^[A-Za-z0-9_-]+$" };
const rfc3339Utc: JsonSchema = {
  type: "string",
  pattern: RFC3339_UTC_PATTERN,
};

/** Schéma strict de l'attestation de lot — tout champ inconnu est rejeté. */
export const batchAttestationSchema: JsonSchema = {
  type: "object",
  required: ["format", "batch_id", "merkle_root", "created_at", "sig"],
  additionalProperties: false,
  properties: {
    format: { const: ATTESTATION_FORMAT_V1, type: "string" },
    batch_id: { type: "string", minLength: 1 },
    merkle_root: hex64,
    created_at: rfc3339Utc,
    sig: {
      type: "object",
      required: ["alg", "kid", "value"],
      additionalProperties: false,
      properties: {
        alg: { const: SLH_DSA_ALG, type: "string" },
        kid: { type: "string", minLength: 1 },
        value: b64url,
      },
    },
  },
};

export interface BatchAttestation {
  format: typeof ATTESTATION_FORMAT_V1;
  batch_id: string;
  merkle_root: string;
  created_at: string;
  sig: {
    alg: typeof SLH_DSA_ALG;
    kid: string;
    value: string;
  };
}

export function isBatchAttestation(value: unknown): value is BatchAttestation {
  return checkSchema(batchAttestationSchema, value) && !hasLoneSurrogate(value);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Le contenu signé de l'attestation — JCS du document sans `sig`.
 * Lève NonJsonValueError sur une valeur non JSON, jamais à attendre
 * d'une entrée conforme au schéma.
 */
export function attestationSignedBytes(
  attestation: BatchAttestation,
): Uint8Array {
  return canonicalBytes({
    format: attestation.format,
    batch_id: attestation.batch_id,
    merkle_root: attestation.merkle_root,
    created_at: attestation.created_at,
  });
}

export type AttestationVerdict =
  | "verified"
  | "schema_invalid"
  | "unsupported_format"
  | "sig_malformed"
  | "sig_invalid"
  | "key_malformed";

export interface AttestationCheck {
  readonly verdict: AttestationVerdict;
  /** L'attestation est conforme au schéma (indépendant de la signature). */
  readonly schemaValid: boolean;
}

/**
 * Vérification cryptographique pure d'une attestation contre une clé
 * publique SLH-DSA-SHA2-192s (48 octets). Aucune politique — le
 * classement strict/grâce/périodes est dans batch-signature.ts.
 * Ne jette jamais sur entrée malformée ; les exceptions internes ne
 * sont pas converties.
 */
export function checkBatchAttestation(
  attestation: unknown,
  publicKey: Uint8Array,
): AttestationCheck {
  if (!isObject(attestation)) {
    return { verdict: "schema_invalid", schemaValid: false };
  }
  if (
    typeof attestation.format === "string" &&
    attestation.format !== ATTESTATION_FORMAT_V1
  ) {
    return { verdict: "unsupported_format", schemaValid: false };
  }
  if (!isBatchAttestation(attestation)) {
    return { verdict: "schema_invalid", schemaValid: false };
  }
  if (
    !(publicKey instanceof Uint8Array) ||
    publicKey.length !== SLH_DSA_PUB_BYTES
  ) {
    return { verdict: "key_malformed", schemaValid: true };
  }
  const sigBytes = b64urlToBytes(attestation.sig.value);
  if (sigBytes === null || sigBytes.length !== SLH_DSA_SIG_BYTES) {
    return { verdict: "sig_malformed", schemaValid: true };
  }
  const message = attestationSignedBytes(attestation);
  const valid = slh_dsa_sha2_192s.verify(sigBytes, message, publicKey, {
    context: SLH_DSA_CONTEXT,
  });
  return {
    verdict: valid ? "verified" : "sig_invalid",
    schemaValid: true,
  };
}
