import { SLH_DSA_PUB_BYTES } from "./attestation.js";
import { b64urlToBytes } from "./base64.js";
import { checkSchema, type JsonSchema } from "./check.js";
import { hasDuplicateKid } from "./keyset.js";
import { parseStrictRfc3339UtcOrNaN, RFC3339_UTC_PATTERN } from "./date.js";
import { canonicalBytes, hasLoneSurrogate } from "./jcs.js";
import { sha256 } from "./hash.js";

/**
 * Document de clés des attestations de lot (ADR 0078, amendement
 * d'implémentation) : publication SÉPARÉE du jeu de clés des preuves.
 *
 * Le schéma du jeu de clés des preuves est strictement fermé dans
 * toutes les versions publiées du vérificateur (additionalProperties:
 * false, deux types de clés) : y ajouter la clé SLH-DSA ferait échouer
 * les intégrateurs figés en KEYSET_INVALID — mesuré sur les versions
 * 2.0.0 à 2.2.0 publiées. Les clés SLH-DSA et les périodes de signature
 * vivent donc dans ce document distinct, versionné dès le premier jour.
 */

export const ANCHOR_KEYS_FORMAT_V1 = "hcs-witness-anchor-keys/v1";

const b64url: JsonSchema = { type: "string", pattern: "^[A-Za-z0-9_-]+$" };
const rfc3339Utc: JsonSchema = {
  type: "string",
  pattern: RFC3339_UTC_PATTERN,
};

const slhKey: JsonSchema = {
  type: "object",
  required: ["kty", "alg", "pub", "use", "kid", "status", "not_before"],
  additionalProperties: false,
  properties: {
    kty: { const: "AKP", type: "string" },
    alg: { const: "SLH-DSA-SHA2-192s", type: "string" },
    pub: b64url,
    use: { const: "sig", type: "string" },
    kid: { type: "string", minLength: 1 },
    status: {
      anyOf: [
        { const: "active", type: "string" },
        { const: "retired", type: "string" },
      ],
    },
    not_before: rfc3339Utc,
    not_after: rfc3339Utc,
  },
};

/** Schéma strict du document de clés d'ancrage et périodes de signature. */
export const anchorKeysetSchema: JsonSchema = {
  type: "object",
  required: ["format", "keys", "signing_periods"],
  additionalProperties: false,
  properties: {
    format: { const: ANCHOR_KEYS_FORMAT_V1, type: "string" },
    keys: { type: "array", items: slhKey },
    signing_periods: {
      type: "array",
      items: {
        type: "object",
        required: ["start"],
        additionalProperties: false,
        properties: {
          start: rfc3339Utc,
          end: rfc3339Utc,
        },
      },
    },
  },
};

export interface SlhDsaKeysetKey {
  kty: "AKP";
  alg: "SLH-DSA-SHA2-192s";
  pub: string;
  use: "sig";
  kid: string;
  status: "active" | "retired";
  not_before: string;
  not_after?: string;
}

export interface SigningPeriod {
  start: string;
  end?: string;
}

export interface AnchorKeyset {
  format: typeof ANCHOR_KEYS_FORMAT_V1;
  keys: SlhDsaKeysetKey[];
  signing_periods: SigningPeriod[];
}

export function isAnchorKeyset(value: unknown): value is AnchorKeyset {
  return (
    checkSchema(anchorKeysetSchema, value) &&
    !hasLoneSurrogate(value) &&
    (value as AnchorKeyset).keys.every(
      (key) => b64urlToBytes(key.pub)?.length === SLH_DSA_PUB_BYTES,
    ) &&
    !hasDuplicateKid((value as AnchorKeyset).keys)
  );
}

function hex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Empreinte SHA-256 du document sous sa forme canonique JCS. */
export function anchorKeysetSha256(keyset: unknown): string {
  return hex(sha256(canonicalBytes(keyset)));
}

function parseTime(value: string): number {
  return parseStrictRfc3339UtcOrNaN(value);
}

/**
 * La date `timeMs` tombe-t-elle dans une période de signature publiée ?
 * Une période sans `end` est ouverte. Les dates malformées ne couvrent
 * rien — la fermeture en échec vaut pour les métadonnées comme pour le
 * reste.
 */
export function inSigningPeriod(
  periods: readonly SigningPeriod[],
  timeMs: number,
): boolean {
  if (!Array.isArray(periods)) {
    throw new TypeError("inSigningPeriod: periods must be an array");
  }
  if (typeof timeMs !== "number" || !Number.isFinite(timeMs)) {
    throw new TypeError("inSigningPeriod: timeMs must be a finite number");
  }
  const periodList: readonly SigningPeriod[] = periods;
  return periodList.some((period) => {
    const start = parseTime(period.start);
    if (Number.isNaN(start) || timeMs < start) {
      return false;
    }
    if (period.end === undefined) {
      return true;
    }
    const end = parseTime(period.end);
    return !Number.isNaN(end) && timeMs <= end;
  });
}
