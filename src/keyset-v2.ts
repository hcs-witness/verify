import { createHash } from "node:crypto";

import { b64urlToBytes, bytesToB64url } from "./base64.js";
import { checkSchema, type JsonSchema } from "./check.js";
import { parseStrictRfc3339Utc, RFC3339_UTC_PATTERN } from "./date.js";
import { es384Kid, isP384Point } from "./es384.js";
import { hasLoneSurrogate } from "./jcs.js";

/** Plafond du fichier de liste, contrôlé sur les octets avant lecture. */
export const KEYSET_V2_MAX_BYTES = 1024 * 1024;
const MLDSA65_PUB_BYTES = 1952;

const kid43: JsonSchema = {
  type: "string",
  maxLength: 43,
  pattern: "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$",
};
const coordinate: JsonSchema = {
  type: "string",
  maxLength: 64,
  pattern: "^[A-Za-z0-9_-]{64}$",
};
const rfc3339Utc: JsonSchema = {
  type: "string",
  maxLength: 24,
  pattern: RFC3339_UTC_PATTERN,
};

const base = {
  use: { const: "sig", type: "string" },
  kid: kid43,
  status: {
    anyOf: [
      { const: "active", type: "string" },
      { const: "retired", type: "string" },
    ],
  },
  not_before: rfc3339Utc,
  not_after: rfc3339Utc,
} satisfies Record<string, JsonSchema>;
const baseRequired = ["use", "kid", "status", "not_before"];

const es384KeySchema: JsonSchema = {
  type: "object",
  required: ["kty", "crv", "x", "y", "alg", ...baseRequired],
  additionalProperties: false,
  properties: {
    kty: { const: "EC", type: "string" },
    crv: { const: "P-384", type: "string" },
    x: coordinate,
    y: coordinate,
    alg: { const: "ES384", type: "string" },
    ...base,
  },
};

const mldsa65KeySchema: JsonSchema = {
  type: "object",
  required: ["kty", "alg", "pub", ...baseRequired],
  additionalProperties: false,
  properties: {
    kty: { const: "AKP", type: "string" },
    alg: { const: "ML-DSA-65", type: "string" },
    pub: {
      type: "string",
      maxLength: 2603,
      pattern: "^[A-Za-z0-9_-]{2602}[AEIMQUYcgkosw048]$",
    },
    ...base,
  },
};

/** Enveloppe de la liste ; chaque entrée est contrôlée selon son `alg`. */
const keysetV2EnvelopeSchema: JsonSchema = {
  type: "object",
  required: ["keys"],
  additionalProperties: false,
  properties: {
    _comment: { type: "string", maxLength: 1024 },
    keys: {
      type: "array",
      maxItems: 64,
      items: {
        type: "object",
        required: ["alg"],
        properties: { alg: { type: "string", maxLength: 64 } },
      },
    },
  },
};

interface KeyV2Base {
  readonly use: "sig";
  readonly kid: string;
  readonly status: "active" | "retired";
  readonly not_before: string;
  readonly not_after?: string;
}

export interface Es384KeysetKey extends KeyV2Base {
  readonly kty: "EC";
  readonly crv: "P-384";
  readonly x: string;
  readonly y: string;
  readonly alg: "ES384";
}

export interface MlDsaKeysetV2Key extends KeyV2Base {
  readonly kty: "AKP";
  readonly alg: "ML-DSA-65";
  readonly pub: string;
}

export type KeysetV2Key = Es384KeysetKey | MlDsaKeysetV2Key;

function windowIsCoherent(key: KeysetV2Key): boolean {
  const notBefore = parseStrictRfc3339Utc(key.not_before);
  if (notBefore === null) return false;
  if (key.not_after === undefined) return key.status !== "retired";
  const notAfter = parseStrictRfc3339Utc(key.not_after);
  return notAfter !== null && notBefore < notAfter;
}

function knownKey(entry: unknown, alg: string): KeysetV2Key | null {
  if (alg === "ES384") {
    if (!checkSchema(es384KeySchema, entry)) return null;
    const key = entry as Es384KeysetKey;
    return windowIsCoherent(key) &&
      isP384Point(key.x, key.y) &&
      es384Kid(key.x, key.y) === key.kid
      ? key
      : null;
  }
  if (!checkSchema(mldsa65KeySchema, entry)) return null;
  const key = entry as MlDsaKeysetV2Key;
  const pub = b64urlToBytes(key.pub);
  return windowIsCoherent(key) &&
    pub?.length === MLDSA65_PUB_BYTES &&
    bytesToB64url(createHash("sha256").update(pub).digest()) === key.kid
    ? key
    : null;
}

/**
 * Lit la liste de clés v2 (…-keys-v2.json) et retourne les clés retenues,
 * ou null si la liste est invalide. Une entrée d'algorithme inconnu est
 * ignorée : elle n'invalide pas la liste et ne valide jamais rien, ce
 * qui permet d'y ajouter un algorithme futur sans casser les
 * vérificateurs en place. ES256 appartient à la liste v1 : sa présence
 * ici invalide la liste. Les doublons de kid sont cherchés avant tout
 * filtrage.
 */
export function retainedKeysV2(value: unknown): readonly KeysetV2Key[] | null {
  if (!checkSchema(keysetV2EnvelopeSchema, value) || hasLoneSurrogate(value)) {
    return null;
  }
  const entries = (value as { keys: Record<string, unknown>[] }).keys;
  const seen = new Set<string>();
  for (const { kid } of entries) {
    if (typeof kid !== "string") continue;
    if (seen.has(kid)) return null;
    seen.add(kid);
  }
  const retained: KeysetV2Key[] = [];
  for (const entry of entries) {
    const alg = entry.alg as string;
    if (alg === "ES256") return null;
    if (alg !== "ES384" && alg !== "ML-DSA-65") continue;
    const key = knownKey(entry, alg);
    if (key === null) return null;
    retained.push(key);
  }
  return retained;
}

export function isKeysetV2(value: unknown): boolean {
  return retainedKeysV2(value) !== null;
}

/** not_before <= instant <= not_after, bornes incluses. */
export function keyV2Covers(key: KeysetV2Key, instantMs: number): boolean {
  const notBefore = parseStrictRfc3339Utc(key.not_before);
  if (notBefore === null || instantMs < notBefore) return false;
  if (key.not_after === undefined) return key.status !== "retired";
  const notAfter = parseStrictRfc3339Utc(key.not_after);
  return notAfter !== null && instantMs <= notAfter;
}
