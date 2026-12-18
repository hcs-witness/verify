import { checkSchema, type JsonSchema } from "./check.js";
import {
  anchorSchema,
  assuranceSchema,
  hex64,
  humanFactorV3Schema,
  MAX_BUNDLE_MEMBERS,
  unsignedProofProperties,
  unsignedProofV3Required,
  unsignedProofV4Properties,
  unsignedProofV4Required,
  type HumanFactorV3,
  type ProofAnchor,
  type ProofAssurance,
  type ProofSignature,
  type UnsignedProofV3,
  type UnsignedProofV4,
} from "./schema.js";

/* ---- v5 (preuve individuelle) et v6 (enveloppe à plusieurs
 * approbateurs) : mêmes faits signés que v3 et v4, signature classique
 * ES384 au lieu d'ES256. Les schémas v1 à v4 restent octet pour octet
 * ceux d'origine : toute preuve déjà émise reste vérifiable. ---- */

/** Base64url canonique : sans remplissage, bits finaux nuls. */
const CANONICAL_B64URL =
  "^([A-Za-z0-9_-]{4})*([A-Za-z0-9_-][AQgw]|[A-Za-z0-9_-]{2}[AEIMQUYcgkosw048]|[A-Za-z0-9_-]{4})$";

const boundedB64url = (maxLength: number): JsonSchema => ({
  type: "string",
  maxLength,
  pattern: CANONICAL_B64URL,
});

const signature = (maxValueLength: number): JsonSchema => ({
  type: "object",
  required: ["kid", "value"],
  additionalProperties: false,
  properties: {
    kid: boundedB64url(128),
    value: boundedB64url(maxValueLength),
  },
});

const sigEs384Schema: JsonSchema = {
  type: "object",
  required: ["es384", "mldsa65"],
  additionalProperties: false,
  properties: { es384: signature(1024), mldsa65: signature(8192) },
};

const counter: JsonSchema = {
  type: "integer",
  minimum: 0,
  maximum: Number.MAX_SAFE_INTEGER,
};

/** Présence observée, jamais notée. Par rapport à « presence-v1 », la
 *  nature de l'épreuve et le mode accessible n'y figurent plus : ils
 *  peuvent révéler un handicap et ne prouvent rien de l'approbation. */
const presenceObservedSchema: JsonSchema = {
  type: "object",
  required: [
    "model",
    "calibrated",
    "band",
    "level",
    "trials",
    "completed",
    "signals",
    "automation_indicators",
    "profile_sha256",
    "rotation",
    "flags",
  ],
  additionalProperties: false,
  properties: {
    model: { const: "presence-observed-v1", type: "string" },
    calibrated: { const: false, type: "boolean" },
    band: { const: "unrated", type: "string" },
    level: {
      anyOf: [
        { const: "standard", type: "string" },
        { const: "enhanced", type: "string" },
      ],
    },
    trials: counter,
    completed: { type: "boolean" },
    signals: {
      anyOf: [
        { const: "trusted", type: "string" },
        { const: "untrusted", type: "string" },
        { const: "absent", type: "string" },
      ],
    },
    automation_indicators: counter,
    profile_sha256: { anyOf: [hex64, { type: "null" }] },
    rotation: {
      type: "object",
      required: ["tw", "ok", "replayed"],
      additionalProperties: false,
      properties: {
        tw: counter,
        ok: { type: "boolean" },
        replayed: { type: "boolean" },
      },
    },
    flags: {
      type: "array",
      maxItems: 1,
      items: { const: "synced_passkey", type: "string" },
    },
  },
};

/** Empreinte du relevé comportemental — seule forme admise en v5. */
const signalsV5Schema: JsonSchema = {
  type: "object",
  required: ["behavior"],
  additionalProperties: false,
  properties: {
    behavior: {
      type: "object",
      required: ["v", "sha256"],
      additionalProperties: false,
      properties: { v: counter, sha256: hex64 },
    },
  },
};

const unsignedProofV5Properties: Record<string, JsonSchema> = {
  ...unsignedProofProperties,
  v: { const: 5, type: "number" },
  human_factor: humanFactorV3Schema,
  assurance: assuranceSchema,
  signals: signalsV5Schema,
  presence: presenceObservedSchema,
};

const unsignedProofV6Properties: Record<string, JsonSchema> = {
  ...unsignedProofV4Properties,
  v: { const: 6, type: "number" },
};

/** Preuve individuelle v5 — ES384 et ML-DSA-65. */
export const proofV5Schema: JsonSchema = {
  type: "object",
  required: [...unsignedProofV3Required, "sig"],
  additionalProperties: false,
  properties: {
    ...unsignedProofV5Properties,
    sig: sigEs384Schema,
    anchor: anchorSchema,
  },
};

/** Partie signée d'une preuve v5 (JCS sans `sig` ni `anchor`). */
export const unsignedProofV5Schema: JsonSchema = {
  type: "object",
  required: unsignedProofV3Required,
  additionalProperties: false,
  properties: unsignedProofV5Properties,
};

/** Enveloppe de décision v6 — ES384 et ML-DSA-65, membres v5. */
export const proofV6Schema: JsonSchema = {
  type: "object",
  required: [...unsignedProofV4Required, "sig"],
  additionalProperties: false,
  properties: {
    ...unsignedProofV6Properties,
    sig: sigEs384Schema,
    anchor: anchorSchema,
  },
};

/** Partie signée d'une enveloppe v6. */
export const unsignedProofV6Schema: JsonSchema = {
  type: "object",
  required: unsignedProofV4Required,
  additionalProperties: false,
  properties: unsignedProofV6Properties,
};

/** Bundle v2 : enveloppe v6 et preuves membres v5 complètes. */
export const bundleV2Schema: JsonSchema = {
  type: "object",
  required: ["type", "version", "envelope", "members"],
  additionalProperties: false,
  properties: {
    type: { const: "hcs-witness-bundle", type: "string" },
    version: { const: 2, type: "number" },
    envelope: proofV6Schema,
    members: { type: "array", items: {}, maxItems: MAX_BUNDLE_MEMBERS },
  },
};

export interface PresenceObserved {
  model: "presence-observed-v1";
  calibrated: false;
  band: "unrated";
  level: "standard" | "enhanced";
  trials: number;
  completed: boolean;
  signals: "trusted" | "untrusted" | "absent";
  automation_indicators: number;
  profile_sha256: string | null;
  rotation: { tw: number; ok: boolean; replayed: boolean };
  flags: "synced_passkey"[];
}

interface Es384ProofFields {
  sig: { es384: ProofSignature; mldsa65: ProofSignature };
  anchor?: ProofAnchor;
}

export interface UnsignedProofV5 extends Omit<
  UnsignedProofV3,
  "v" | "presence" | "signals"
> {
  v: 5;
  human_factor: HumanFactorV3;
  assurance: ProofAssurance;
  signals?: { behavior: { v: number; sha256: string } };
  presence?: PresenceObserved;
}

export interface UnsignedProofV6 extends Omit<UnsignedProofV4, "v"> {
  v: 6;
}

export type ProofV5 = UnsignedProofV5 & Es384ProofFields;
export type ProofV6 = UnsignedProofV6 & Es384ProofFields;

export interface WitnessBundleV2 {
  type: "hcs-witness-bundle";
  version: 2;
  envelope: ProofV6;
  members: unknown[];
}

export function isProofV5(value: unknown): value is ProofV5 {
  return checkSchema(proofV5Schema, value);
}

export function isProofV6(value: unknown): value is ProofV6 {
  return checkSchema(proofV6Schema, value);
}

export function isUnsignedProofV5(value: unknown): value is UnsignedProofV5 {
  return checkSchema(unsignedProofV5Schema, value);
}

export function isUnsignedProofV6(value: unknown): value is UnsignedProofV6 {
  return checkSchema(unsignedProofV6Schema, value);
}

export function isWitnessBundleV2(value: unknown): value is WitnessBundleV2 {
  return checkSchema(bundleV2Schema, value);
}
