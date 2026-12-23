import { checkSchema, type JsonSchema } from "./check.js";
import { RFC3339_UTC_PATTERN } from "./date.js";
import {
  anchorSchema,
  unsignedProofV3Required,
  type ProofAnchor,
  type ProofSignature,
} from "./schema.js";
import {
  proofV5Schema,
  unsignedProofV5Schema,
  type UnsignedProofV5,
} from "./schema-v5.js";

/* ---- v7 (preuve individuelle) : v5 plus un champ optionnel
 * `browserguard_presence` — attestation de présence BrowserGuard
 * consommée et vérifiée par Witness au moment de la décision, tout
 * entier sous la signature Witness (ADR 0084 de gateguard-platform).
 * Les schémas v1 à v6 restent octet pour octet ceux d'origine : toute
 * preuve déjà émise reste vérifiable. ---- */

/** Base64url canonique : sans remplissage, bits finaux nuls — même
 *  forme que schema-v5. */
const CANONICAL_B64URL =
  "^([A-Za-z0-9_-]{4})*([A-Za-z0-9_-][AQgw]|[A-Za-z0-9_-]{2}[AEIMQUYcgkosw048]|[A-Za-z0-9_-]{4})$";

/** Jeton JWT compact : trois segments base64url non vides. La borne
 *  4096 est celle de la route de consommation de l'émetteur. */
const tokenSchema: JsonSchema = {
  type: "string",
  maxLength: 4096,
  pattern: "^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$",
};

/** JWK ES384 complète, copiée à l'octet depuis le JWKS de l'émetteur
 *  au moment de la vérification par Witness — figée : les anciennes
 *  clés ne restent publiées que 24 h et la preuve est de longue durée. */
const frozenJwkSchema: JsonSchema = {
  type: "object",
  required: ["kty", "crv", "x", "y", "kid", "use", "alg"],
  additionalProperties: false,
  properties: {
    kty: { const: "EC", type: "string" },
    crv: { const: "P-384", type: "string" },
    x: { type: "string", maxLength: 128, pattern: CANONICAL_B64URL },
    y: { type: "string", maxLength: 128, pattern: CANONICAL_B64URL },
    kid: { type: "string", minLength: 1, maxLength: 128 },
    use: { const: "sig", type: "string" },
    alg: { const: "ES384", type: "string" },
  },
};

/* Claims de présence de l'émetteur, enregistrés tels quels : `v: 1`
 *  et huit champs, aucun autre — la forme exacte de
 *  buildPresenceResponse (behaviorScoring.ts de hybrid-vector-api,
 *  appelé sans includeCoverageMask, donc sans coverage_mask_30m).
 *  Horodatages en millisecondes, `number` : l'émetteur ne les valide
 *  que par Number.isFinite. `integer` uniquement où le code le
 *  prouve : epoch, generation et idle_gap_count passent par
 *  isFiniteInteger ; coverage_bps_30m par Math.floor (0 à 10000) ;
 *  window_minutes par une arithmétique entière bornée (1 à 30). */
const presenceClaimsSchema: JsonSchema = {
  type: "object",
  required: [
    "v",
    "behavioral_since",
    "active_since",
    "last_evidence_at",
    "coverage_bps_30m",
    "window_minutes",
    "idle_gap_count",
    "epoch",
    "generation",
  ],
  additionalProperties: false,
  properties: {
    v: { const: 1, type: "number" },
    behavioral_since: { type: "number" },
    active_since: { type: "number" },
    last_evidence_at: { type: "number" },
    coverage_bps_30m: { type: "integer", minimum: 0, maximum: 10000 },
    window_minutes: { type: "integer", minimum: 1, maximum: 30 },
    idle_gap_count: { type: "integer", minimum: 0 },
    epoch: { type: "integer", minimum: 0 },
    generation: { type: "integer", minimum: 0 },
  },
};

/* Claims vérifiés du jeton, aucun autre : ni `iss`, ni `aud`, ni
 *  `nonce` — le jeton brut, figé dans la preuve, les porte déjà. La
 *  liaison à l'approbation est vérifiable hors ligne : le claim
 *  `nonce` du jeton doit être exactement base64url(SHA-256(JCS(
 *  ["hcs-witness-nonce-v1", approval_id, nonce_salt]))) recomposé
 *  avec l'approval_id signé de la preuve et le sel inscrit. */
const attestationClaimsSchema: JsonSchema = {
  type: "object",
  required: ["sub", "presence", "iat", "exp", "jti"],
  additionalProperties: false,
  properties: {
    sub: { type: "string", pattern: "^pi1_[A-Za-z0-9_-]{43}$" },
    presence: presenceClaimsSchema,
    iat: { type: "integer", minimum: 0 },
    exp: { type: "integer", minimum: 0 },
    jti: {
      type: "string",
      pattern:
        "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    },
  },
};

/** Sel de liaison jeton ↔ approbation : 32 octets en base64url
 *  canonique (43 caractères, sans padding, bits finaux nuls : dix
 *  groupes de quatre puis deux caractères libres et un dernier dont
 *  les deux bits de poids faible sont nuls). Le nonce du jeton est
 *  base64url(SHA-256(JCS(["hcs-witness-nonce-v1", approval_id, sel])))
 *  recomposable hors ligne, voir verify-v7.ts. */
const NONCE_SALT_PATTERN =
  "^([A-Za-z0-9_-]{4}){10}[A-Za-z0-9_-]{2}[AEIMQUYcgkosw048]$";

/** Attestation de présence BrowserGuard inscrite dans la preuve.
 *  `consumed_at` est l'instant de consommation selon l'horloge de
 *  Witness ; la cohérence avec la fenêtre du jeton est contrôlée à la
 *  vérification avec une tolérance explicite de 60 secondes, les deux
 *  horloges étant distinctes (voir verify-v7.ts). */
export const browserguardPresenceSchema: JsonSchema = {
  type: "object",
  required: ["token", "jwk", "claims", "consumed_at", "nonce_salt"],
  additionalProperties: false,
  properties: {
    token: tokenSchema,
    jwk: frozenJwkSchema,
    claims: attestationClaimsSchema,
    consumed_at: {
      type: "string",
      pattern: RFC3339_UTC_PATTERN,
    },
    /* Sel du nonce d'attestation émis par Witness pour cette
     *  approbation. La liaison jeton ↔ approbation est vérifiable
     *  hors ligne en recomposant le nonce avec l'approval_id signé
     *  de la preuve et en le comparant au claim `nonce` du jeton. */
    nonce_salt: {
      type: "string",
      pattern: NONCE_SALT_PATTERN,
    },
  },
};

/* Le schéma de v7 dérive de celui de v5, exporté : mêmes propriétés,
 *  `v` épinglé à 7, le champ optionnel en plus — aucune définition
 *  dupliquée. */
const v5Unsigned = unsignedProofV5Schema.properties as Record<
  string,
  JsonSchema
>;
const v5Full = proofV5Schema.properties as Record<string, JsonSchema>;
/* `sig` est requis dans le schéma v5 : la propriété est toujours
 *  présente ; l'accès indexé strict impose un retrait explicite. */
const v5Sig = v5Full["sig"];
if (v5Sig === undefined) throw new Error("schema v5 sans sig");

const unsignedProofV7Properties: Record<string, JsonSchema> = {
  ...v5Unsigned,
  v: { const: 7, type: "number" },
  browserguard_presence: browserguardPresenceSchema,
};

/** Partie signée d'une preuve v7 (JCS sans `sig` ni `anchor`). */
export const unsignedProofV7Schema: JsonSchema = {
  type: "object",
  required: unsignedProofV3Required,
  additionalProperties: false,
  properties: unsignedProofV7Properties,
};

/** Preuve individuelle v7 — ES384 et ML-DSA-65, comme v5. */
export const proofV7Schema: JsonSchema = {
  type: "object",
  required: [...unsignedProofV3Required, "sig"],
  additionalProperties: false,
  properties: {
    ...unsignedProofV7Properties,
    sig: v5Sig,
    anchor: anchorSchema,
  },
};

export interface BrowserGuardPresenceClaims {
  sub: string;
  presence: {
    v: 1;
    behavioral_since: number;
    active_since: number;
    last_evidence_at: number;
    coverage_bps_30m: number;
    window_minutes: number;
    idle_gap_count: number;
    epoch: number;
    generation: number;
  };
  iat: number;
  exp: number;
  jti: string;
}

export interface BrowserGuardPresence {
  token: string;
  jwk: {
    kty: "EC";
    crv: "P-384";
    x: string;
    y: string;
    kid: string;
    use: "sig";
    alg: "ES384";
  };
  claims: BrowserGuardPresenceClaims;
  consumed_at: string;
  nonce_salt: string;
}

export interface UnsignedProofV7 extends Omit<UnsignedProofV5, "v"> {
  v: 7;
  browserguard_presence?: BrowserGuardPresence;
}

export type ProofV7 = UnsignedProofV7 & {
  sig: { es384: ProofSignature; mldsa65: ProofSignature };
  anchor?: ProofAnchor;
};

export function isProofV7(value: unknown): value is ProofV7 {
  return checkSchema(proofV7Schema, value);
}

export function isUnsignedProofV7(value: unknown): value is UnsignedProofV7 {
  return checkSchema(unsignedProofV7Schema, value);
}
