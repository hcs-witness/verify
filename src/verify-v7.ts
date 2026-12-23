import { b64urlToBytes, bytesToB64url } from "./base64.js";
import { parseStrictRfc3339UtcOrNaN } from "./date.js";
import { pushErrorOnce } from "./error-utils.js";
import { isP384Point, verifyEs384AnyS } from "./es384.js";
import { sha256 } from "./hash.js";
import { assertExpectedAudiences, assertValidNow } from "./input-validation.js";
import { canonicalBytes } from "./jcs.js";
import {
  assertValidPresenceKeyEntry,
  pinnedPresenceKeyFor,
  PRESENCE_ISSUER_PRODUCTION,
  rfc7638Thumbprint,
  WITNESS_AUDIENCE_PRODUCTION,
  type PinnedPresenceKey,
} from "./presence-keys.js";
import { isProofV7, type BrowserGuardPresence } from "./schema-v7.js";
import { verifySigned } from "./verify-v5.js";
import type {
  VerifyErrorCode,
  VerifyOptions,
  VerifyResult,
  VerifyWarningCode,
} from "./verify.js";

/** Tolérance de cohérence entre `consumed_at` (horloge de Witness) et
 *  la fenêtre `iat`/`exp` du jeton (horloge de l'émetteur) : les deux
 *  horloges sont distinctes, une tolérance explicite de 60 secondes
 *  est admise dans les deux sens. L'émetteur refuse par ailleurs toute
 *  consommation après `exp` selon sa propre horloge. */
export const BROWSERGUARD_CLOCK_TOLERANCE_SECONDS = 60;

/** Domaine de dérivation du nonce d'attestation : jamais le même
 *  qu'un autre haché du système. */
export const PRESENCE_NONCE_DOMAIN = "hcs-witness-nonce-v1";

/** Nonce attendu du jeton pour une approbation et un sel donnés :
 *  base64url(SHA-256(JCS(["hcs-witness-nonce-v1", approval_id, sel])))
 *  sans padding. Witness émet ce nonce pour l'approbation, l'émetteur
 *  le copie dans le claim `nonce` du jeton, et le vérificateur le
 *  recompose hors ligne avec l'approval_id signé de la preuve : un
 *  jeton émis pour une approbation ne peut pas en attester une autre. */
export function approvalNonce(approvalId: string, salt: string): string {
  return bytesToB64url(
    sha256(canonicalBytes([PRESENCE_NONCE_DOMAIN, approvalId, salt])),
  );
}

/** Validation des options de vérification liées à l'attestation :
 *  audiences (tableau non vide de chaînes non vides) et clés
 *  additionnelles (même format, mêmes gardes que les entrées
 *  épinglées). Appliquée à l'entrée de chaque fonction publique qui
 *  accepte ces options : une entrée incohérente est une erreur
 *  d'appel, pas un motif de refus. */
export function assertValidPresenceVerifyOptions(
  opts: VerifyOptions | undefined,
  functionName: string,
): void {
  assertExpectedAudiences(opts?.expectedAudiences, functionName);
  if (
    opts?.requirePresenceAttestation !== undefined &&
    typeof opts.requirePresenceAttestation !== "boolean"
  ) {
    throw new TypeError(
      `${functionName}: requirePresenceAttestation must be a boolean`,
    );
  }
  if (opts?.additionalPresenceKeys !== undefined) {
    if (!Array.isArray(opts.additionalPresenceKeys)) {
      throw new TypeError(
        `${functionName}: additionalPresenceKeys must be an array`,
      );
    }
    for (const entry of opts.additionalPresenceKeys) {
      assertValidPresenceKeyEntry(
        entry,
        `${functionName}: additionalPresenceKeys`,
      );
    }
  }
}

const CLAIM_KEYS = ["sub", "presence", "iat", "exp", "jti"] as const;

function decodeSegment(segment: string): unknown {
  const bytes = b64urlToBytes(segment);
  if (bytes === null) return undefined;
  try {
    return JSON.parse(new TextDecoder().decode(bytes)) as unknown;
  } catch {
    return undefined;
  }
}

/**
 * Contrôles hors ligne de l'attestation BrowserGuard, uniquement contre
 * la clé figée dans la preuve — aucun réseau. Retourne la liste des
 * motifs d'échec, vide si l'attestation est intègre. L'expiration du
 * jeton n'est PAS contrôlée : la preuve est de longue durée, la
 * consommation avant expiration est un fait constaté par Witness au
 * moment de la décision. `iss`, `aud` et `nonce` sont lus du jeton
 * brut, figé et signé dans la preuve : `iss` contre l'émetteur de la
 * clé épinglée (ou l'émetteur de production pour une clé
 * auto-déclarée), `aud` contre les audiences attendues, `nonce`
 * recomposé avec l'approval_id signé de la preuve et le sel
 * inscrit (égalité stricte exigée). Le `kid` de la clé figée doit être
 * l'empreinte RFC 7638 de la clé — sans quoi rien ne lie la clé à
 * l'identifiant sous lequel elle a vérifié.
 */
export function browserguardPresenceReasons(
  bp: BrowserGuardPresence,
  opts: {
    expectedAudiences?: readonly string[] | undefined;
    additionalPresenceKeys?: readonly PinnedPresenceKey[] | undefined;
    approvalId: string;
  },
): string[] {
  const reasons: string[] = [];
  const parts = bp.token.split(".");
  if (parts.length !== 3) {
    return ["browserguard: token sans trois segments"];
  }
  const header = decodeSegment(parts[0] as string);
  const payload = decodeSegment(parts[1] as string);
  if (typeof header !== "object" || header === null) {
    reasons.push("browserguard: en-tête du token indéchiffrable");
    return reasons;
  }
  if (typeof payload !== "object" || payload === null) {
    reasons.push("browserguard: claims du token indéchiffrables");
    return reasons;
  }
  const h = header as Record<string, unknown>;
  const c = payload as Record<string, unknown>;

  if (h.alg !== "ES384") reasons.push("browserguard: alg différent de ES384");
  if (h.typ !== "JWT") reasons.push("browserguard: typ différent de JWT");
  if (typeof h.kid !== "string" || h.kid.length === 0) {
    reasons.push("browserguard: kid absent de l'en-tête");
  } else if (h.kid !== bp.jwk.kid) {
    reasons.push("browserguard: kid de l'en-tête différent de la clé figée");
  }

  if (!isP384Point(bp.jwk.x, bp.jwk.y)) {
    reasons.push("browserguard: clé figée hors de la courbe P-384");
  }

  if (rfc7638Thumbprint(bp.jwk) !== bp.jwk.kid) {
    reasons.push(
      "browserguard: kid de la clé figée différent de son empreinte RFC 7638",
    );
  }

  /* Concordance exacte, champ à champ, entre les claims du jeton et ceux
   *  inscrits dans la preuve — la canonicalisation JCS trie les clés et
   *  rend la comparaison insensible à l'ordre. */
  for (const key of CLAIM_KEYS) {
    if (!(key in c)) {
      reasons.push(`browserguard: claim ${key} absent du token`);
      continue;
    }
    let tokenBytes: Uint8Array;
    let proofBytes: Uint8Array;
    try {
      tokenBytes = canonicalBytes(c[key]);
      proofBytes = canonicalBytes(bp.claims[key]);
    } catch {
      reasons.push(`browserguard: claim ${key} non canonicalisable`);
      continue;
    }
    const same =
      tokenBytes.length === proofBytes.length &&
      tokenBytes.every((b, i) => proofBytes[i] === b);
    if (!same) {
      reasons.push(
        `browserguard: claim ${key} différent entre token et preuve`,
      );
    }
  }

  /* Émetteur : celui de l'entrée épinglée dont la clé correspond, ou
   *  l'émetteur de production même pour une clé auto-déclarée — un
   *  jeton d'un autre émetteur n'a pas sa place dans une preuve. */
  const pinned = pinnedPresenceKeyFor(bp.jwk, opts.additionalPresenceKeys);
  const expectedIss = pinned?.iss ?? PRESENCE_ISSUER_PRODUCTION;
  if (c.iss !== expectedIss) {
    reasons.push("browserguard: iss différent de l'émetteur attendu");
  }

  const expectedAudiences = opts.expectedAudiences ?? [
    WITNESS_AUDIENCE_PRODUCTION,
  ];
  if (typeof c.aud !== "string" || !expectedAudiences.includes(c.aud)) {
    reasons.push("browserguard: aud hors des audiences attendues");
  }

  /* Liaison à l'approbation : le nonce du jeton doit être
   *  exactement celui recomposé avec l'approval_id signé de la preuve
   *  et le sel inscrit. Un jeton émis pour une autre approbation, ou
   *  un sel modifié, ne peut pas correspondre. */
  if (typeof c.nonce !== "string") {
    reasons.push("browserguard: nonce absent du token");
  } else if (c.nonce !== approvalNonce(opts.approvalId, bp.nonce_salt)) {
    reasons.push(
      "browserguard: nonce du token différent de la liaison à l'approbation",
    );
  }

  if (
    typeof bp.claims.iat === "number" &&
    typeof bp.claims.exp === "number" &&
    bp.claims.iat >= bp.claims.exp
  ) {
    reasons.push("browserguard: iat postérieur ou égal à exp");
  }

  const consumedMs = parseStrictRfc3339UtcOrNaN(bp.consumed_at);
  if (Number.isNaN(consumedMs)) {
    reasons.push("browserguard: consumed_at illisible");
  } else {
    const toleranceMs = BROWSERGUARD_CLOCK_TOLERANCE_SECONDS * 1000;
    if (consumedMs < bp.claims.iat * 1000 - toleranceMs) {
      reasons.push(
        "browserguard: consumed_at antérieur à iat au-delà de la tolérance",
      );
    }
    if (consumedMs > bp.claims.exp * 1000 + toleranceMs) {
      reasons.push(
        "browserguard: consumed_at postérieur à exp au-delà de la tolérance",
      );
    }
  }

  /* Signature ES384 du jeton, contre la clé figée seule — formes haute
   *  et basse de s acceptées (l'émetteur signe sans normalisation). */
  const head = parts[0] as string;
  const body = parts[1] as string;
  const signingInput = new TextEncoder().encode(`${head}.${body}`);
  if (
    isP384Point(bp.jwk.x, bp.jwk.y) &&
    verifyEs384AnyS(parts[2] as string, signingInput, bp.jwk) !== "ok"
  ) {
    reasons.push("browserguard: signature du token invalide");
  }
  return reasons;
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

/** Avertissement porté par toute preuve dont l'attestation est signée
 *  par une clé absente de la liste épinglée — vérifiée ou non : la
 *  clé figée dans la preuve est alors une simple auto-déclaration. */
export const BROWSERGUARD_SELF_DECLARED_KEY_WARNING: VerifyWarningCode =
  "BROWSERGUARD_SELF_DECLARED_KEY";

/** Avertissements hors ligne de l'attestation — jamais des motifs
 *  d'invalidité. Une clé auto-déclarée avertit même quand tout le
 *  reste vérifie : une preuve valide portant une telle attestation
 *  n'est jamais silencieuse. */
export function browserguardPresenceWarnings(
  bp: BrowserGuardPresence,
  additionalPresenceKeys?: readonly PinnedPresenceKey[],
): VerifyWarningCode[] {
  return pinnedPresenceKeyFor(bp.jwk, additionalPresenceKeys) === undefined
    ? [BROWSERGUARD_SELF_DECLARED_KEY_WARNING]
    : [];
}

/**
 * Vérifie une preuve individuelle v7 contre la liste de clés v2. La
 * signature Witness est celle de v5, strictement low-S. L'attestation
 * BrowserGuard, si présente, est contrôlée hors ligne contre la clé
 * figée, uniquement si le contenu est authentifié — comme la cohérence
 * d'assurance, ces contrôles n'ont de sens que sous signature valide.
 */
export function verifyProofV7(
  proof: unknown,
  keyset: unknown,
  opts?: VerifyOptions,
): VerifyResult {
  assertValidNow(opts?.now, "verifyProofV7");
  assertValidPresenceVerifyOptions(opts, "verifyProofV7");
  if (!isProofV7(proof)) return rejected(proof, 7);
  const result = verifySigned(proof, keyset, opts);
  /* Comme la cohérence d'assurance dans verifySigned : les contrôles de
   *  contenu ne sont évalués que si aucune erreur d'authentification
   *  (clé ou signature Witness) ne s'est produite. */
  const authErrorCodes: readonly VerifyErrorCode[] = [
    "ES384_KID_UNKNOWN",
    "MLDSA_KID_UNKNOWN",
    "KEY_NOT_VALID_AT_ISSUANCE",
    "ES384_HIGH_S",
    "ES384_SIG_INVALID",
    "MLDSA_SIG_INVALID",
  ];
  const authenticated = !result.errors.some((e) => authErrorCodes.includes(e));
  if (proof.browserguard_presence !== undefined) {
    const warnings = browserguardPresenceWarnings(
      proof.browserguard_presence,
      opts?.additionalPresenceKeys,
    );
    const withWarnings = (r: VerifyResult): VerifyResult =>
      warnings.length === 0
        ? r
        : {
            ...r,
            warnings: [...(r.warnings ?? []), ...warnings],
          };
    if (authenticated) {
      const reasons = browserguardPresenceReasons(proof.browserguard_presence, {
        expectedAudiences: opts?.expectedAudiences,
        additionalPresenceKeys: opts?.additionalPresenceKeys,
        approvalId: proof.approval_id,
      });
      if (reasons.length > 0) {
        const errors: VerifyErrorCode[] = [...result.errors];
        pushErrorOnce(errors, "BROWSERGUARD_ATTESTATION_INVALID");
        return withWarnings({
          valid: false,
          errors,
          proof_id: proof.proof_id,
          reasons: [...(result.reasons ?? []), ...reasons],
        });
      }
    }
    return withWarnings(result);
  }
  /* Exigence d'attestation : une preuve v7 sans bloc est refusée avec
   *  un code dédié, qu'elle soit par ailleurs valide ou non. */
  if (opts?.requirePresenceAttestation === true) {
    const errors: VerifyErrorCode[] = [...result.errors];
    pushErrorOnce(errors, "BROWSERGUARD_ATTESTATION_REQUIRED");
    return { ...result, valid: false, errors };
  }
  return result;
}
