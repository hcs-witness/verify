import { parseStrictRfc3339Utc } from "./date.js";

export type ExecutionWindowStatus = "open" | "closed";

export interface VerificationExecutionWindow {
  readonly state: ExecutionWindowStatus;
  readonly closes_at: string | null;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Fenêtre d'exécution additive du rapport. Elle ne change pas le verdict
 * historique : la fermeture y est seulement exposée en machine, avec le
 * même seuil strictement postérieur à expires_at que verifyProof. Quand
 * des membres vérifiés sont fournis, la clôture est la plus petite date
 * d'expiration réelle de l'enveloppe et des membres ; toute date illisible
 * ferme la fenêtre par précaution.
 */
export function executionWindowReport(
  document: unknown,
  referenceTime: Date,
  additionalDocuments: readonly unknown[] = [],
): VerificationExecutionWindow {
  let closesMs: number | null = null;
  let closesAt: string | null = null;
  let unreadableDate = false;
  for (const candidate of [document, ...additionalDocuments]) {
    const rawExpiresAt = isObject(candidate) ? candidate.expires_at : undefined;
    const expiresAt = typeof rawExpiresAt === "string" ? rawExpiresAt : null;
    const parsed = expiresAt === null ? null : parseStrictRfc3339Utc(expiresAt);
    if (expiresAt === null || parsed === null) {
      unreadableDate = true;
      continue;
    }
    if (closesMs === null || parsed < closesMs) {
      closesMs = parsed;
      closesAt = expiresAt;
    }
  }
  if (unreadableDate || closesMs === null) {
    return { state: "closed", closes_at: null };
  }
  return {
    state: referenceTime.getTime() <= closesMs ? "open" : "closed",
    closes_at: closesAt,
  };
}

const NON_AUTHENTICITY_ERRORS = new Set([
  "PROOF_EXPIRED",
  "ANCHOR_UNCONFIRMED",
]);

/**
 * Classement ADR 0073 : PROOF_EXPIRED est une erreur de fenêtre, pas
 * d'authenticité. MEMBER_PROOF_INVALID est une agrégation ; son classement
 * dépend des erreurs détaillées du ou des membres vérifiés.
 */
export function hasAuthenticityError(
  errors: readonly string[],
  memberProofHasAuthenticityError: boolean,
): boolean {
  return errors.some((code) => {
    if (NON_AUTHENTICITY_ERRORS.has(code)) return false;
    if (code === "MEMBER_PROOF_INVALID") {
      return memberProofHasAuthenticityError;
    }
    return true;
  });
}
