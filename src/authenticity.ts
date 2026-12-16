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
 * même seuil strictement postérieur à expires_at que verifyProof.
 */
export function executionWindowReport(
  document: unknown,
  referenceTime: Date,
): VerificationExecutionWindow {
  const rawExpiresAt = isObject(document) ? document.expires_at : undefined;
  const expiresAt = typeof rawExpiresAt === "string" ? rawExpiresAt : null;
  const closesMs = expiresAt === null ? null : parseStrictRfc3339Utc(expiresAt);
  const open = closesMs !== null && referenceTime.getTime() <= closesMs;
  return {
    state: open ? "open" : "closed",
    closes_at: closesMs === null ? null : expiresAt,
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
