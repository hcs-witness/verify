/** Validations uniformes des entrées d'options publiques. */

export function assertValidNow(
  value: unknown,
  functionName: string,
): asserts value is Date | undefined {
  if (
    value !== undefined &&
    (!(value instanceof Date) || Number.isNaN(value.getTime()))
  ) {
    throw new TypeError(`${functionName}: now must be a valid Date`);
  }
}

export function assertFiniteNonNegativeDuration(
  value: unknown,
  functionName: string,
  optionName: string,
): void {
  if (
    value !== undefined &&
    (typeof value !== "number" || !Number.isFinite(value) || value < 0)
  ) {
    throw new TypeError(
      `${functionName}: ${optionName} must be a finite non-negative number`,
    );
  }
}

/** Audiences attendues : tableau non vide de chaînes non vides, rien
 *  d'autre. Une chaîne seule est refusée : la traiter comme une liste
 *  (ou inversement) ouvrirait la porte aux correspondances de préfixe
 *  ou de caractère. */
export function assertExpectedAudiences(
  value: unknown,
  functionName: string,
): asserts value is readonly string[] | undefined {
  if (value === undefined) return;
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    value.some((a) => typeof a !== "string" || a.length === 0)
  ) {
    throw new TypeError(
      `${functionName}: expectedAudiences must be a non-empty array of non-empty strings`,
    );
  }
}
