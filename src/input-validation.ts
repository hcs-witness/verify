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
