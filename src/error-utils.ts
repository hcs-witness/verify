/** Ajoute un code sans dupliquer les erreurs exposées dans un rapport. */
export function pushErrorOnce<T>(errors: T[], code: T): void {
  if (!errors.includes(code)) {
    errors.push(code);
  }
}

/** Ajoute plusieurs codes par boucle — jamais par étalement variable. */
export function pushErrorsOnce<T>(errors: T[], codes: readonly T[]): void {
  for (const code of codes) {
    pushErrorOnce(errors, code);
  }
}
