/**
 * Échappement pour l'affichage terminal de valeurs venant de fichiers.
 *
 * Les caractères de contrôle ne sont pas les seuls dangereux : les
 * caractères de format Unicode (Cf — inversion de sens U+202E, isolats
 * U+2066-U+2069, espaces sans largeur, BOM), les séparateurs de ligne
 * et paragraphe (Zl, Zp) et les demi-paires de substitution isolées
 * (Cs) manipulent l'affichage ou copient des glyphes invisibles dans
 * le terminal. Toute valeur interpolée dans la sortie texte passe par
 * cette fonction — jamais de caractère brut de ces catégories.
 *
 * Formes courtes pour les plus communs (\n, \r, \t, \b, \f) ; sinon
 * XXXX dans le plan de base, \u{…} au-delà.
 */
export function escapeDisplay(value: string): string {
  return value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/gu, (ch) => {
    if (ch === "\n") return "\\n";
    if (ch === "\r") return "\\r";
    if (ch === "\t") return "\\t";
    if (ch === "\b") return "\\b";
    if (ch === "\f") return "\\f";
    const cp = ch.codePointAt(0) ?? 0;
    if (cp <= 0xffff) {
      return `\\u${cp.toString(16).padStart(4, "0")}`;
    }
    return `\\u{${cp.toString(16)}}`;
  });
}
