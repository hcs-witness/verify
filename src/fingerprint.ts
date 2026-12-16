import { sha256 } from "./hash.js";
import { canonicalBytes } from "./jcs.js";

/**
 * Empreinte d'une preuve membre d'un lot v4 : SHA-256 hex de la
 * sérialisation canonique RFC 8785 du document complet, signatures
 * comprises, section racine `anchor` exclue. Définition partagée avec
 * gateguard-platform ; ne pas la faire diverger.
 */
export function proofFingerprint(document: unknown): string {
  if (
    typeof document !== "object" ||
    document === null ||
    Array.isArray(document)
  ) {
    throw new TypeError("proofFingerprint expects a proof object");
  }
  const copy = { ...(document as Record<string, unknown>) };
  delete copy.anchor;
  return Buffer.from(sha256(canonicalBytes(copy))).toString("hex");
}
