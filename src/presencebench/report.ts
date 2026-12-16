import { checkSchema, type JsonSchema } from "../check.js";
import { canonicalBytes, hasLoneSurrogate } from "../jcs.js";
import { hasDuplicateKid, type Keyset } from "../keyset.js";

import type { PresenceBenchReport } from "./report-types.js";

import keysetSchemaJson from "./presencebench-keys-v1.schema.json" with { type: "json" };
import productionKeysetJson from "./presencebench-keys.json" with { type: "json" };
import reportSchemaJson from "./rapport-banc-v1.schema.json" with { type: "json" };

/**
 * Vérification hors ligne des rapports de banc `presencebench:report:v1`
 * (contrat versé dans docs/contracts/report-v1/rapport-banc-v1.md).
 * Les deux schémas et le jeu de clés de production sont embarqués dans
 * le paquet : aucune entrée-sortie, aucun accès réseau.
 */

/** Valeur exacte du champ `type` d'un rapport de banc v1. */
export const REPORT_TYPE_V1 = "presencebench:report:v1";

/** Contexte ML-DSA-65 des rapports (UTF-8 de la chaîne du contrat). */
export const REPORT_ML_DSA_CONTEXT = new TextEncoder().encode(
  "presencebench:report:v1",
);

/** Schéma JSON publié du rapport signé (urn:presencebench:contract:rapport-banc-v1). */
export const presenceBenchReportSchema =
  reportSchemaJson as unknown as JsonSchema;

/** Schéma JSON publié du jeu de clés (urn:presencebench:contract:presencebench-keys-v1). */
export const presenceBenchKeysetSchema =
  keysetSchemaJson as unknown as JsonSchema;

/**
 * Jeu de clés public de production du laboratoire, embarqué pour une
 * vérification sans réseau. Identique au document servi à
 * https://presencebench.eu/.well-known/presencebench-keys.json
 * (empreinte épinglée par les tests de ce dépôt).
 */
export const presenceBenchProductionKeyset =
  productionKeysetJson as unknown as Keyset;

/** Le document satisfait le schéma fermé du rapport v1, champ `type` compris. */
export function isPresenceBenchReport(
  value: unknown,
): value is PresenceBenchReport {
  return checkSchema(presenceBenchReportSchema, value);
}

/** Le jeu de clés satisfait le schéma publié presencebench-keys-v1. */
export function isPresenceBenchKeyset(value: unknown): value is Keyset {
  return (
    checkSchema(presenceBenchKeysetSchema, value) &&
    !hasLoneSurrogate(value) &&
    !hasDuplicateKid((value as Keyset).keys)
  );
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Octets signés du rapport : JCS RFC 8785 du document complet sans
 * `sig` ni `anchor` (section 1 du contrat). N'importe quel document
 * conforme au schéma est canonisable ; une valeur non JSON lève
 * NonJsonValueError, comme pour les preuves Witness.
 */
export function reportSignedPayload(report: unknown): Uint8Array {
  if (!isObject(report)) {
    throw new Error("report is not an object");
  }
  const unsigned = { ...report };
  delete unsigned.sig;
  delete unsigned.anchor;
  return canonicalBytes(unsigned);
}
