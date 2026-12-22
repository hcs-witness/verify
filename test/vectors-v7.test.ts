import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { isProofV7, verifyDocument, verifyProofV7 } from "../src/index.js";

const vector = JSON.parse(
  readFileSync("test/vectors/proof-v7-valid.json", "utf8"),
) as unknown;
const keyset = JSON.parse(
  readFileSync("test/vectors/keys-v2-vector-v7.json", "utf8"),
) as unknown;

/* Vecteur figé : preuve v7 complète signée par des clés de test, avec
 *  attestation BrowserGuard dont la clé d'émission n'existe dans aucune
 *  liste publique — rotation de clé simulée par construction. */
describe("vecteur v7 figé", () => {
  const now = new Date("2026-12-20T10:05:00Z");

  it("est conforme au schéma v7", () => {
    expect(isProofV7(vector)).toBe(true);
  });

  it("vérifie hors ligne, valide, sans erreur", () => {
    const result = verifyProofV7(vector, keyset, { now });
    expect(result).toMatchObject({ valid: true, errors: [] });
  });

  it("vérifie par le point d'entrée verifyDocument", () => {
    const report = verifyDocument(vector, keyset, { now });
    expect(report.verdict).toBe("VALID");
  });

  it("porte une attestation dont le sub n'est jamais une donnée réelle", () => {
    const bg = (vector as Record<string, unknown>)
      .browserguard_presence as Record<string, unknown>;
    const claims = bg.claims as Record<string, unknown>;
    expect(String(claims.sub)).toMatch(/^pc1_a{43}$/);
  });
});
