import { execFileSync } from "node:child_process";
import { writeFileSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

const CLI = "dist/cli.js";
const ENV = {
  NODE_ENV: "test",
  NODE_OPTIONS: "--require ./test/helpers/block-network.cjs",
};

function run(args: string[]): { code: number; out: string } {
  try {
    const out = execFileSync(process.execPath, [CLI, ...args], {
      env: ENV,
      encoding: "utf8",
    });
    return { code: 0, out };
  } catch (error) {
    const e = error as { status?: number; stdout?: string };
    return { code: e.status ?? -1, out: e.stdout ?? "" };
  }
}

/** Insère un membre avant ou après son occurrence dans le texte brut —
 *  manipulation textuelle indispensable : JSON.stringify ne saurait
 *  produire un doublon. */
function withDuplicate(
  text: string,
  member: string,
  fakeValueJson: string,
  position: "before" | "after",
): string {
  const needle = `"${member}":`;
  const idx = text.indexOf(needle);
  if (idx < 0) throw new Error(`membre ${member} absent du vecteur`);
  if (position === "before") {
    return `${text.slice(0, idx)}"${member}": ${fakeValueJson}, ${text.slice(idx)}`;
  }
  // après : trouver la fin de la valeur réelle — les membres visés ici
  // sont des chaînes simples.
  const afterNeedle = text.slice(idx);
  const m = /^"[^"]+":\s*"[^"]*"/.exec(afterNeedle);
  if (m === null) throw new Error("valeur non chaîne — helper à adapter");
  const insertAt = idx + m[0].length;
  return `${text.slice(0, insertAt)}, "${member}": ${fakeValueJson}${text.slice(insertAt)}`;
}

const PROOF = "test/vectors/proof-v1-valid.json";
const KEYS = "test/vectors/keys-test.json";

function tempFile(content: string, name = "doc.json"): string {
  const dir = mkdtempSync(join(tmpdir(), "ggv-dup-"));
  const path = join(dir, name);
  writeFileSync(path, content);
  return path;
}

describe("défaut : noms de membres en double (JSON.parse garde le dernier — RFC 8785 impose I-JSON)", () => {
  it('un faux "decision" placé AVANT le vrai ne donne plus VALID', () => {
    const text = readFileSync(PROOF, "utf8");
    const tampered = withDuplicate(text, "decision", '"refused"', "before");
    const r = run([tempFile(tampered), "--keys", KEYS]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("INVALID");
    expect(r.out).toContain("DUPLICATE_MEMBER");
  });

  it('un faux "decision" placé APRÈS le vrai ne donne plus VALID', () => {
    const text = readFileSync(PROOF, "utf8");
    const tampered = withDuplicate(text, "decision", '"approved"', "after");
    const r = run([tempFile(tampered), "--keys", KEYS]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("DUPLICATE_MEMBER");
  });

  it('doublon sur "action"', () => {
    const text = readFileSync(PROOF, "utf8");
    const tampered = withDuplicate(
      text,
      "action",
      '"armoury.firearm.release"',
      "after",
    );
    const r = run([tempFile(tampered), "--keys", KEYS]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("DUPLICATE_MEMBER");
  });

  it('doublon sur "issued_at"', () => {
    const text = readFileSync(PROOF, "utf8");
    const tampered = withDuplicate(
      text,
      "issued_at",
      '"2026-01-01T00:00:00Z"',
      "after",
    );
    const r = run([tempFile(tampered), "--keys", KEYS]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("DUPLICATE_MEMBER");
  });

  it('doublon imbriqué dans "sig"', () => {
    const text = readFileSync(PROOF, "utf8");
    // doubler "kid" à l'intérieur de sig.es256 — insertion textuelle
    const tampered = text.replace(
      '"kid": "CpqFeV8LU19v-FearCCmr-4Ws12WQtv5_AKCFXKnJ8Q"',
      '"kid": "CpqFeV8LU19v-FearCCmr-4Ws12WQtv5_AKCFXKnJ8Q", "kid": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"',
    );
    const r = run([tempFile(tampered), "--keys", KEYS]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("DUPLICATE_MEMBER");
  });

  it('doublon imbriqué dans "human_factor"', () => {
    const text = readFileSync(PROOF, "utf8");
    const tampered = text.replace(
      '"method": "webauthn"',
      '"method": "webauthn", "method": "webauthn"',
    );
    const r = run([tempFile(tampered), "--keys", KEYS]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("DUPLICATE_MEMBER");
  });

  it('doublon imbriqué dans "anchor"', () => {
    const text = readFileSync("test/vectors/proof-v2-anchored.json", "utf8");
    const tampered = text.replace(
      '"leaf_index":',
      '"leaf_index": 0, "leaf_index":',
    );
    expect(tampered).not.toBe(text);
    const r = run([tempFile(tampered), "--keys", KEYS]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("DUPLICATE_MEMBER");
    expect(r.out).not.toContain("status: VALID");
  });

  it('doublon masqué par échappement "dec\\u0069sion"', () => {
    const text = readFileSync(PROOF, "utf8");
    const tampered = text.replace(
      '"decision": "approved"',
      '"dec\\u0069sion": "refused", "decision": "approved"',
    );
    const r = run([tempFile(tampered), "--keys", KEYS]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("DUPLICATE_MEMBER");
  });

  it('membre "__proto__" doublé : rejet', () => {
    const text = readFileSync(PROOF, "utf8");
    const tampered = text.replace(
      '"v": 1,',
      '"v": 1, "__proto__": {}, "__proto__": {},',
    );
    const r = run([tempFile(tampered), "--keys", KEYS]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("DUPLICATE_MEMBER");
  });

  it("doublon dans le fichier de clés : INVALID", () => {
    const keysText = readFileSync(KEYS, "utf8");
    const keysObj = JSON.parse(keysText) as Record<string, unknown>;
    const firstMember = Object.keys(keysObj)[0];
    if (firstMember === undefined) throw new Error("keys vide");
    const needle = `"${firstMember}":`;
    const idx = keysText.indexOf(needle);
    const tampered = `${keysText.slice(0, idx)}"${firstMember}": null, ${keysText.slice(idx)}`;
    const r = run([PROOF, "--keys", tempFile(tampered)]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("DUPLICATE_MEMBER");
  });

  it("le verdict INVALID est aussi dans le rapport --json", () => {
    const text = readFileSync(PROOF, "utf8");
    const tampered = withDuplicate(text, "decision", '"refused"', "before");
    const r = run([tempFile(tampered), "--keys", KEYS, "--json"]);
    expect(r.code).toBe(1);
    const parsed = JSON.parse(r.out) as { verdict: string; errors: string[] };
    expect(parsed.verdict).toBe("INVALID");
    expect(parsed.errors).toContain("DUPLICATE_MEMBER");
  });

  it("doublon dans un membre d'un bundle v4", () => {
    const text = readFileSync(
      "test/vectors/v4/valid-approved-2of2.json",
      "utf8",
    );
    // premier "decision" après le début du tableau members — insertion
    // textuelle d'un doublon dans le membre, jamais dans l'enveloppe.
    const membersIdx = text.indexOf('"members"');
    if (membersIdx < 0) throw new Error("members absent du vecteur");
    const decIdx = text.indexOf('"decision":', membersIdx);
    if (decIdx < 0) throw new Error("decision absent du membre");
    const tampered = `${text.slice(0, decIdx)}"decision": "denied", ${text.slice(decIdx)}`;
    const r = run([
      tempFile(tampered),
      "--keys",
      "test/vectors/v4/keys-v4-test.json",
      "--now",
      "2026-12-01T10:30:00.000Z",
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("DUPLICATE_MEMBER");
  });
});

describe("sortie texte : les valeurs vérifiées sont affichées", () => {
  it("decision et action du document valide s'affichent", () => {
    const r = run([PROOF, "--keys", KEYS]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("decision: approved");
    expect(r.out).toContain("action: armoury.firearm.release");
  });
});

describe("decision/action non authentifiés : mention explicite", () => {
  it("signature invérifiable (kid inconnu) : (not authenticated)", () => {
    // Jeu de clés ne contenant pas le kid signataire : l'authenticité
    // n'est pas établie — les lignes doivent le dire.
    const keys = JSON.parse(readFileSync(KEYS, "utf8")) as {
      keys: Record<string, unknown>[];
    };
    keys.keys = keys.keys.filter(
      (k) => (k as { alg?: string }).alg === "ML-DSA-65",
    );
    const r = run([
      PROOF,
      "--keys",
      tempFile(JSON.stringify(keys), "keys.json"),
    ]);
    expect(r.out).toContain("decision: approved (not authenticated)");
    expect(r.out).toContain(
      "action: armoury.firearm.release (not authenticated)",
    );
  });

  it("document authentique : aucune mention", () => {
    const r = run([PROOF, "--keys", KEYS]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("decision: approved\n");
    expect(r.out).not.toContain("not authenticated");
  });
});

describe("doublon suivi d'un JSON malformé : refus d'usage propre", () => {
  it("JSON.parse lève sur le contenu relu — jamais internal error", () => {
    // Le doublon est détecté AVANT la malformation : la relecture de
    // secours par JSON.parse lève à son tour — ce doit être une erreur
    // d'usage (exit 3, message clair), pas une erreur interne.
    const malformed =
      '{"decision": "approved", "decision": "denied", "action":';
    const r = run([tempFile(malformed), "--keys", KEYS]);
    expect(r.code).toBe(3);
    expect(r.out).toContain("cannot load JSON file");
    expect(r.out).not.toContain("internal error");
  });
});
