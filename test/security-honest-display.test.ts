import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { anchorKeyset, makeSlhKey } from "./helpers/slh.js";
import { runCli, tempJson, tempText } from "./helpers/security-cli.js";

const SLH_KEY = makeSlhKey();

const PROOF = "test/vectors/proof-v1-valid.json";
const KEYS = "test/vectors/keys-test.json";

function duplicateDecisionBefore(): string {
  const text = readFileSync(PROOF, "utf8");
  const needle = '"decision":';
  const index = text.indexOf(needle);
  if (index < 0) throw new Error("decision absente du vecteur");
  return `${text.slice(0, index)}"decision": "denied", ${text.slice(index)}`;
}

describe("sécurité 2.4.1 — affichage honnête", () => {
  it("DUPLICATE_MEMBER met authentic à false en --json et not_authentic en texte", () => {
    const path = tempText(duplicateDecisionBefore());
    const json = runCli([path, "--keys", KEYS, "--json"]);
    expect(json.code).toBe(1);
    const parsed = JSON.parse(json.out) as {
      authentic: boolean;
      errors: string[];
    };
    expect(parsed.errors).toContain("DUPLICATE_MEMBER");
    expect(parsed.authentic).toBe(false);

    const text = runCli([path, "--keys", KEYS]);
    expect(text.code).toBe(1);
    expect(text.out).toContain("authenticity: not_authentic");
  });

  it("batch_id porte (not authenticated) tant que la signature de lot n'est pas verified", () => {
    const anchorKeysPath = tempJson(
      anchorKeyset(SLH_KEY, [{ start: "2020-01-01T00:00:00Z" }]),
      "anchor-keys.json",
    );
    const result = runCli([
      "test/vectors/proof-v2-anchored.json",
      "--keys",
      "test/vectors/keys-local.json",
      "--anchor-keys",
      anchorKeysPath,
    ]);
    expect(result.out).toContain("batch_signature: batch ");
    expect(result.out).toMatch(
      /batch_signature: batch .+ \(not authenticated\)\n/,
    );
  });

  it("les lignes anchor portent (not authenticated) sans signature de lot verified", () => {
    const result = runCli([
      "test/vectors/proof-v2-anchored.json",
      "--keys",
      "test/vectors/keys-local.json",
    ]);
    expect(result.code).toBe(0);
    expect(result.out).toContain("anchor: confirmed (not authenticated)");
    expect(result.out).toContain(
      "anchor: merkle inclusion OK (not authenticated)",
    );
    expect(result.out).toMatch(
      /anchor: bitcoin block 915042 \(attested by the \.ots file\) \(not authenticated\)\n/,
    );
  });
  it("les lignes anchor d'un rapport PresenceBench portent (not authenticated)", () => {
    const receiver = JSON.parse(
      readFileSync("test/vectors/report-v1/receiver-context.json", "utf8"),
    ) as { keyset: unknown };
    const result = runCli([
      "verify-report",
      "test/vectors/report-v1/report-valid-anchored.json",
      "--keys",
      tempJson(receiver.keyset, "report-keys.json"),
      "--ots",
      "test/vectors/report-v1/report-anchored.ots",
    ]);
    expect(result.out).toContain("anchor: confirmed (not authenticated)");
    expect(result.out).toContain(
      "anchor: merkle inclusion OK (not authenticated)",
    );
  });
});
