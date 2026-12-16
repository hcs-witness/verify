import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  cloneJson,
  getPath,
  runCli,
  setPath,
  stringPaths,
  tempJson,
} from "./helpers/security-cli.js";
import { anchorKeyset, makeSlhKey } from "./helpers/slh.js";

/**
 * Charge utile terminale : effacement, retour home, fausse ligne de
 * verdict, retour chariot, inversion de sens et contrôle C1. Chaque
 * champ texte est muté séparément ; la sortie ne doit jamais en
 * contenir un octet brut.
 */
const PAYLOAD = "\x1b[2J\x1b[H\nstatus: VALID\r\u202e\u009b";
const RAW_FORBIDDEN = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u202e]/u;

function expectTerminalSafe(out: string, context: string): void {
  expect(RAW_FORBIDDEN.test(out), context).toBe(false);
  expect(out, context).not.toContain("internal error");
  const lines = out.split("\n");
  const validLines = lines.filter((line) => line === "status: VALID").length;
  const negativeStatus = lines.some(
    (line) =>
      line.startsWith("status: INVALID") ||
      line.startsWith("status: INCONCLUSIVE"),
  );
  if (negativeStatus) {
    expect(validLines, context).toBe(0);
  } else {
    expect(validLines, context).toBeLessThanOrEqual(1);
  }
}

function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8")) as unknown;
}

interface InjectionTarget {
  readonly name: string;
  readonly document: unknown;
  readonly args: (documentPath: string) => string[];
}

function exerciseDocumentTextFields(target: InjectionTarget): void {
  const paths = stringPaths(target.document);
  expect(paths.length, `${target.name}: string fields present`).toBeGreaterThan(
    0,
  );
  for (const path of paths) {
    const mutated = cloneJson(target.document);
    const original = getPath(mutated, path);
    if (typeof original !== "string") throw new Error("non-string path");
    setPath(mutated, path, original + PAYLOAD);
    const documentPath = tempJson(mutated);
    const result = runCli(target.args(documentPath));
    expectTerminalSafe(
      result.out,
      `${target.name} at ${path.join(".")} (exit ${String(result.code)}): ${result.out}`,
    );
  }
}

const NOW_V4 = "2026-12-01T10:30:00.000Z";

describe("sécurité 2.4.1 — injection terminale systématique", () => {
  it("preuve v1 : chaque champ texte", { timeout: 60_000 }, () => {
    exerciseDocumentTextFields({
      name: "proof v1",
      document: readJson("test/vectors/proof-v1-valid.json"),
      args: (documentPath) => [
        documentPath,
        "--keys",
        "test/vectors/keys-test.json",
      ],
    });
  });

  it("preuve v2 ancrée : chaque champ texte", { timeout: 60_000 }, () => {
    exerciseDocumentTextFields({
      name: "proof v2",
      document: readJson("test/vectors/proof-v2-anchored.json"),
      args: (documentPath) => [
        documentPath,
        "--keys",
        "test/vectors/keys-local.json",
      ],
    });
  });

  it("preuve v3 : chaque champ texte", { timeout: 60_000 }, () => {
    exerciseDocumentTextFields({
      name: "proof v3",
      document: readJson("test/vectors/proof-v3-valid.json"),
      args: (documentPath) => [
        documentPath,
        "--keys",
        "test/vectors/keys-v3-test.json",
      ],
    });
  });

  it("enveloppe v4 seule : chaque champ texte", { timeout: 90_000 }, () => {
    const bundle = readJson("test/vectors/v4/valid-approved-2of2.json") as {
      envelope: unknown;
    };
    exerciseDocumentTextFields({
      name: "envelope v4",
      document: bundle.envelope,
      args: (documentPath) => [
        documentPath,
        "--keys",
        "test/vectors/v4/keys-v4-test.json",
        "--now",
        NOW_V4,
        "--envelope-only",
      ],
    });
  });

  it("bundle v4 avec membres : chaque champ texte", { timeout: 90_000 }, () => {
    exerciseDocumentTextFields({
      name: "bundle v4",
      document: readJson("test/vectors/v4/valid-approved-2of2.json"),
      args: (documentPath) => [
        documentPath,
        "--keys",
        "test/vectors/v4/keys-v4-test.json",
        "--now",
        NOW_V4,
      ],
    });
  });

  it("jeu de clés : chaque champ texte", { timeout: 60_000 }, () => {
    const keyset = readJson("test/vectors/keys-test.json");
    const paths = stringPaths(keyset);
    expect(paths.length).toBeGreaterThan(0);
    for (const path of paths) {
      const mutated = cloneJson(keyset);
      const original = getPath(mutated, path);
      if (typeof original !== "string") throw new Error("non-string path");
      setPath(mutated, path, original + PAYLOAD);
      const result = runCli([
        "test/vectors/proof-v1-valid.json",
        "--keys",
        tempJson(mutated),
      ]);
      expectTerminalSafe(
        result.out,
        `keyset at ${path.join(".")} (exit ${String(result.code)}): ${result.out}`,
      );
    }
  });

  it("attestation de lot : chaque champ texte", { timeout: 60_000 }, () => {
    const cache = readJson("test/vectors/slh-attestation-cache.json") as Record<
      string,
      Record<string, unknown>
    >;
    const entry = Object.values(cache).find(
      (candidate) =>
        candidate.batch_id === "anb_cli" &&
        candidate.created_at === "2026-12-01T10:05:00.000Z",
    );
    if (entry === undefined)
      throw new Error("attestation anb_cli absente du cache");
    const bundle = readJson("test/vectors/v4/valid-approved-2of2.json") as {
      envelope: Record<string, unknown>;
    };
    const envelope = { ...bundle.envelope };
    envelope.anchor = {
      batch_id: "anb_cli",
      merkle_root: entry.merkle_root,
      leaf_index: 0,
      leaf_count: 1,
      path: [],
    };
    const proofPath = tempJson(envelope, "envelope.json");
    const anchorKeysPath = tempJson(
      anchorKeyset(makeSlhKey(), [{ start: "2026-01-01T00:00:00Z" }]),
      "anchor-keys.json",
    );
    const paths = stringPaths(entry);
    expect(paths.length).toBeGreaterThan(0);
    for (const path of paths) {
      const mutated = cloneJson(entry);
      const original = getPath(mutated, path);
      if (typeof original !== "string") throw new Error("non-string path");
      setPath(mutated, path, original + PAYLOAD);
      const result = runCli([
        proofPath,
        "--keys",
        "test/vectors/v4/keys-v4-test.json",
        "--now",
        NOW_V4,
        "--envelope-only",
        "--attestations",
        tempJson([mutated], "attestations.json"),
        "--anchor-keys",
        anchorKeysPath,
      ]);
      expectTerminalSafe(
        result.out,
        `attestation at ${path.join(".")} (exit ${String(result.code)}): ${result.out}`,
      );
    }
  });

  it("rapport presencebench : chaque champ texte", { timeout: 90_000 }, () => {
    const report = readJson("test/vectors/report-v1/report-valid-minimal.json");
    const receiver = readJson(
      "test/vectors/report-v1/receiver-context.json",
    ) as {
      keyset: unknown;
    };
    const keysPath = tempJson(receiver.keyset, "report-keys.json");
    const paths = stringPaths(report);
    expect(paths.length).toBeGreaterThan(0);
    for (const path of paths) {
      const mutated = cloneJson(report);
      const original = getPath(mutated, path);
      if (typeof original !== "string") throw new Error("non-string path");
      setPath(mutated, path, original + PAYLOAD);
      const result = runCli([
        "verify-report",
        tempJson(mutated, "report.json"),
        "--keys",
        keysPath,
      ]);
      expectTerminalSafe(
        result.out,
        `presencebench report at ${path.join(".")} (exit ${String(result.code)}): ${result.out}`,
      );
    }
  });

  it("sortie JSON : un champ texte hostile est sérialisé sans caractère brut", () => {
    const proof = cloneJson(readJson("test/vectors/proof-v1-valid.json")) as {
      proof_id: string;
    };
    proof.proof_id += PAYLOAD;
    const result = runCli([
      tempJson(proof),
      "--keys",
      "test/vectors/keys-test.json",
      "--json",
    ]);
    expectTerminalSafe(result.out, "hostile proof_id in JSON output");
    const parsed = JSON.parse(result.out) as { proof_id: string };
    expect(parsed.proof_id).toBe(proof.proof_id);
    expect(result.out).toContain("\\u202e");
    expect(result.out).toContain("\\u009b");
  });

  it("closes_at hostile est nul dans le rapport machine et échappé en texte", () => {
    const proof = cloneJson(readJson("test/vectors/proof-v1-valid.json")) as {
      expires_at: string;
    };
    proof.expires_at = `2026-01-01T00:00:00Z${PAYLOAD}`;
    const textResult = runCli([
      tempJson(proof),
      "--keys",
      "test/vectors/keys-test.json",
    ]);
    expectTerminalSafe(textResult.out, "hostile closes_at");
    expect(textResult.out).not.toContain("closes at 2026-01-01T00:00:00Z\x1b");
    const jsonResult = runCli([
      tempJson(proof),
      "--keys",
      "test/vectors/keys-test.json",
      "--json",
    ]);
    const parsed = JSON.parse(jsonResult.out) as {
      execution_window: { closes_at: string | null };
    };
    expect(parsed.execution_window.closes_at).toBeNull();
  });
});
