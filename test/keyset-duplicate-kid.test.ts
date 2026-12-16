// Un jeu de clés portant deux entrées de même kid est invalide :
// find() prendrait la première, ignoreraient toutes les suivantes —
// une entrée « retired » placée après serait invisible.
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

function tempFile(content: string, name = "doc.json"): string {
  const dir = mkdtempSync(join(tmpdir(), "ggv-kid-"));
  const path = join(dir, name);
  writeFileSync(path, content);
  return path;
}

const PROOF = "test/vectors/proof-v1-valid.json";
const KEYS = "test/vectors/keys-test.json";

/** Duplique la première entrée du jeu en la rétrogradant « retired » :
 *  la copie est placée APRÈS l'originale — find() ne la verrait jamais. */
function withDuplicateKid(keysText: string): string {
  const keys = JSON.parse(keysText) as { keys: Record<string, unknown>[] };
  const first = keys.keys[0];
  if (first === undefined) throw new Error("jeu vide");
  const retiredCopy = { ...first, status: "retired" };
  keys.keys.push(retiredCopy);
  return JSON.stringify(keys, null, 2);
}

describe("jeu de clés à kid dupliqué : KEYSET_INVALID, jamais VALID", () => {
  it("clés de preuve : deux entrées de même kid, la seconde retired", () => {
    const keysText = withDuplicateKid(readFileSync(KEYS, "utf8"));
    const r = run([PROOF, "--keys", tempFile(keysText, "keys.json")]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("KEYSET_INVALID");
    expect(r.out).not.toContain("status: VALID");
  });

  it("clés de preuve : doublon exact (même statut) — rejet aussi", () => {
    const keys = JSON.parse(readFileSync(KEYS, "utf8")) as {
      keys: Record<string, unknown>[];
    };
    keys.keys.push({ ...keys.keys[0] });
    const r = run([
      PROOF,
      "--keys",
      tempFile(JSON.stringify(keys, null, 2), "keys.json"),
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("KEYSET_INVALID");
  });

  it("les jeux de test du dépôt, sans doublon, passent tous", () => {
    for (const keys of [
      "test/vectors/keys-test.json",
      "test/vectors/keys-v3-test.json",
      "test/vectors/v4/keys-v4-test.json",
    ]) {
      const proof = keys.includes("v4")
        ? "test/vectors/v4/valid-approved-2of2.json"
        : PROOF;
      const args = [proof, "--keys", keys];
      if (keys.includes("v4")) args.push("--now", "2026-12-01T10:30:00.000Z");
      const r = run(args);
      expect(r.out).not.toContain("KEYSET_INVALID");
    }
  });
});

// Tests unitaires des gardes : l'unicité du kid fait partie de la
// validité du jeu, pour les trois formats.
import { describe as describeU, expect as expectU, it as itU } from "vitest";

import {
  isKeyset,
  isAnchorKeyset,
  isPresenceBenchKeyset,
} from "../src/index.js";
import { makeSlhKey, anchorKeyset } from "./helpers/slh.js";

// Une seule génération SLH-DSA (lente par construction) partagée.
const slhKey = makeSlhKey();

describeU("unicité des kid dans les gardes de jeux de clés", () => {
  itU("isKeyset : false dès qu'un kid est en double", () => {
    const keys = JSON.parse(
      readFileSync("test/vectors/keys-test.json", "utf8"),
    ) as { keys: Record<string, unknown>[] };
    expectU(isKeyset(keys)).toBe(true);
    const dup = {
      keys: [...keys.keys, { ...keys.keys[0], status: "retired" }],
    };
    expectU(isKeyset(dup)).toBe(false);
  });

  itU(
    "isAnchorKeyset : false dès qu'un kid est en double",
    { timeout: 60_000 },
    () => {
      const doc = anchorKeyset(slhKey, [
        { start: "2026-01-01T00:00:00Z" },
      ]) as unknown as {
        keys: Record<string, unknown>[];
      };
      expectU(isAnchorKeyset(doc)).toBe(true);
      const dup = {
        ...doc,
        keys: [...doc.keys, { ...doc.keys[0], status: "retired" }],
      };
      expectU(isAnchorKeyset(dup)).toBe(false);
    },
  );

  itU("isPresenceBenchKeyset : false dès qu'un kid est en double", () => {
    const keys = JSON.parse(
      readFileSync("src/presencebench/presencebench-keys.json", "utf8"),
    ) as { keys: Record<string, unknown>[] };
    expectU(isPresenceBenchKeyset(keys)).toBe(true);
    const dup = {
      keys: [...keys.keys, { ...keys.keys[0], status: "retired" }],
    };
    expectU(isPresenceBenchKeyset(dup)).toBe(false);
  });

  itU("kids distincts : acceptés — deux entrées de statuts différents", () => {
    const keys = JSON.parse(
      readFileSync("test/vectors/keys-test.json", "utf8"),
    ) as { keys: Record<string, unknown>[] };
    const extra = { ...keys.keys[0], kid: "autre-kid-distinct" };
    const ok = { keys: [...keys.keys, extra] };
    expectU(isKeyset(ok)).toBe(true);
  });
});
