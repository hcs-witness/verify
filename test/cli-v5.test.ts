import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import {
  bundleV6,
  makeSignersV2,
  signV2,
  unsignedV5,
} from "./helpers/signer-v2.js";
import { makeTestSigners } from "./helpers/signer.js";

const dir = mkdtempSync(join(tmpdir(), "hcs-v5-"));
const file = (name: string, content: unknown) => {
  const path = join(dir, name);
  writeFileSync(
    path,
    typeof content === "string" ? content : JSON.stringify(content),
  );
  return path;
};
const run = (...args: string[]) => {
  const r = spawnSync("node", ["bin/hcs-witness-verify.mjs", ...args], {
    encoding: "utf8",
  });
  return { code: r.status, out: r.stdout };
};

const s = makeSignersV2("cli");
const keyset = s.keyset();
const keys = file("keys-v2.json", keyset);
const proof = signV2(unsignedV5(), s);
const proofPath = file("proof.json", proof);

describe("CLI v5 et v6", () => {
  it("VALID, code 0, sans révéler la nature de l'épreuve", () => {
    const r = run(proofPath, "--keys", keys);
    expect(r.code).toBe(0);
    expect(r.out).toContain("status: VALID");
    expect(r.out).toContain("presence: measured, not yet rated (synced");
    expect(r.out).not.toContain("challenge");
  });

  it("bundle v6 et enveloppe seule", () => {
    const bundle = bundleV6(s);
    const r = run(
      file("bundle.json", bundle),
      "--keys",
      keys,
      "--require-approved",
    );
    expect([r.code, r.out.includes("input: v6_bundle")]).toEqual([0, true]);
    const envelope = file("envelope.json", bundle.envelope);
    expect(run(envelope, "--keys", keys).code).toBe(2);
    expect(run(envelope, "--keys", keys, "--envelope-only").code).toBe(2);
  });

  it("mauvaise liste de clés : explique laquelle prendre", () => {
    const old = file("keys-v1.json", makeTestSigners().keyset());
    const r = run(proofPath, "--keys", old);
    expect(r.code).toBe(1);
    expect(r.out).toContain("KEYSET_INVALID");
    expect(r.out).toContain("hcs-witness-keys-v2.json");
  });

  it("liste de plus de 1 Mio refusée", () => {
    const padded = JSON.stringify(keyset) + " ".repeat(1024 * 1024);
    const r = run(proofPath, "--keys", file("big.json", padded));
    expect([r.code, r.out.includes("KEYSET_INVALID")]).toEqual([1, true]);
  });

  it("membre JSON en double refusé", () => {
    const text = JSON.stringify(proof).replace(
      '"decision":',
      '"decision":"denied","decision":',
    );
    const r = run(file("dup.json", text), "--keys", keys);
    expect([r.code, r.out.includes("DUPLICATE_MEMBER")]).toEqual([1, true]);
  });

  it("--help affiche l'usage, code 0", () => {
    const r = run("--help");
    expect([r.code, r.out.startsWith("Usage:")]).toEqual([0, true]);
  });
});
