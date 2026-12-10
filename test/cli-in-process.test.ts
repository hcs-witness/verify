import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it, vi } from "vitest";

async function runCliInProcess(
  args: readonly string[],
): Promise<{ code: number; out: string }> {
  vi.resetModules();
  const chunks: string[] = [];
  const writeSpy = vi
    .spyOn(process.stdout, "write")
    .mockImplementation((chunk, encodingOrCallback, callback) => {
      chunks.push(String(chunk));
      const done =
        typeof encodingOrCallback === "function"
          ? encodingOrCallback
          : callback;
      if (done !== undefined) done();
      return true;
    });
  let code = -1;
  const exitSpy = vi.spyOn(process, "exit").mockImplementation(((
    exitCode?: string | number,
  ) => {
    code = typeof exitCode === "number" ? exitCode : 0;
  }) as typeof process.exit);
  const originalArgv = process.argv;
  process.argv = ["node", "hcs-witness-verify", ...args];
  try {
    await import("../src/cli.js");
  } finally {
    process.argv = originalArgv;
    writeSpy.mockRestore();
    exitSpy.mockRestore();
  }
  return { code, out: chunks.join("") };
}

function pendingAnchorProofPath(): string {
  const dir = mkdtempSync(join(tmpdir(), "ggv-cli-pending-"));
  const proofPath = join(dir, "proof.json");
  const proof = JSON.parse(
    readFileSync("test/vectors/proof-v2-anchored.json", "utf8"),
  ) as { anchor?: { ots?: string } };
  if (proof.anchor !== undefined) delete proof.anchor.ots;
  writeFileSync(proofPath, JSON.stringify(proof));
  return proofPath;
}

describe("CLI - sortie authenticité et fenêtre ADR 0073", () => {
  it("affiche authentic et une fenêtre ouverte", async () => {
    const r = await runCliInProcess([
      "test/vectors/proof-v1-valid.json",
      "--keys",
      "test/vectors/keys-test.json",
      "--now",
      "2026-01-01T00:00:00Z",
    ]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("authenticity: authentic\n");
    expect(r.out).toContain(
      "execution_window: open (closes at 2026-06-01T00:00:00Z)\n",
    );
  });

  it("affiche authentic malgré PROOF_EXPIRED, avec une fenêtre close", async () => {
    const r = await runCliInProcess([
      "test/vectors/proof-v1-valid.json",
      "--keys",
      "test/vectors/keys-test.json",
      "--now",
      "2026-06-01T00:00:01Z",
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("authenticity: authentic\n");
    expect(r.out).toContain(
      "execution_window: closed (closes at 2026-06-01T00:00:00Z)\n",
    );
  });

  it("affiche confirming quand ANCHOR_UNCONFIRMED est non conclusif", async () => {
    const r = await runCliInProcess([
      pendingAnchorProofPath(),
      "--keys",
      "test/vectors/keys-local.json",
    ]);
    expect(r.code).toBe(2);
    expect(r.out).toContain("authenticity: confirming\n");
  });

  it("affiche confirming même quand require-anchor en fait une erreur", async () => {
    const r = await runCliInProcess([
      pendingAnchorProofPath(),
      "--keys",
      "test/vectors/keys-local.json",
      "--require-anchor",
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("authenticity: confirming\n");
  });

  it("affiche not_authentic sur une altération", async () => {
    const r = await runCliInProcess([
      "test/vectors/v4/invalid-member-sha256.json",
      "--keys",
      "test/vectors/v4/keys-v4-test.json",
      "--now",
      "2026-12-01T10:30:00.000Z",
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("authenticity: not_authentic\n");
  });

  it("affiche une fenêtre close sans date quand expires_at est illisible", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ggv-cli-malformed-"));
    const proofPath = join(dir, "proof.json");
    writeFileSync(proofPath, "{}");
    const r = await runCliInProcess([
      proofPath,
      "--keys",
      "test/vectors/keys-test.json",
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("execution_window: closed\n");
    expect(r.out).not.toContain("closes at");
  });
});
