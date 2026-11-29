import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

const merkleHashControl = vi.hoisted(() => ({ failNodeHash: false }));

vi.mock("../src/hash.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/hash.js")>();
  return {
    ...actual,
    sha256(data: Uint8Array): Uint8Array {
      if (
        merkleHashControl.failNodeHash &&
        data.length === 65 &&
        data[0] === 1
      ) {
        throw new Error("injected internal merkle hash failure");
      }
      return actual.sha256(data);
    },
  };
});

import {
  merkleLeafHash,
  merklePath,
  merkleRoot,
  serializeOtsFile,
  serializeTimestamp,
  signedPayload,
  verifyDocument,
  verifyMerkleInclusion,
  type Proof,
} from "../src/index.js";

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

const vector = JSON.parse(
  readFileSync("test/vectors/proof-v1-valid.json", "utf8"),
) as Proof;
const keyset = JSON.parse(
  readFileSync("test/vectors/keys-test.json", "utf8"),
) as unknown;

function fixture() {
  const leaf = merkleLeafHash(signedPayload(vector));
  const leaves = [leaf, merkleLeafHash(new Uint8Array([1]))];
  const root = merkleRoot(leaves);
  const path = merklePath(leaves, 0);
  const proof = {
    ...vector,
    anchor: {
      batch_id: "anb_internal_error_test",
      merkle_root: hex(root),
      leaf_index: 0,
      leaf_count: leaves.length,
      path: path.map(hex),
      ots: Buffer.from(
        serializeOtsFile(
          root,
          serializeTimestamp({
            msg: root,
            attestations: [{ kind: "bitcoin", height: 912095 }],
            ops: [],
          }),
        ),
      ).toString("base64"),
    },
  };
  return { leaf, leaves, root, path, proof };
}

afterEach(() => {
  merkleHashControl.failNodeHash = false;
});

describe("verifyMerkleInclusion — erreur interne non convertie", () => {
  it("une erreur inattendue du hachage remonte au lieu de retourner false", () => {
    const { leaf, leaves, root, path } = fixture();
    expect(verifyMerkleInclusion(leaf, 0, leaves.length, path, root)).toBe(
      true,
    );
    merkleHashControl.failNodeHash = true;
    expect(() =>
      verifyMerkleInclusion(leaf, 0, leaves.length, path, root),
    ).toThrow("injected internal merkle hash failure");
  });

  it("verifyDocument ne convertit pas cette cause en verdict INVALID", () => {
    const { proof } = fixture();
    expect(verifyDocument(proof, keyset).verdict).toBe("VALID");
    merkleHashControl.failNodeHash = true;
    expect(() => verifyDocument(proof, keyset)).toThrow(
      "injected internal merkle hash failure",
    );
  });

  it("la CLI sort 3 avec un objet d'erreur distinct en --json", () => {
    const { proof, root } = fixture();
    const dir = mkdtempSync(join(tmpdir(), "ggv-merkle-internal-"));
    const proofPath = join(dir, "proof.json");
    writeFileSync(proofPath, JSON.stringify(proof));
    let code = 0;
    let out = "";
    try {
      out = execFileSync(
        process.execPath,
        [
          "dist/cli.js",
          proofPath,
          "--keys",
          "test/vectors/keys-test.json",
          "--json",
        ],
        {
          env: {
            NODE_ENV: "test",
            NODE_OPTIONS:
              "--require ./test/helpers/block-network.cjs " +
              "--require ./test/helpers/fail-merkle-hash.cjs",
          },
          encoding: "utf8",
        },
      );
    } catch (error) {
      const e = error as { status?: number; stdout?: string };
      code = e.status ?? -1;
      out = e.stdout ?? "";
    }

    expect(code).toBe(3);
    const parsed = JSON.parse(out) as {
      error?: { kind?: unknown; message?: unknown };
      verdict?: unknown;
      report_version?: unknown;
    };
    expect(Object.keys(parsed)).toEqual(["error"]);
    expect(parsed.error?.kind).toBe("internal");
    expect(parsed.error?.message).toBe("internal error");
    expect(parsed.verdict).toBeUndefined();
    expect(parsed.report_version).toBeUndefined();
    expect(out).not.toContain("at ");
    expect(out).not.toContain("proof_id");
    expect(out).not.toContain("sensitive-proof-canary");
    expect(out).not.toContain(vector.proof_id);
    expect(out).not.toContain(hex(root));
  });
});
