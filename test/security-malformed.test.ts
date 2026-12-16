import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  bytesToB64url,
  checkBatchAttestation,
  isAnchorKeyset,
  isPresenceBenchKeyset,
  proofFingerprint,
  verifyDocument,
  verifyProof,
  type AnchorKeyset,
  type Keyset,
  type Proof,
} from "../src/index.js";
import { anchorKeyset, makeSlhKey } from "./helpers/slh.js";
import { cloneJson, runCli, tempJson } from "./helpers/security-cli.js";

function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8")) as unknown;
}

const SLH_KEY = makeSlhKey();

const PROOF = "test/vectors/proof-v1-valid.json";
const KEYS = "test/vectors/keys-test.json";
const proofVector = readJson(PROOF) as Proof;
const keysetVector = readJson(KEYS) as Keyset;

describe("sécurité 2.4.1 — presence malformée", () => {
  it("presence.flags non tableau : INVALID exit 1, pas d'erreur interne ni bloc presence", () => {
    const proof = cloneJson(
      readJson("test/vectors/proof-v2-anchored.json"),
    ) as {
      presence: { flags: unknown };
    };
    proof.presence.flags = {};
    const result = runCli([
      tempJson(proof),
      "--keys",
      "test/vectors/keys-local.json",
    ]);
    expect(result.code).toBe(1);
    expect(result.out).toContain("SCHEMA_INVALID");
    expect(result.out).not.toContain("internal error");
    expect(result.out).not.toContain("presence:");
  });

  it("presence.challenge.kind non texte : INVALID exit 1, pas d'erreur interne ni bloc presence", () => {
    const proof = cloneJson(
      readJson("test/vectors/proof-v2-anchored.json"),
    ) as {
      presence: { challenge: { kind: unknown } };
    };
    proof.presence.challenge.kind = 7;
    const result = runCli([
      tempJson(proof),
      "--keys",
      "test/vectors/keys-local.json",
    ]);
    expect(result.code).toBe(1);
    expect(result.out).toContain("SCHEMA_INVALID");
    expect(result.out).not.toContain("internal error");
    expect(result.out).not.toContain("presence:");
  });
});

describe("sécurité 2.4.1 — demi-paires UTF-16 isolées", () => {
  it("jeu de clés de preuve : KEYSET_INVALID, pas d'exception", () => {
    const keys = cloneJson(keysetVector);
    keys._comment = "clé \ud800 isolée";
    let result: ReturnType<typeof verifyProof> | undefined;
    expect(() => {
      result = verifyProof(proofVector, keys, {
        expectedKeysetSha256: "00".repeat(32),
      });
    }).not.toThrow();
    expect(result?.errors).toContain("KEYSET_INVALID");
  });

  it("clés d'ancrage : ANCHOR_KEYS_INVALID, pas d'exception", () => {
    const anchorKeys = anchorKeyset(SLH_KEY, [
      { start: "2020-01-01T00:00:00Z" },
    ]);
    const firstSurrogateKey = anchorKeys.keys[0];
    if (firstSurrogateKey === undefined) throw new Error("clé SLH absente");
    anchorKeys.keys[0] = {
      ...firstSurrogateKey,
      kid: `${firstSurrogateKey.kid}\ud800`,
    };
    let report: ReturnType<typeof verifyDocument> | undefined;
    expect(() => {
      report = verifyDocument(proofVector, keysetVector, {
        anchorKeys,
        expectedAnchorKeysetSha256: "00".repeat(32),
      });
    }).not.toThrow();
    expect(report?.errors).toContain("ANCHOR_KEYS_INVALID");
  });

  it("attestation : schema_invalid, pas d'exception", () => {
    const cache = readJson("test/vectors/slh-attestation-cache.json") as Record<
      string,
      Record<string, unknown>
    >;
    const attestation = cloneJson(Object.values(cache)[0]);
    if (attestation === undefined) throw new Error("cache SLH vide");
    attestation.batch_id = `${String(attestation.batch_id)}\ud800`;
    let check: ReturnType<typeof checkBatchAttestation> | undefined;
    expect(() => {
      check = checkBatchAttestation(attestation, new Uint8Array(48));
    }).not.toThrow();
    expect(check?.verdict).toBe("schema_invalid");
  });

  it("jeu de clés presencebench : rejeté par la validation de schéma", () => {
    const receiver = readJson(
      "test/vectors/report-v1/receiver-context.json",
    ) as {
      keyset: Keyset;
    };
    const keys = cloneJson(receiver.keyset);
    keys._comment = "\udfff";
    expect(isPresenceBenchKeyset(keys)).toBe(false);
  });
});

describe("sécurité 2.4.1 — clés SLH-DSA et paramètres CLI malformés", () => {
  it("clé publique SLH-DSA de mauvaise longueur : ANCHOR_KEYS_INVALID", () => {
    const anchorKeys: AnchorKeyset = anchorKeyset(SLH_KEY, [
      { start: "2020-01-01T00:00:00Z" },
    ]);
    const firstBadLengthKey = anchorKeys.keys[0];
    if (firstBadLengthKey === undefined) throw new Error("clé SLH absente");
    anchorKeys.keys[0] = {
      ...firstBadLengthKey,
      pub: bytesToB64url(new Uint8Array(47)),
    };
    expect(isAnchorKeyset(anchorKeys)).toBe(false);
    const report = verifyDocument(proofVector, keysetVector, { anchorKeys });
    expect(report.errors).toContain("ANCHOR_KEYS_INVALID");
  });

  it("--attestations non tableau : UsageError, pas erreur interne", () => {
    const anchorKeysPath = tempJson(
      anchorKeyset(SLH_KEY, [{ start: "2020-01-01T00:00:00Z" }]),
      "anchor-keys.json",
    );
    const result = runCli([
      "test/vectors/proof-v2-anchored.json",
      "--keys",
      "test/vectors/keys-local.json",
      "--attestations",
      tempJson({}, "attestations.json"),
      "--anchor-keys",
      anchorKeysPath,
    ]);
    expect(result.code).toBe(3);
    expect(result.out).toContain("--attestations must be a JSON array");
    expect(result.out).not.toContain("internal error");
  });

  it("--context non objet : UsageError", () => {
    const result = runCli([
      PROOF,
      "--keys",
      KEYS,
      "--action",
      "armoury.firearm.release",
      "--context",
      tempJson([], "context.json"),
      "--display",
      "display",
    ]);
    expect(result.code).toBe(3);
    expect(result.out).toContain("--context must be a JSON object");
    expect(result.out).not.toContain("internal error");
  });

  it('--block-header {"header": ...} hors 160 hex : UsageError', () => {
    const result = runCli([
      PROOF,
      "--keys",
      KEYS,
      "--block-header",
      tempJson({ header: "abcd" }, "header.json"),
    ]);
    expect(result.code).toBe(3);
    expect(result.out).toContain("--block-header must be 160 hex chars");
    expect(result.out).not.toContain("internal error");
  });

  it("proofFingerprint refuse null, tableau et scalaire avec TypeError", () => {
    for (const value of [null, [], "proof", 42]) {
      expect(() => proofFingerprint(value)).toThrow(TypeError);
    }
  });
});
