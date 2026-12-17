import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  bytesToB64url,
  checkBatchAttestation,
  merkleLeafHash,
  merkleRoot,
  signedPayload,
  targetFromBits,
  verifyAnchor,
  verifyBatchSignature,
  verifyDocument,
  type AnchorKeyset,
  type BatchAttestation,
  type Proof,
} from "../src/index.js";
import { runCli } from "./helpers/security-cli.js";
import { hex, makeSlhKey, signAttestation } from "./helpers/slh.js";

const vector = JSON.parse(
  readFileSync("test/vectors/proof-v1-valid.json", "utf8"),
) as Proof;
const anchored = JSON.parse(
  readFileSync("test/vectors/proof-v2-anchored.json", "utf8"),
) as Proof;
const slhAttestation = Object.values(
  JSON.parse(
    readFileSync("test/vectors/slh-attestation-cache.json", "utf8"),
  ) as Record<string, BatchAttestation>,
)[0];
if (slhAttestation === undefined) throw new Error("cache SLH vide");

describe("sécurité 2.4.2 — fail closed", () => {
  it("les preuves ancrées des vecteurs restent confirmées", () => {
    expect(verifyAnchor(anchored).status).toBe("confirmed");
    expect(verifyAnchor(anchored).otsMatchesRoot).toBe(true);
  });

  it("anchor.ots : bits de fin base64 non nuls refusés même si le décodage est identique", () => {
    const proof = structuredClone(anchored) as {
      anchor: { ots: string };
    };
    expect(proof.anchor.ots.endsWith("I=")).toBe(true);
    proof.anchor.ots = `${proof.anchor.ots.slice(0, -2)}J=`;
    const result = verifyAnchor(proof);
    expect(result.status).toBe("invalid");
    expect(result.otsMatchesRoot).toBe(false);
  });

  it("--now exige une date RFC3339 UTC réelle", () => {
    for (const value of [
      "2026-02-30T00:00:00Z",
      "2026-01-01T24:00:00Z",
      "2026-01-01T00:00:00+00:00",
    ]) {
      const result = runCli([
        "test/vectors/proof-v1-valid.json",
        "--keys",
        "test/vectors/keys-test.json",
        "--now",
        value,
      ]);
      expect(result.code).toBe(3);
      expect(result.out).toContain("invalid --now value");
    }
  });

  it("les empreintes de jeux de clés exigent 64 hexadécimaux minuscules", () => {
    for (const flag of [
      "--expected-keyset-sha256",
      "--expected-anchor-keyset-sha256",
    ]) {
      for (const value of ["A".repeat(64), "abc123"]) {
        const result = runCli([
          "test/vectors/proof-v1-valid.json",
          "--keys",
          "test/vectors/keys-test.json",
          flag,
          value,
        ]);
        expect(result.code).toBe(3);
        expect(result.out).toContain(`invalid ${flag} value`);
      }
    }
  });

  it("targetFromBits : le bit de signe compact donne une cible nulle", () => {
    expect(targetFromBits(0x04800001)).toBe(0n);
  });

  it("checkBatchAttestation : clé SLH-DSA de mauvaise longueur invalide sans exception", () => {
    const attestation = structuredClone(slhAttestation);
    const wrongLengthKey = new Uint8Array(47);
    expect(() =>
      checkBatchAttestation(attestation, wrongLengthKey),
    ).not.toThrow();
    expect(checkBatchAttestation(attestation, wrongLengthKey).verdict).toBe(
      "key_malformed",
    );
  });

  it(
    "verifyBatchSignature : clé SLH-DSA de mauvaise longueur invalide sans exception",
    { timeout: 60_000 },
    () => {
      const slhKey = makeSlhKey();
      const doc = structuredClone(vector) as unknown as Record<string, unknown>;
      delete doc.anchor;
      const leaf = merkleLeafHash(
        signedPayload(doc as unknown as Parameters<typeof signedPayload>[0]),
      );
      const merkleRootHex = hex(merkleRoot([leaf]));
      const attestation = signAttestation(slhKey, {
        batch_id: "anb_fail_closed_key",
        merkle_root: merkleRootHex,
        created_at: "2026-01-01T00:00:00Z",
      });
      const keys: AnchorKeyset = {
        format: "hcs-witness-anchor-keys/v1",
        keys: [
          {
            kty: "AKP",
            alg: "SLH-DSA-SHA2-192s",
            pub: bytesToB64url(new Uint8Array(47)),
            use: "sig",
            kid: attestation.sig.kid,
            status: "active",
            not_before: "2026-01-01T00:00:00Z",
          },
        ],
        signing_periods: [{ start: "2026-01-01T00:00:00Z" }],
      };
      doc.anchor = {
        batch_id: attestation.batch_id,
        merkle_root: merkleRootHex,
        leaf_index: 0,
        leaf_count: 1,
        path: [],
      };
      const result = verifyBatchSignature(doc, [attestation], keys);
      expect(result.status).toBe("invalid");
      expect(result.detail).toBe("slh_key_malformed");
    },
  );

  it("verifyDocument : options publiques malformées = TypeError claire", () => {
    const keys = JSON.parse(
      readFileSync("test/vectors/keys-test.json", "utf8"),
    ) as unknown;
    expect(() =>
      verifyDocument(vector, keys, { now: new Date(Number.NaN) }),
    ).toThrow(TypeError);
    expect(() =>
      verifyDocument(vector, keys, {
        attestations: {} as never,
      }),
    ).toThrow(TypeError);
    for (const binding of [
      null,
      {},
      { action: 1, context: {}, displayText: "x" },
      { action: "x", context: [], displayText: "x" },
      { action: "x", context: {}, displayText: {} },
    ]) {
      expect(() =>
        verifyDocument(vector, keys, { binding: binding as never }),
      ).toThrow(TypeError);
    }
  });
});
