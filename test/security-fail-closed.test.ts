import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  b64urlToBytes,
  isAnchorKeyset,
  isBatchAttestation,
  isKeyset,
  isPresenceBenchKeyset,
  isPresenceBenchReport,
  isProof,
  isProofV4,
  verifyProof,
  verifyProofV4,
  type Keyset,
  type Proof,
} from "../src/index.js";
import { cloneJson, runCli, tempText } from "./helpers/security-cli.js";

function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8")) as unknown;
}

const proofVector = readJson("test/vectors/proof-v1-valid.json") as Proof;
const proofKeys = readJson("test/vectors/keys-test.json") as Keyset;

const IMPOSSIBLE_DATES = [
  "2026-02-30T00:00:00Z",
  "2025-02-29T00:00:00Z",
  "2026-13-01T00:00:00Z",
  "2026-00-01T00:00:00Z",
  "2026-01-32T00:00:00Z",
  "2026-01-00T00:00:00Z",
  "2026-01-01T24:00:00Z",
  "2026-01-01T23:60:00Z",
  "2026-01-01T23:59:60Z",
];

describe("sécurité 2.4.1 — dates strictes partagées", () => {
  it("les dates impossibles sont rejetées par le schéma de preuve", () => {
    for (const date of IMPOSSIBLE_DATES) {
      const proof = cloneJson(proofVector);
      proof.expires_at = date;
      expect(isProof(proof), date).toBe(false);
    }
  });

  it("les jours réels, y compris bissextiles, restent acceptés", () => {
    for (const date of [
      "2024-02-29T00:00:00Z",
      "2026-02-28T00:00:00Z",
      "2026-01-31T23:59:59.999Z",
    ]) {
      const proof = cloneJson(proofVector);
      proof.expires_at = date;
      expect(isProof(proof), date).toBe(true);
    }
  });

  it("Date.parse ne normalise plus un 30 février en document valide de forme", () => {
    const proof = cloneJson(proofVector);
    proof.expires_at = "2026-02-30T00:00:00Z";
    const result = verifyProof(proof, proofKeys);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain("SCHEMA_INVALID");
  });

  it("clés de preuve : not_before/not_after impossibles invalident le jeu", () => {
    for (const field of ["not_before", "not_after"] as const) {
      const keys = cloneJson(proofKeys);
      keys.keys = keys.keys.map((key, index) =>
        index === 0 ? { ...key, [field]: "2026-02-30T00:00:00Z" } : key,
      );
      expect(isKeyset(keys), field).toBe(false);
    }
  });

  it("not_after impossible n'est plus accepté par keyCoversIssuance (preuve v1)", () => {
    const keys = cloneJson(proofKeys);
    keys.keys = keys.keys.map((key) => ({
      ...key,
      not_after: "2026-02-30T00:00:00Z",
    }));
    const result = verifyProof(proofVector, keys);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain("KEYSET_INVALID");
  });

  it("not_after impossible n'est plus accepté par keyCoversIssuance (enveloppe v4)", () => {
    const bundle = readJson("test/vectors/v4/valid-approved-2of2.json") as {
      envelope: unknown;
    };
    const keys = cloneJson(
      readJson("test/vectors/v4/keys-v4-test.json"),
    ) as Keyset;
    keys.keys = keys.keys.map((key) => ({
      ...key,
      not_after: "2026-02-30T00:00:00Z",
    }));
    const result = verifyProofV4(bundle.envelope, keys, {
      now: new Date("2026-12-01T10:30:00.000Z"),
    });
    expect(result.valid).toBe(false);
    expect(result.errors).toContain("KEYSET_INVALID");
  });

  it("clés d'ancrage : dates de clé et de période impossibles rejetées", () => {
    const base = readJson("test/vectors/slh-attestation-cache.json") as Record<
      string,
      { sig: { kid: string } }
    >;
    const kid = Object.values(base)[0]?.sig.kid;
    if (kid === undefined) throw new Error("cache SLH vide");
    const anchorKeys = {
      format: "hcs-witness-anchor-keys/v1",
      keys: [
        {
          kty: "AKP",
          alg: "SLH-DSA-SHA2-192s",
          pub: "A".repeat(64),
          use: "sig",
          kid,
          status: "active",
          not_before: "2026-02-30T00:00:00Z",
        },
      ],
      signing_periods: [{ start: "2026-01-01T00:00:00Z" }],
    };
    expect(isAnchorKeyset(anchorKeys)).toBe(false);
    const badPeriod = {
      ...anchorKeys,
      keys: [
        {
          ...anchorKeys.keys[0],
          not_before: "2026-01-01T00:00:00Z",
        },
      ],
      signing_periods: [{ start: "2025-02-29T00:00:00Z" }],
    };
    expect(isAnchorKeyset(badPeriod)).toBe(false);
  });

  it("attestation : created_at impossible rejeté", () => {
    const cache = readJson("test/vectors/slh-attestation-cache.json") as Record<
      string,
      Record<string, unknown>
    >;
    const attestation = cloneJson(Object.values(cache)[0]);
    if (attestation === undefined) throw new Error("cache SLH vide");
    attestation.created_at = "2026-02-30T00:00:00Z";
    expect(isBatchAttestation(attestation)).toBe(false);
  });

  it("rapport et clés presencebench : dates impossibles rejetées", () => {
    const report = cloneJson(
      readJson("test/vectors/report-v1/report-valid-minimal.json"),
    ) as { issued_at: string };
    report.issued_at = "2025-02-29T00:00:00Z";
    expect(isPresenceBenchReport(report)).toBe(false);

    const receiver = readJson(
      "test/vectors/report-v1/receiver-context.json",
    ) as {
      keyset: Keyset;
    };
    const keys = cloneJson(receiver.keyset);
    keys.keys = keys.keys.map((key, index) =>
      index === 0 ? { ...key, not_before: "2026-02-30T00:00:00Z" } : key,
    );
    expect(isPresenceBenchKeyset(keys)).toBe(false);
  });
});

describe("sécurité 2.4.1 — base64url canonique, schéma et entrées JSON", () => {
  it("bits de fin non nuls rejetés par b64urlToBytes", () => {
    expect(b64urlToBytes("AA")).not.toBeNull();
    expect(b64urlToBytes("AB")).toBeNull();
    expect(b64urlToBytes("AAA")).not.toBeNull();
    expect(b64urlToBytes("AAB")).toBeNull();
  });

  it("dernier caractère ES256 non canonique : la preuve n'est plus VALID", () => {
    const proof = cloneJson(proofVector);
    const sig = proof.sig.es256.value;
    const alphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const last = sig.at(-1);
    if (last === undefined) throw new Error("signature vide");
    const index = alphabet.indexOf(last);
    if (index < 0 || index % 16 !== 0 || index + 1 >= alphabet.length) {
      throw new Error(`vecteur inattendu: dernier caractère ${last}`);
    }
    proof.sig.es256.value = sig.slice(0, -1) + alphabet.charAt(index + 1);
    const result = verifyProof(proof, proofKeys);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain("ES256_SIG_INVALID");
  });

  it("signature v4 : la valeur doit être b64url", () => {
    const bundle = readJson("test/vectors/v4/valid-approved-2of2.json") as {
      envelope: {
        sig: { es256: { value: string } };
      };
    };
    const envelope = cloneJson(bundle.envelope);
    envelope.sig.es256.value += "+";
    expect(isProofV4(envelope)).toBe(false);
    const result = verifyProofV4(
      envelope,
      readJson("test/vectors/v4/keys-v4-test.json"),
    );
    expect(result.valid).toBe(false);
    expect(result.errors).toContain("SCHEMA_INVALID");
  });

  it("champs obligatoires : les propriétés héritées ne comptent pas", () => {
    const withoutProofId = cloneJson(proofVector) as Partial<Proof>;
    const inheritedProofId = withoutProofId.proof_id;
    delete withoutProofId.proof_id;
    const withInherited = Object.assign(
      Object.create({ proof_id: inheritedProofId }) as object,
      withoutProofId,
    );
    expect(isProof(withInherited)).toBe(false);
  });

  it("doublon puis 3000 tableaux imbriqués dans un bundle v4 : refus borné, jamais internal error", () => {
    const text = readFileSync(
      "test/vectors/v4/valid-approved-2of2.json",
      "utf8",
    );
    const bundle = JSON.parse(text) as {
      envelope: { approvals: { proof_id: string }[] };
      members: { proof_id: string }[];
    };
    const proofId = bundle.members[0]?.proof_id;
    expect(proofId).toBe(bundle.envelope.approvals[0]?.proof_id);
    if (proofId === undefined) throw new Error("proof_id absent du vecteur");

    const membersIndex = text.indexOf('"members"');
    const proofIdIndex = text.indexOf('"proof_id":', membersIndex);
    if (membersIndex < 0 || proofIdIndex < 0) {
      throw new Error("membre proof_id absent du vecteur");
    }
    const proofIdMatch = /^"proof_id":\s*"[^"]*"/.exec(
      text.slice(proofIdIndex),
    );
    if (proofIdMatch === null) throw new Error("proof_id illisible");
    const proofIdEnd = proofIdIndex + proofIdMatch[0].length;
    const deepArrays = `${"[".repeat(3000)}0${"]".repeat(3000)}`;
    const tampered =
      text.slice(0, proofIdIndex) +
      `"proof_id":${JSON.stringify(proofId)},` +
      text.slice(proofIdIndex, proofIdEnd) +
      `,"deep_extra":${deepArrays}` +
      text.slice(proofIdEnd);

    const result = runCli([
      tempText(tampered, "bundle.json"),
      "--keys",
      "test/vectors/v4/keys-v4-test.json",
      "--now",
      "2026-12-01T10:30:00.000Z",
    ]);
    expect(result.code).toBe(3);
    expect(result.out).toContain("nesting exceeds 128 levels");
    expect(result.out).not.toContain("internal error");
  });
});
