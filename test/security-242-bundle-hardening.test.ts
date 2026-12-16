import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  verifyBundleMembers,
  verifyDocument,
  verifyProof,
  verifyProofV4,
} from "../src/index.js";
import { runCli, tempJson } from "./helpers/security-cli.js";
import { linkageKeyset, makeLinkageBundle } from "./helpers/v4-linkage.js";

const NOW = new Date("2026-12-01T10:30:00.000Z");

describe("sécurité 2.4.2 — durcissement des lots v4", () => {
  it("membre non objet : INVALID sans erreur interne", () => {
    const hostile = {
      type: "hcs-witness-bundle",
      version: 1,
      envelope: { v: 4, approvals: [0] },
      members: [0],
    };
    let report: ReturnType<typeof verifyDocument> | undefined;
    expect(() => {
      report = verifyDocument(hostile, linkageKeyset, { now: NOW });
    }).not.toThrow();
    expect(report?.verdict).toBe("INVALID");
  });

  it("membre non objet au CLI : refus INVALID, jamais erreur interne", () => {
    const hostile = {
      type: "hcs-witness-bundle",
      version: 1,
      envelope: { v: 4, approvals: [0] },
      members: [0],
    };
    const result = runCli([
      tempJson(hostile, "hostile.json"),
      "--keys",
      tempJson(linkageKeyset, "keys.json"),
    ]);
    expect(result.code).toBe(1);
    expect(result.out).toContain("INVALID");
    expect(result.out).not.toContain("internal error");
  });

  it("membres null, tableau, texte et nombre : INVALID sans exception", () => {
    const envelope = {
      tenant_id: "tnt_test",
      decision: "approved",
      approvals: [{}],
    };
    for (const member of [null, [], "texte", 1]) {
      let result: ReturnType<typeof verifyBundleMembers> | undefined;
      expect(() => {
        result = verifyBundleMembers(envelope, [member], linkageKeyset);
      }).not.toThrow();
      expect(result?.valid).toBe(false);
    }
  });

  it("entrée non objet : INVALID sans exception", () => {
    const bundle = makeLinkageBundle();
    for (const entry of [null, [], "texte", 1, 0]) {
      const envelope = {
        ...bundle.envelope,
        approvals: [entry, bundle.envelope.approvals[1]],
      };
      let result: ReturnType<typeof verifyBundleMembers> | undefined;
      expect(() => {
        result = verifyBundleMembers(envelope, bundle.members, linkageKeyset);
      }).not.toThrow();
      expect(result?.valid).toBe(false);
    }
  });

  it("plus de cinq membres : SCHEMA_INVALID et MEMBER_COUNT_MISMATCH immédiats", () => {
    const bundle = makeLinkageBundle();
    const members = [
      ...bundle.members,
      ...Array.from({ length: 1498 }, () => 0),
    ];
    const hostile = { ...bundle, members };
    const started = performance.now();
    const report = verifyDocument(hostile, linkageKeyset, { now: NOW });
    const elapsedMs = performance.now() - started;
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toContain("SCHEMA_INVALID");
    expect(report.errors).toContain("MEMBER_COUNT_MISMATCH");
    expect(report.members.checked).toBe(false);
    expect(report.anchor.status).toBe("absent");
    expect(report.batch_signature.evaluated).toBe(false);
    expect(elapsedMs).toBeLessThan(2000);
  });

  it("plus de cinq approvals : refus avant la signature de l'enveloppe", () => {
    const bundle = makeLinkageBundle();
    const envelope = {
      ...bundle.envelope,
      approvals: [
        ...bundle.envelope.approvals,
        ...Array.from({ length: 4 }, () => bundle.envelope.approvals[0]),
      ],
    };
    const report = verifyDocument({ ...bundle, envelope }, linkageKeyset, {
      now: NOW,
    });
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toContain("SCHEMA_INVALID");
    expect(report.errors).toContain("MEMBER_COUNT_MISMATCH");
    expect(report.errors).not.toContain("ES256_SIG_INVALID");
    expect(report.errors).not.toContain("MLDSA_SIG_INVALID");
    expect(report.members.checked).toBe(false);
    expect(report.batch_signature.evaluated).toBe(false);
  });

  it("chaque code d'erreur du rapport n'est présent qu'une fois", () => {
    const bundle = makeLinkageBundle({
      memberSpecs: [
        { tenantId: "tnt_01ARZ3NDEKTSV4RRFFQ69G5FA0" },
        { tenantId: "tnt_01ARZ3NDEKTSV4RRFFQ69G5FA0" },
      ],
    });
    const report = verifyDocument(bundle, linkageKeyset, { now: NOW });
    expect(report.verdict).toBe("INVALID");
    expect(new Set(report.errors).size).toBe(report.errors.length);
  });
  it("les erreurs de vérification unitaire et d'enveloppe sont dédupliquées", () => {
    const proof = structuredClone(
      JSON.parse(readFileSync("test/vectors/proof-v1-valid.json", "utf8")),
    ) as Record<string, unknown>;
    proof.subject_ref = "subject\ud800";
    proof.signals = { oversized: "a".repeat(9000) };
    const proofResult = verifyProof(proof, linkageKeyset);
    expect(new Set(proofResult.errors).size).toBe(proofResult.errors.length);

    const envelope = structuredClone(
      makeLinkageBundle().envelope,
    ) as unknown as Record<string, unknown>;
    envelope.action = "action\ud800";
    envelope.approvals = [
      makeLinkageBundle().envelope.approvals[0],
      makeLinkageBundle().envelope.approvals[0],
    ];
    const envelopeResult = verifyProofV4(envelope, linkageKeyset);
    expect(new Set(envelopeResult.errors).size).toBe(
      envelopeResult.errors.length,
    );
  });

  it("verifyBundleMembers applique la même borne de cinq avant toute chaîne", () => {
    const bundle = makeLinkageBundle();
    const result = verifyBundleMembers(
      bundle.envelope,
      [...bundle.members, ...Array.from({ length: 4 }, () => 0)],
      linkageKeyset,
    );
    expect(result.valid).toBe(false);
    expect(result.errors).toEqual(["MEMBER_COUNT_MISMATCH"]);
  });

  it("200 000 membres : refus borné sans RangeError", () => {
    const bundle = makeLinkageBundle();
    const hostile = {
      ...bundle,
      members: new Array<unknown>(200_000).fill(0),
    };
    const started = performance.now();
    let report: ReturnType<typeof verifyDocument> | undefined;
    expect(() => {
      report = verifyDocument(hostile, linkageKeyset, { now: NOW });
    }).not.toThrow();
    const elapsedMs = performance.now() - started;
    expect(report?.verdict).toBe("INVALID");
    expect(report?.errors).toContain("SCHEMA_INVALID");
    expect(report?.errors).toContain("MEMBER_COUNT_MISMATCH");
    expect(report?.members.checked).toBe(false);
    expect(report?.anchor.status).toBe("absent");
    expect(report?.batch_signature.evaluated).toBe(false);
    expect(elapsedMs).toBeLessThan(2000);
  });
});
