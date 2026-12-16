import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { verifyDocument, type Keyset } from "../src/index.js";

const DIR = "test/vectors/v4";
const MANIFEST_SHA256 =
  "c58ca1eb6087e2d86c01491be523d244299851844011351663210dc5b00cbeae";

function read(name: string): never {
  return JSON.parse(readFileSync(`${DIR}/${name}`, "utf8")) as never;
}

const keyset = read("keys-v4-test.json") as Keyset;
const linkageKeyset = read("keys-v4-linkage-test.json") as Keyset;
const NOW = new Date(
  (read("verification-context.json") as { now: string }).now,
);

interface Bundle {
  envelope: unknown;
  members: unknown[];
}

function verdict(name: string, keys: Keyset = keyset) {
  const bundle = read(`${name}.json`) as unknown as Bundle;
  return verifyDocument(bundle, keys, { now: NOW });
}

describe("vecteurs v4 partagés — intégrité de la copie", () => {
  it("sha256 du manifeste épinglé", () => {
    const digest = createHash("sha256")
      .update(readFileSync(`${DIR}/manifest.json`))
      .digest("hex");
    expect(digest).toBe(MANIFEST_SHA256);
  });

  it("sha256 exact de chaque fichier du manifeste", () => {
    const manifest = read("manifest.json") as unknown as Record<string, string>;
    const files = readdirSync(DIR).filter((f) => f !== "manifest.json");
    expect(files.sort()).toEqual(Object.keys(manifest).sort());
    for (const [file, sha] of Object.entries(manifest)) {
      const digest = createHash("sha256")
        .update(readFileSync(`${DIR}/${file}`))
        .digest("hex");
      expect(digest).toBe(sha);
    }
  });
});

describe("vecteurs v4 partagés — verdicts", () => {
  it.each([
    "valid-approved-2of2",
    "valid-denied-single",
    "valid-org-identity-2of2",
  ])("%s : VALID", (name) => {
    const report = verdict(name);
    expect(report.verdict).toBe("VALID");
    expect(report.errors).toEqual([]);
    expect(report.input_kind).toBe("v4_bundle");
  });

  const invalidCases: [string, string][] = [
    ["invalid-member-missing", "MEMBER_COUNT_MISMATCH"],
    ["invalid-member-sha256", "MEMBER_SHA256_MISMATCH"],
    ["invalid-duplicate-proof", "MEMBER_DUPLICATE_APPROVER"],
    ["invalid-same-approver", "MEMBER_DUPLICATE_APPROVER"],
    ["invalid-member-other-subject", "MEMBER_SUBJECT_MISMATCH"],
    ["invalid-member-sig", "MEMBER_PROOF_INVALID"],
    ["invalid-member-order", "MEMBER_ORDER_MISMATCH"],
    ["invalid-same-org-identity", "MEMBER_DUPLICATE_ORG_IDENTITY"],
    ["invalid-org-member-unlinked", "MEMBER_ORG_IDENTITY_MISSING"],
    ["invalid-distinctness-inconsistent", "APPROVER_DISTINCTNESS_INCONSISTENT"],
    ["invalid-required-over-count", "SCHEMA_INVALID"],
    ["invalid-required-out-of-bounds", "SCHEMA_INVALID"],
    ["invalid-envelope-altered", "ES256_SIG_INVALID"],
  ];

  it.each(invalidCases)("%s : INVALID avec %s", (name, code) => {
    const report = verdict(name);
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toContain(code);
  });

  it("invalid-envelope-altered invalide aussi ML-DSA-65", () => {
    expect(verdict("invalid-envelope-altered").errors).toContain(
      "MLDSA_SIG_INVALID",
    );
  });

  const linkageInvalidCases: [string, string][] = [
    ["invalid-member-tenant", "MEMBER_TENANT_MISMATCH"],
    ["invalid-member-approval-id", "MEMBER_APPROVAL_MISMATCH"],
    ["invalid-decision-approved-member-denied", "MEMBER_DECISION_MISMATCH"],
    ["invalid-decision-denied-members-approved", "MEMBER_DECISION_MISMATCH"],
  ];

  it.each(linkageInvalidCases)(
    "%s : INVALID avec %s, signatures réelles",
    (name, code) => {
      const report = verdict(name, linkageKeyset);
      expect(report.verdict).toBe("INVALID");
      expect(report.errors).toContain(code);
      expect(report.errors).not.toContain("MEMBER_PROOF_INVALID");
      expect(report.errors).not.toContain("ES256_SIG_INVALID");
      expect(report.errors).not.toContain("MLDSA_SIG_INVALID");
      expect(report.authentic).toBe(false);
    },
  );
});
