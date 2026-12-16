import { describe, expect, it } from "vitest";

import { verifyBundleMembers, verifyDocument } from "../src/index.js";
import {
  FOREIGN_LINKAGE_TENANT,
  linkageKeyset,
  makeLinkageBundle,
} from "./helpers/v4-linkage.js";

const NOW = new Date("2026-12-01T10:30:00.000Z");

function report(bundle: unknown) {
  return verifyDocument(bundle, linkageKeyset, { now: NOW });
}

describe("sécurité 2.4.2 — cohérence lot/membres v4", () => {
  it("membre d'un autre tenant : MEMBER_TENANT_MISMATCH", () => {
    const bundle = makeLinkageBundle({
      memberSpecs: [{ tenantId: FOREIGN_LINKAGE_TENANT }, {}],
    });
    const result = report(bundle);
    expect(result.verdict).toBe("INVALID");
    expect(result.errors).toContain("MEMBER_TENANT_MISMATCH");
    expect(result.authentic).toBe(false);
  });

  it("approval_id du membre différent de l'entrée : MEMBER_APPROVAL_MISMATCH", () => {
    const bundle = makeLinkageBundle({
      entryApprovalIds: [
        "apr_01ARZ3NDEKTSV4RRFFQ69G5F98",
        "apr_01ARZ3NDEKTSV4RRFFQ69G5F02",
      ],
    });
    const result = report(bundle);
    expect(result.verdict).toBe("INVALID");
    expect(result.errors).toContain("MEMBER_APPROVAL_MISMATCH");
    expect(result.authentic).toBe(false);
  });

  it("enveloppe approved avec un membre denied : MEMBER_DECISION_MISMATCH", () => {
    const bundle = makeLinkageBundle({
      memberSpecs: [{ decision: "denied" }, {}],
    });
    const result = report(bundle);
    expect(result.verdict).toBe("INVALID");
    expect(result.errors).toContain("MEMBER_DECISION_MISMATCH");
    expect(result.authentic).toBe(false);
  });

  it("enveloppe denied sans aucun membre denied : MEMBER_DECISION_MISMATCH", () => {
    const bundle = makeLinkageBundle({ envelopeDecision: "denied" });
    const result = report(bundle);
    expect(result.verdict).toBe("INVALID");
    expect(result.errors).toContain("MEMBER_DECISION_MISMATCH");
    expect(result.authentic).toBe(false);
  });

  it("champs absents de l'enveloppe : échec explicite, jamais ignoré", () => {
    const bundle = makeLinkageBundle();
    const withoutTenant = structuredClone(bundle) as unknown as {
      envelope: Record<string, unknown>;
      members: unknown[];
    };
    delete withoutTenant.envelope.tenant_id;
    expect(
      verifyBundleMembers(
        withoutTenant.envelope,
        withoutTenant.members,
        linkageKeyset,
      ).errors,
    ).toContain("MEMBER_TENANT_MISMATCH");

    const withoutDecision = structuredClone(bundle) as unknown as {
      envelope: Record<string, unknown>;
      members: unknown[];
    };
    delete withoutDecision.envelope.decision;
    expect(
      verifyBundleMembers(
        withoutDecision.envelope,
        withoutDecision.members,
        linkageKeyset,
      ).errors,
    ).toContain("MEMBER_DECISION_MISMATCH");

    const withoutApprovalId = structuredClone(bundle) as unknown as {
      envelope: { approvals: Record<string, unknown>[] };
      members: unknown[];
    };
    delete withoutApprovalId.envelope.approvals[0]?.approval_id;
    expect(
      verifyBundleMembers(
        withoutApprovalId.envelope,
        withoutApprovalId.members,
        linkageKeyset,
      ).errors,
    ).toContain("MEMBER_APPROVAL_MISMATCH");

    const bothWithoutApprovalId = structuredClone(bundle) as unknown as {
      envelope: { approvals: Record<string, unknown>[] };
      members: Record<string, unknown>[];
    };
    delete bothWithoutApprovalId.envelope.approvals[0]?.approval_id;
    delete bothWithoutApprovalId.members[0]?.approval_id;
    expect(
      verifyBundleMembers(
        bothWithoutApprovalId.envelope,
        bothWithoutApprovalId.members,
        linkageKeyset,
      ).errors,
    ).toContain("MEMBER_APPROVAL_MISMATCH");

    const emptyMembers = structuredClone(bundle) as unknown as {
      envelope: { approvals: Record<string, unknown>[] };
      members: unknown[];
    };
    delete emptyMembers.envelope.approvals[0]?.approval_id;
    emptyMembers.members = [];
    expect(
      verifyBundleMembers(emptyMembers.envelope, [], linkageKeyset).errors,
    ).toContain("MEMBER_APPROVAL_MISMATCH");

    const withoutApprovals = structuredClone(bundle) as unknown as {
      envelope: Record<string, unknown>;
    };
    delete withoutApprovals.envelope.approvals;
    expect(
      verifyBundleMembers(withoutApprovals.envelope, [], linkageKeyset).errors,
    ).toContain("MEMBER_APPROVAL_MISMATCH");
  });

  it("un lot cohérent signé reste VALID", () => {
    const result = report(makeLinkageBundle());
    expect(result.verdict).toBe("VALID");
    expect(result.errors).toEqual([]);
  });
});
