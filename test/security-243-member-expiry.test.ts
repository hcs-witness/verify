import { describe, expect, it } from "vitest";

import { verifyBundleMembers, verifyDocument } from "../src/index.js";
import { linkageKeyset, makeLinkageBundle } from "./helpers/v4-linkage.js";

const BEFORE_ISSUANCE = new Date("2026-12-01T10:03:00.000Z");
const BETWEEN_MEMBER_AND_ENVELOPE_EXPIRY = new Date("2026-12-01T10:45:00.000Z");

describe("sécurité 2.4.3 — membre expiré avant l'enveloppe", () => {
  it("member.expires_at strictement avant envelope.issued_at est INVALID, même sans expiration à --now", () => {
    const bundle = makeLinkageBundle({
      memberSpecs: [
        {
          issuedAt: "2026-12-01T10:00:00.000Z",
          expiresAt: "2026-12-01T10:04:59.999Z",
        },
        {},
      ],
    });
    const report = verifyDocument(bundle, linkageKeyset, {
      now: BEFORE_ISSUANCE,
    });
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toEqual(["MEMBER_EXPIRED_AT_ENVELOPE"]);
  });

  it("la même erreur est présente quand --now est aussi postérieur à l'expiration du membre", () => {
    const bundle = makeLinkageBundle({
      memberSpecs: [
        {
          issuedAt: "2026-12-01T10:00:00.000Z",
          expiresAt: "2026-12-01T10:04:59.999Z",
        },
        {},
      ],
    });
    const report = verifyDocument(bundle, linkageKeyset, {
      now: new Date("2026-12-01T10:30:00.000Z"),
    });
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toEqual([
      "MEMBER_EXPIRED_AT_ENVELOPE",
      "MEMBER_PROOF_INVALID",
    ]);
  });

  it("member.expires_at exactement égal à envelope.issued_at est accepté", () => {
    const bundle = makeLinkageBundle({
      memberSpecs: [
        {
          issuedAt: "2026-12-01T10:00:00.000Z",
          expiresAt: "2026-12-01T10:05:00.000Z",
        },
        {},
      ],
    });
    const report = verifyDocument(bundle, linkageKeyset, {
      now: BEFORE_ISSUANCE,
    });
    expect(report.verdict).toBe("VALID");
    expect(report.errors).toEqual([]);
  });

  it.each(["absent", "invalide"] as const)(
    "envelope.issued_at %s : échec fermé avec MEMBER_EXPIRED_AT_ENVELOPE",
    (kind) => {
      const bundle = makeLinkageBundle();
      const envelope = structuredClone(bundle.envelope) as unknown as Record<
        string,
        unknown
      >;
      if (kind === "absent") {
        delete envelope.issued_at;
      } else {
        envelope.issued_at = "not-a-date";
      }
      const result = verifyBundleMembers(
        envelope,
        bundle.members,
        linkageKeyset,
        { now: BEFORE_ISSUANCE },
      );
      expect(result.valid).toBe(false);
      expect(result.errors).toEqual(["MEMBER_EXPIRED_AT_ENVELOPE"]);
    },
  );

  it("execution_window se ferme à la plus petite expiration réelle des membres et de l'enveloppe", () => {
    const bundle = makeLinkageBundle({
      memberSpecs: [
        {
          issuedAt: "2026-12-01T10:00:00.000Z",
          expiresAt: "2026-12-01T10:30:00.000Z",
        },
        {},
      ],
    });
    const report = verifyDocument(bundle, linkageKeyset, {
      now: BETWEEN_MEMBER_AND_ENVELOPE_EXPIRY,
    });
    expect(report.execution_window).toEqual({
      state: "closed",
      closes_at: "2026-12-01T10:30:00.000Z",
    });
  });

  it.each(["absent", "illisible"] as const)(
    "verifyBundleMembers : expires_at de membre %s ajoute MEMBER_EXPIRED_AT_ENVELOPE aux erreurs du membre altéré",
    (kind) => {
      const bundle = makeLinkageBundle();
      const members = structuredClone(bundle.members) as unknown as Record<
        string,
        unknown
      >[];
      if (kind === "absent") {
        delete members[0]!.expires_at;
      } else {
        members[0]!.expires_at = "not-a-date";
      }
      const result = verifyBundleMembers(
        bundle.envelope,
        members,
        linkageKeyset,
        { now: BEFORE_ISSUANCE },
      );
      expect(result.valid).toBe(false);
      expect(result.errors).toEqual([
        "MEMBER_EXPIRED_AT_ENVELOPE",
        "MEMBER_SHA256_MISMATCH",
        "MEMBER_PROOF_INVALID",
      ]);
    },
  );

  it("envelopeOnly garde la fenêtre de l'enveloppe ; la vérification complète se ferme sur le membre", () => {
    const bundle = makeLinkageBundle({
      memberSpecs: [
        {
          issuedAt: "2026-12-01T10:00:00.000Z",
          expiresAt: "2026-12-01T10:30:00.000Z",
        },
        {},
      ],
    });
    const envelopeOnly = verifyDocument(bundle, linkageKeyset, {
      now: BETWEEN_MEMBER_AND_ENVELOPE_EXPIRY,
      envelopeOnly: true,
    });
    expect(envelopeOnly.execution_window).toEqual({
      state: "open",
      closes_at: "2026-12-01T11:00:00.000Z",
    });

    const complete = verifyDocument(bundle, linkageKeyset, {
      now: BETWEEN_MEMBER_AND_ENVELOPE_EXPIRY,
    });
    expect(complete.execution_window).toEqual({
      state: "closed",
      closes_at: "2026-12-01T10:30:00.000Z",
    });
  });

  it("une date d'expiration de membre illisible n'ouvre jamais execution_window", () => {
    const bundle = structuredClone(makeLinkageBundle());
    (bundle.members[0] as unknown as Record<string, unknown>).expires_at =
      "not-a-date";
    const report = verifyDocument(bundle, linkageKeyset, {
      now: BEFORE_ISSUANCE,
    });
    expect(report.execution_window).toEqual({
      state: "closed",
      closes_at: null,
    });
  });
});
