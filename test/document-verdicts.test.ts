import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  merkleLeafHash,
  merkleRoot,
  serializeOtsFile,
  serializeTimestamp,
  signedPayload,
  verifyDocument,
  verifyProofV4,
  type Keyset,
} from "../src/index.js";

function readVector(name: string): never {
  return JSON.parse(readFileSync(`test/vectors/v4/${name}`, "utf8")) as never;
}

const keyset = readVector("keys-v4-test.json") as Keyset;
const NOW = new Date(
  (readVector("verification-context.json") as { now: string }).now,
);
const bundle = readVector("valid-approved-2of2.json") as {
  envelope: Record<string, unknown>;
  members: Record<string, unknown>[];
};

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function pendingAnchor(document: Record<string, unknown>) {
  const leaf = merkleLeafHash(
    signedPayload(document as unknown as Parameters<typeof signedPayload>[0]),
  );
  return {
    batch_id: "apb_test",
    merkle_root: hex(merkleRoot([leaf])),
    leaf_index: 0,
    leaf_count: 1,
    path: [],
  };
}

describe("verifyDocument — membres et envelope-only", () => {
  it("enveloppe seule sans membres : INCONCLUSIVE/MEMBERS_REQUIRED", () => {
    const report = verifyDocument(bundle.envelope, keyset, { now: NOW });
    expect(report.verdict).toBe("INCONCLUSIVE");
    expect(report.errors).toEqual([]);
    expect(report.inconclusive).toContain("MEMBERS_REQUIRED");
    expect(report.input_kind).toBe("v4_envelope");
  });

  it("--envelope-only : INCONCLUSIVE/MEMBERS_NOT_VERIFIED explicite", () => {
    const report = verifyDocument(bundle.envelope, keyset, {
      now: NOW,
      envelopeOnly: true,
    });
    expect(report.verdict).toBe("INCONCLUSIVE");
    expect(report.inconclusive).toContain("MEMBERS_NOT_VERIFIED");
    expect(report.envelope_only).toBe(true);
    expect(report.members.checked).toBe(false);
  });

  it("bundle avec envelope-only ignore les membres", () => {
    const report = verifyDocument(bundle, keyset, {
      now: NOW,
      envelopeOnly: true,
    });
    expect(report.verdict).toBe("INCONCLUSIVE");
    expect(report.inconclusive).toContain("MEMBERS_NOT_VERIFIED");
    expect(report.members.checked).toBe(false);
  });

  it("enveloppe invalide reste INVALID même sans membres", () => {
    const altered = clone(bundle.envelope);
    altered.tenant_id = "tnt_altered";
    const report = verifyDocument(altered, keyset, { now: NOW });
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toContain("ES256_SIG_INVALID");
  });
});

describe("verifyDocument — entrées bundle malformées", () => {
  it("membre null ou enveloppe absente : INVALID, jamais d'exception", () => {
    const malformedMembers = {
      type: "hcs-witness-bundle",
      version: 1,
      envelope: bundle.envelope,
      members: [null, 42],
    };
    expect(() =>
      verifyDocument(malformedMembers, keyset, { now: NOW }),
    ).not.toThrow();
    expect(verifyDocument(malformedMembers, keyset, { now: NOW }).verdict).toBe(
      "INVALID",
    );
    const missingEnvelope = {
      type: "hcs-witness-bundle",
      version: 1,
      members: [],
    };
    expect(() =>
      verifyDocument(missingEnvelope, keyset, { now: NOW }),
    ).not.toThrow();
    expect(verifyDocument(missingEnvelope, keyset, { now: NOW }).verdict).toBe(
      "INVALID",
    );
  });
});

describe("verifyDocument — verdicts d'ancre de niveau supérieur", () => {
  it("ancre absente : neutre sans requireAnchor", () => {
    expect(verifyDocument(bundle, keyset, { now: NOW }).verdict).toBe("VALID");
  });

  it("ancre absente + requireAnchor : INVALID/ANCHOR_REQUIRED", () => {
    const report = verifyDocument(bundle, keyset, {
      now: NOW,
      requireAnchor: true,
    });
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toContain("ANCHOR_REQUIRED");
  });

  it("ancre pending : INCONCLUSIVE/ANCHOR_UNCONFIRMED", () => {
    const env = clone(bundle.envelope);
    env.anchor = pendingAnchor(env);
    const report = verifyDocument({ ...bundle, envelope: env }, keyset, {
      now: NOW,
    });
    expect(report.verdict).toBe("INCONCLUSIVE");
    expect(report.inconclusive).toContain("ANCHOR_UNCONFIRMED");
    expect(report.anchor.status).toBe("pending");
  });

  it("ancre pending + requireAnchor : INVALID/ANCHOR_UNCONFIRMED", () => {
    const env = clone(bundle.envelope);
    env.anchor = pendingAnchor(env);
    const report = verifyDocument({ ...bundle, envelope: env }, keyset, {
      now: NOW,
      requireAnchor: true,
    });
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toContain("ANCHOR_UNCONFIRMED");
  });

  it("ancre avec attestation Bitcoin embarquée : confirmed", () => {
    const env = clone(bundle.envelope);
    const anchor = pendingAnchor(env) as Record<string, unknown>;
    const root = Buffer.from(anchor.merkle_root as string, "hex");
    anchor.ots = Buffer.from(
      serializeOtsFile(
        root,
        serializeTimestamp({
          msg: root,
          attestations: [{ kind: "bitcoin", height: 915000 }],
          ops: [],
        }),
      ),
    ).toString("base64");
    env.anchor = anchor;
    const report = verifyDocument({ ...bundle, envelope: env }, keyset, {
      now: NOW,
    });
    expect(report.verdict).toBe("VALID");
    expect(report.anchor.status).toBe("confirmed");
    expect(report.anchor.bitcoin_block_height).toBe(915000);
  });

  it("ancre incohérente : INVALID/ANCHOR_INVALID", () => {
    const env = clone(bundle.envelope);
    env.anchor = {
      batch_id: "apb_test",
      merkle_root: "0".repeat(64),
      leaf_index: 0,
      leaf_count: 1,
      path: [],
    };
    const report = verifyDocument({ ...bundle, envelope: env }, keyset, {
      now: NOW,
    });
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toContain("ANCHOR_INVALID");
  });
});

describe("verifyDocument — ancres des membres", () => {
  it("ancre membre incohérente : INVALID/MEMBER_ANCHOR_INVALID", () => {
    const mutated = clone(bundle);
    const member = mutated.members[0];
    if (member === undefined) throw new Error("missing member");
    member.anchor = {
      batch_id: "apb_test",
      merkle_root: "0".repeat(64),
      leaf_index: 0,
      leaf_count: 1,
      path: [],
    };
    const report = verifyDocument(mutated, keyset, { now: NOW });
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toContain("MEMBER_ANCHOR_INVALID");
  });

  it("ancre membre pending mais cohérente : neutre", () => {
    const mutated = clone(bundle);
    const member = mutated.members[0];
    if (member === undefined) throw new Error("missing member");
    member.anchor = pendingAnchor(member);
    const report = verifyDocument(mutated, keyset, { now: NOW });
    expect(report.verdict).toBe("VALID");
  });
});

describe("verifyProofV4 — comptage approved de la plateforme", () => {
  it("approved exige approvals >= subject_refs même si le seuil est atteint", () => {
    const altered = clone(bundle.envelope);
    altered.subject_refs = [
      ...(altered.subject_refs as string[]),
      "carol-vector",
    ];
    const report = verifyProofV4(altered, keyset, { now: NOW });
    expect(report.errors).toContain("SCHEMA_INVALID");
  });
});

describe("verifyProofV4 — contrôles externes v1-v3", () => {
  it("expiration à now", () => {
    const report = verifyProofV4(bundle.envelope, keyset, {
      now: new Date("2026-12-01T11:00:01.000Z"),
    });
    expect(report.valid).toBe(false);
    expect(report.errors).toContain("PROOF_EXPIRED");
  });

  it("clés ne couvrant pas issued_at", () => {
    const ks = clone(keyset) as unknown as {
      keys: Record<string, unknown>[];
    };
    for (const key of ks.keys) key.not_before = "2027-01-01T00:00:00.000Z";
    const report = verifyProofV4(bundle.envelope, ks, { now: NOW });
    expect(report.errors).toContain("KEY_NOT_VALID_AT_ISSUANCE");
  });

  it("keyset malformé et épinglage incorrect", () => {
    expect(verifyProofV4(bundle.envelope, { keys: "bad" }).errors).toContain(
      "KEYSET_INVALID",
    );
    expect(
      verifyProofV4(bundle.envelope, keyset, {
        expectedKeysetSha256: "0".repeat(64),
      }).errors,
    ).toContain("KEYSET_PIN_MISMATCH");
  });

  it("expires_at avant issued_at est incohérent", () => {
    const altered = clone(bundle.envelope);
    altered.expires_at = altered.issued_at;
    expect(verifyProofV4(altered, keyset).errors).toContain(
      "TIMESTAMPS_INCOHERENT",
    );
  });
});

describe("verifyDocument — liaison action/contexte/affichage", () => {
  it("mismatch rend INVALID avec le code précis", () => {
    const report = verifyDocument(bundle, keyset, {
      now: NOW,
      binding: {
        action: "autre.action",
        context: {},
        displayText: "autre",
      },
    });
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toContain("ACTION_MISMATCH");
    expect(report.binding.status).toBe("mismatch");
  });
});
