import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  b64urlToBytes,
  bytesToB64url,
  proofFingerprint,
  verifyAnchor,
  verifyDocument,
  verifyProofV4,
  type Proof,
  type ProofV4,
  type UnsignedProofV1,
} from "../src/index.js";
import {
  linkageKeyset,
  linkageSigners,
  makeLinkageBundle,
  type LinkageBundle,
} from "./helpers/v4-linkage.js";
import { signTestProof, signTestProofV4 } from "./helpers/signer.js";

const P256_ORDER =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

function unsignedMember(member: Proof): UnsignedProofV1 {
  const unsigned = { ...(member as unknown as Record<string, unknown>) };
  delete unsigned.sig;
  delete unsigned.anchor;
  return unsigned as unknown as UnsignedProofV1;
}

function resignMember(member: Proof, patch: Partial<UnsignedProofV1>): Proof {
  return signTestProof({ ...unsignedMember(member), ...patch }, linkageSigners);
}

function unsignedEnvelope(envelope: ProofV4) {
  const unsigned = { ...(envelope as unknown as Record<string, unknown>) };
  delete unsigned.sig;
  delete unsigned.anchor;
  return unsigned as Omit<ProofV4, "sig">;
}

function resignEnvelopeWithMembers(
  envelope: ProofV4,
  members: readonly Proof[],
): ProofV4 {
  const unsigned = unsignedEnvelope(envelope);
  return signTestProofV4(
    {
      ...unsigned,
      subject_refs: members.map((member) => member.subject_ref),
      approvals: unsigned.approvals.map((entry, index) => {
        const member = members[index];
        if (member === undefined) return entry;
        return {
          ...entry,
          approval_id: member.approval_id,
          proof_id: member.proof_id,
          sha256: proofFingerprint(member),
        };
      }),
    },
    linkageSigners,
  );
}

function relinkedBundle(
  bundle: LinkageBundle,
  members: readonly Proof[],
): LinkageBundle {
  return {
    ...bundle,
    envelope: resignEnvelopeWithMembers(bundle.envelope, members),
    members: [...members],
  };
}

function documentReport(bundle: LinkageBundle) {
  return verifyDocument(bundle, linkageKeyset);
}

function highSSignature(value: string): string {
  const signature = b64urlToBytes(value);
  if (signature === null || signature.length !== 64) {
    throw new Error("fixture ES256 signature must decode to 64 bytes");
  }
  const s = BigInt(`0x${Buffer.from(signature.subarray(32)).toString("hex")}`);
  const highS = P256_ORDER - s;
  const mutated = Buffer.from(signature);
  Buffer.from(highS.toString(16).padStart(64, "0"), "hex").copy(mutated, 32);
  return bytesToB64url(new Uint8Array(mutated));
}

function keysetWithNotAfter(notAfter: string): unknown {
  return {
    keys: linkageKeyset.keys.map((key) => ({ ...key, not_after: notAfter })),
  };
}

describe("sécurité 2.4.2 — couverture directe des règles", () => {
  it("témoin : reconstruction complète sans modification reste valide", () => {
    const original = makeLinkageBundle();
    const members = original.members.map((member) => resignMember(member, {}));
    const reconstructed = relinkedBundle(original, members);
    const report = documentReport(reconstructed);
    expect(report.verdict).toBe("VALID");
    expect(report.errors).toEqual([]);
  });

  it("membre dont action diffère de l'enveloppe : seule la liaison de décision échoue", () => {
    const original = makeLinkageBundle();
    const members = [...original.members];
    members[0] = resignMember(members[0]!, {
      action: "armoury.firearm.other",
    });
    const bundle = relinkedBundle(original, members);
    const report = documentReport(bundle);
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toEqual(["MEMBER_DECISION_MISMATCH"]);
  });

  it("membre dont context_sha256 diffère : seule la liaison de décision échoue", () => {
    const original = makeLinkageBundle();
    const members = [...original.members];
    members[0] = resignMember(members[0]!, {
      context_sha256: "0".repeat(64),
    });
    const bundle = relinkedBundle(original, members);
    const report = documentReport(bundle);
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toEqual(["MEMBER_DECISION_MISMATCH"]);
  });

  it("deux sujets distincts avec le même credential_id_sha256 : seul le doublon d'approbateur échoue", () => {
    const original = makeLinkageBundle();
    const members = [...original.members];
    members[1] = resignMember(members[1]!, {
      human_factor: {
        ...members[1]!.human_factor,
        credential_id_sha256: members[0]!.human_factor.credential_id_sha256,
      },
    });
    const bundle = relinkedBundle(original, members);
    const report = documentReport(bundle);
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toEqual(["MEMBER_DUPLICATE_APPROVER"]);
  });

  it("enveloppe v4 signée avec (r, n - s) : seul ES256_HIGH_S échoue", () => {
    const envelope = makeLinkageBundle().envelope;
    const mutated: ProofV4 = {
      ...envelope,
      sig: {
        ...envelope.sig,
        es256: {
          ...envelope.sig.es256,
          value: highSSignature(envelope.sig.es256.value),
        },
      },
    };
    const result = verifyProofV4(mutated, linkageKeyset);
    expect(result.valid).toBe(false);
    expect(result.errors).toEqual(["ES256_HIGH_S"]);
  });

  it("not_after une seconde avant issued_at est refusé, not_after égal est accepté", () => {
    const envelope = makeLinkageBundle().envelope;
    const beforeIssuance = verifyProofV4(
      envelope,
      keysetWithNotAfter("2026-12-01T10:04:59.000Z"),
    );
    expect(beforeIssuance.valid).toBe(false);
    expect(beforeIssuance.errors).toEqual(["KEY_NOT_VALID_AT_ISSUANCE"]);

    const atIssuance = verifyProofV4(
      envelope,
      keysetWithNotAfter("2026-12-01T10:05:00.000Z"),
    );
    expect(atIssuance.valid).toBe(true);
    expect(atIssuance.errors).toEqual([]);
  });

  it("un bit inversé dans la racine du fichier OTS invalide seulement la correspondance OTS", () => {
    const proof = JSON.parse(
      readFileSync("test/vectors/proof-v2-anchored.json", "utf8"),
    ) as Proof;
    const anchor = proof.anchor;
    if (anchor?.ots === undefined) throw new Error("anchored fixture expected");
    const decoded = Buffer.from(anchor.ots, "base64");
    expect(decoded.toString("base64")).toBe(anchor.ots);
    const root = Buffer.from(anchor.merkle_root, "hex");
    const rootOffset = decoded.indexOf(root);
    expect(rootOffset).toBeGreaterThanOrEqual(0);
    decoded[rootOffset] = (decoded[rootOffset]! ^ 1) & 0xff;
    const mutated: Proof = {
      ...proof,
      anchor: { ...anchor, ots: decoded.toString("base64") },
    };
    const result = verifyAnchor(mutated);
    expect(result.status).toBe("invalid");
    expect(result.otsMatchesRoot).toBe(false);
    expect(result.inclusion).toBe(true);
  });
});
