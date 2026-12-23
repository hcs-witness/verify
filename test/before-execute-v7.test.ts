/* Bout en bout verifyBeforeExecute : une même preuve en v5 et en v7
 *  donne ALLOW — la liaison action/contexte/affichage accepte les deux
 *  versions (2.6.2 : checkActionBinding accepte v7). */
import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  canonicalBytes,
  keysetSha256,
  verifyBeforeExecute,
  type ReplayGuard,
  type VerifyBeforeExecuteExpect,
} from "../src/index.js";
import {
  makeBrowserGuardPresence,
  makeEmitter,
} from "./helpers/browserguard.js";
import { makeSignersV2, signV2, unsignedV5 } from "./helpers/signer-v2.js";
import type {
  PinnedPresenceKey,
  UnsignedProofV5,
  UnsignedProofV7,
} from "../src/index.js";

const signers = makeSignersV2("before-execute-v7");
const keyset = signers.keyset({ not_before: "2020-01-01T00:00:00Z" });
const emitter = makeEmitter("before-execute-v7-emitter");

const ACTION = "treasury.payment.release";
const CONTEXT = { amount: "25000", currency: "USDC" };
const DISPLAY = "Payer 25 000 USDC à une nouvelle adresse";
const NOW = new Date("2026-12-20T10:05:00Z");

const base = unsignedV5(1, {
  action: ACTION,
  context_sha256: createHash("sha256")
    .update(canonicalBytes(CONTEXT))
    .digest("hex"),
  display_sha256: createHash("sha256")
    .update(new TextEncoder().encode(DISPLAY.normalize("NFC")))
    .digest("hex"),
  issued_at: "2026-12-20T10:00:00Z",
  expires_at: "2026-12-20T10:15:00Z",
});

class MemoryReplayGuard implements ReplayGuard {
  private readonly seen = new Set<string>();
  consumeOnce(keys: readonly string[]): Promise<boolean> {
    if (keys.some((key) => this.seen.has(key))) return Promise.resolve(false);
    for (const key of keys) this.seen.add(key);
    return Promise.resolve(true);
  }
}

const expectation: VerifyBeforeExecuteExpect = {
  tenantId: base.tenant_id,
  action: ACTION,
  context: CONTEXT,
  displayText: DISPLAY,
  requiredApprovals: 1,
  maxAgeSeconds: 3600,
};

async function execute(
  document: unknown,
  extra: {
    expectedAudiences?: readonly string[];
    allowSelfDeclaredPresenceKey?: boolean;
    additionalPresenceKeys?: readonly PinnedPresenceKey[];
    requirePresenceAttestation?: boolean;
  } = {},
) {
  return verifyBeforeExecute(document, expectation, {
    keyset,
    expectedKeysetSha256: keysetSha256(keyset),
    replay: new MemoryReplayGuard(),
    now: NOW,
    ...extra,
  });
}

describe("verifyBeforeExecute — v5 et v7", () => {
  it("la même preuve en v5 donne ALLOW", async () => {
    const unsigned: UnsignedProofV5 = { ...base, v: 5 };
    const result = await execute(signV2(unsigned, signers));
    expect(result.allow).toBe(true);
  });

  it("la même preuve en v7 donne ALLOW", async () => {
    const unsigned: UnsignedProofV7 = { ...base, v: 7 };
    const result = await execute(signV2(unsigned, signers));
    expect(result.allow).toBe(true);
  });

  it("la même preuve en v7 avec attestation donne ALLOW avec l'option clé auto-déclarée", async () => {
    /* La clé d'émission de test n'est pas dans la liste épinglée :
     *  l'acceptation exige l'option explicite (2.6.2). */
    const unsigned: UnsignedProofV7 = {
      ...base,
      v: 7,
      browserguard_presence: makeBrowserGuardPresence(emitter),
    };
    const result = await execute(signV2(unsigned, signers), {
      allowSelfDeclaredPresenceKey: true,
    });
    expect(result.allow).toBe(true);
  });

  it("une action différente donne ACTION_MISMATCH dans les deux versions", async () => {
    for (const v of [5, 7] as const) {
      const unsigned = { ...base, v } as UnsignedProofV5;
      const result = await verifyBeforeExecute(
        signV2(unsigned, signers),
        { ...expectation, action: "treasury.payment.cancel" },
        {
          keyset,
          expectedKeysetSha256: keysetSha256(keyset),
          replay: new MemoryReplayGuard(),
          now: NOW,
        },
      );
      expect(result.allow).toBe(false);
      if (!result.allow) {
        expect(result.codes).toContain("ACTION_MISMATCH");
      }
    }
  });
});

describe("verifyBeforeExecute : clé d'attestation auto-déclarée", () => {
  function proofWithAttestation(
    payloadOverrides: Record<string, unknown> = {},
  ) {
    const unsigned: UnsignedProofV7 = {
      ...base,
      v: 7,
      browserguard_presence: makeBrowserGuardPresence(
        emitter,
        payloadOverrides,
      ),
    };
    return signV2(unsigned, signers);
  }

  it("refus par défaut avec le code BROWSERGUARD_SELF_DECLARED_KEY", async () => {
    const result = await execute(proofWithAttestation());
    expect(result.allow).toBe(false);
    if (!result.allow) {
      expect(result.codes).toContain("BROWSERGUARD_SELF_DECLARED_KEY");
      /* L'avertissement reste porté par le rapport, même au refus. */
      expect(result.report.warnings).toContain(
        "BROWSERGUARD_SELF_DECLARED_KEY",
      );
    }
  });

  it("ALLOW avec allowSelfDeclaredPresenceKey: true", async () => {
    const result = await execute(proofWithAttestation(), {
      allowSelfDeclaredPresenceKey: true,
    });
    expect(result.allow).toBe(true);
  });

  it("une preuve v5 ou v7 sans attestation n'est pas concernée", async () => {
    for (const v of [5, 7] as const) {
      const unsigned = { ...base, v } as UnsignedProofV5;
      const result = await execute(signV2(unsigned, signers));
      expect(result.allow).toBe(true);
    }
  });
});

describe("verifyBeforeExecute : audiences attendues (instance non publique)", () => {
  const RECETTE = "https://witness-recette.example";

  function proofForAudience(aud: string) {
    const unsigned: UnsignedProofV7 = {
      ...base,
      v: 7,
      browserguard_presence: makeBrowserGuardPresence(emitter, { aud }),
    };
    return signV2(unsigned, signers);
  }

  it("une attestation d'une autre audience est refusée sans l'option", async () => {
    const result = await execute(proofForAudience(RECETTE), {
      allowSelfDeclaredPresenceKey: true,
    });
    expect(result.allow).toBe(false);
    if (!result.allow) {
      expect(result.report.errors).toContain(
        "BROWSERGUARD_ATTESTATION_INVALID",
      );
    }
  });

  it("la même attestation donne ALLOW avec expectedAudiences", async () => {
    const result = await execute(proofForAudience(RECETTE), {
      expectedAudiences: [RECETTE],
      allowSelfDeclaredPresenceKey: true,
    });
    expect(result.allow).toBe(true);
  });

  it("l'audience de production reste acceptée sans l'option", async () => {
    const result = await execute(
      proofForAudience("https://witness.hcs-u7.com"),
      {
        allowSelfDeclaredPresenceKey: true,
      },
    );
    expect(result.allow).toBe(true);
  });
});

describe("verifyBeforeExecute : warnings dans le résultat ALLOW", () => {
  function proofWithAttestation() {
    const unsigned: UnsignedProofV7 = {
      ...base,
      v: 7,
      browserguard_presence: makeBrowserGuardPresence(emitter),
    };
    return signV2(unsigned, signers);
  }

  it("ALLOW avec clé auto-déclarée acceptée : le warning est dans le résultat", async () => {
    const result = await execute(proofWithAttestation(), {
      allowSelfDeclaredPresenceKey: true,
    });
    expect(result.allow).toBe(true);
    if (result.allow) {
      expect(result.warnings).toContain("BROWSERGUARD_SELF_DECLARED_KEY");
    }
  });

  it("ALLOW d'une preuve sans attestation : warnings vides", async () => {
    const unsigned: UnsignedProofV5 = { ...base, v: 5 };
    const result = await execute(signV2(unsigned, signers));
    expect(result.allow).toBe(true);
    if (result.allow) {
      expect(result.warnings).toEqual([]);
    }
  });
});

describe("verifyBeforeExecute : validation de expectedAudiences", () => {
  it("une chaîne seule est refusée : TypeError", async () => {
    const unsigned: UnsignedProofV5 = { ...base, v: 5 };
    await expect(
      verifyBeforeExecute(signV2(unsigned, signers), expectation, {
        keyset,
        expectedKeysetSha256: keysetSha256(keyset),
        replay: new MemoryReplayGuard(),
        now: NOW,
        expectedAudiences:
          "https://witness.hcs-u7.com" as unknown as readonly string[],
      }),
    ).rejects.toThrow(TypeError);
  });
});

describe("verifyBeforeExecute : additionalPresenceKeys", () => {
  const extraEntry: PinnedPresenceKey = {
    kid: emitter.jwk.kid,
    jwk: emitter.jwk,
    iss: "https://api.hcs-u7.com/hv",
  };

  it("ALLOW avec la clé fournie en option, sans allowSelfDeclaredPresenceKey", async () => {
    const unsigned: UnsignedProofV7 = {
      ...base,
      v: 7,
      browserguard_presence: makeBrowserGuardPresence(emitter),
    };
    const result = await execute(signV2(unsigned, signers), {
      additionalPresenceKeys: [extraEntry],
    });
    expect(result.allow).toBe(true);
  });

  it("une entrée incohérente est refusée : TypeError", async () => {
    const unsigned: UnsignedProofV5 = { ...base, v: 5 };
    await expect(
      verifyBeforeExecute(signV2(unsigned, signers), expectation, {
        keyset,
        expectedKeysetSha256: keysetSha256(keyset),
        replay: new MemoryReplayGuard(),
        now: NOW,
        additionalPresenceKeys: [{ ...extraEntry, kid: "0".repeat(43) }],
      }),
    ).rejects.toThrow(TypeError);
  });
});

describe("verifyBeforeExecute : requirePresenceAttestation", () => {
  it("v7 sans bloc : refus avec le code dédié, ALLOW sans l'option", async () => {
    const unsigned: UnsignedProofV7 = { ...base, v: 7 };
    const proof = signV2(unsigned, signers);
    const refused = await execute(proof, { requirePresenceAttestation: true });
    expect(refused.allow).toBe(false);
    if (!refused.allow) {
      expect(refused.report.errors).toContain(
        "BROWSERGUARD_ATTESTATION_REQUIRED",
      );
    }
    const allowed = await execute(proof);
    expect(allowed.allow).toBe(true);
  });

  it("v7 avec bloc valide : ALLOW avec l'option", async () => {
    const unsigned: UnsignedProofV7 = {
      ...base,
      v: 7,
      browserguard_presence: makeBrowserGuardPresence(emitter),
    };
    const result = await execute(signV2(unsigned, signers), {
      requirePresenceAttestation: true,
      allowSelfDeclaredPresenceKey: true,
    });
    expect(result.allow).toBe(true);
  });

  it("v5 : refus avec l'option", async () => {
    const unsigned: UnsignedProofV5 = { ...base, v: 5 };
    const result = await execute(signV2(unsigned, signers), {
      requirePresenceAttestation: true,
    });
    expect(result.allow).toBe(false);
    if (!result.allow) {
      expect(result.report.errors).toContain(
        "BROWSERGUARD_ATTESTATION_REQUIRED",
      );
    }
  });

  it("autre chose qu'un booléen : TypeError", async () => {
    const unsigned: UnsignedProofV5 = { ...base, v: 5 };
    await expect(
      verifyBeforeExecute(signV2(unsigned, signers), expectation, {
        keyset,
        expectedKeysetSha256: keysetSha256(keyset),
        replay: new MemoryReplayGuard(),
        now: NOW,
        requirePresenceAttestation: "true" as unknown as boolean,
      }),
    ).rejects.toThrow(TypeError);
  });
});
