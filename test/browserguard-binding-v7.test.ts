/* Contrôles 2.6.2 du bloc browserguard_presence : iss épinglé, aud,
 *  nonce par empreinte, kid = empreinte RFC 7638, liste épinglée et
 *  avertissement « clé auto-déclarée ». Chaque cas reproduit un
 *  scénario du second regard de l'étape 5. */
import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  assertPinnedPresenceKey,
  browserguardPresenceWarnings,
  pinnedPresenceKeyFor,
  PINNED_PRESENCE_KEYS,
  rfc7638Thumbprint,
  verifyBundleMembers,
  verifyDocument,
  verifyProofV7,
  WITNESS_AUDIENCE_PRODUCTION,
  BROWSERGUARD_SELF_DECLARED_KEY_WARNING,
  type BrowserGuardPresence,
  type PinnedPresenceKey,
} from "../src/index.js";
import {
  DEFAULT_NONCE_SALT,
  emitterClaims,
  makeBrowserGuardPresence,
  makeEmitter,
  proofClaims,
} from "./helpers/browserguard.js";
import {
  bundleV6,
  makeSignersV2,
  signV2,
  unsignedV5,
} from "./helpers/signer-v2.js";
import type { UnsignedProofV7 } from "../src/index.js";

const signers = makeSignersV2("binding-v7-suite");
const keyset = signers.keyset();
const emitter = makeEmitter("binding-v7-emitter");
const now = { now: new Date("2026-12-20T10:05:00Z") };

function proofWith(bg: BrowserGuardPresence) {
  const unsigned: UnsignedProofV7 = {
    ...unsignedV5(1),
    v: 7,
    browserguard_presence: bg,
  };
  return signV2(unsigned, signers);
}

function verifyWith(bg: BrowserGuardPresence, audiences?: readonly string[]) {
  return verifyProofV7(proofWith(bg), keyset, {
    ...now,
    ...(audiences === undefined ? {} : { expectedAudiences: audiences }),
  });
}

function bgWithPayload(
  overrides: Record<string, unknown>,
  emitterOverride = emitter,
): BrowserGuardPresence {
  const payload = emitterClaims(overrides);
  return {
    token: emitterOverride.signToken(payload),
    jwk: emitterOverride.jwk,
    claims: proofClaims(payload) as BrowserGuardPresence["claims"],
    consumed_at: "2026-06-21T00:02:30Z",
    nonce_salt: DEFAULT_NONCE_SALT,
  };
}

const reasons = (bg: BrowserGuardPresence, audiences?: readonly string[]) =>
  verifyWith(bg, audiences).reasons ?? [];

describe("émetteur (iss)", () => {
  it("bon iss avec clé auto-déclarée : aucun motif iss", () => {
    expect(
      reasons(makeBrowserGuardPresence(emitter)).some((r) => r.includes("iss")),
    ).toBe(false);
  });

  it("mauvais iss avec clé auto-déclarée : rejeté", () => {
    const r = verifyWith(bgWithPayload({ iss: "https://evil.example" }));
    expect(r.valid).toBe(false);
    expect(r.errors).toContain("BROWSERGUARD_ATTESTATION_INVALID");
    expect(r.reasons?.some((x) => x.includes("iss"))).toBe(true);
  });

  it("mauvais iss avec clé épinglée : rejeté", () => {
    /* La clé figée est la clé de production (publique) — le jeton est
     *  signé par une autre clé, peu importe : le motif iss doit être
     *  présent parmi les autres. */
    const pinned = PINNED_PRESENCE_KEYS[0];
    expect(pinned).toBeDefined();
    const payload = emitterClaims({ iss: "https://evil.example" });
    const bg: BrowserGuardPresence = {
      token: emitter.signToken(payload),
      jwk: { ...pinned!.jwk },
      claims: proofClaims(payload) as BrowserGuardPresence["claims"],
      consumed_at: "2026-06-21T00:02:30Z",
      nonce_salt: DEFAULT_NONCE_SALT,
    };
    expect(reasons(bg).some((r) => r.includes("iss"))).toBe(true);
  });

  it("bon iss avec clé épinglée : aucun motif iss", () => {
    const pinned = PINNED_PRESENCE_KEYS[0]!;
    const payload = emitterClaims();
    const bg: BrowserGuardPresence = {
      token: emitter.signToken(payload),
      jwk: { ...pinned.jwk },
      claims: proofClaims(payload) as BrowserGuardPresence["claims"],
      consumed_at: "2026-06-21T00:02:30Z",
      nonce_salt: DEFAULT_NONCE_SALT,
    };
    expect(reasons(bg).some((r) => r.includes("iss"))).toBe(false);
  });
});

describe("audience (aud)", () => {
  it("aud différent de l'audience de production : rejeté par défaut", () => {
    const r = verifyWith(
      bgWithPayload({ aud: "https://witness-recette.example" }),
    );
    expect(r.valid).toBe(false);
    expect(r.reasons?.some((x) => x.includes("aud"))).toBe(true);
  });

  it("aud correct par option expectedAudiences : accepté", () => {
    const r = verifyWith(
      bgWithPayload({ aud: "https://witness-recette.example" }),
      ["https://witness-recette.example"],
    );
    expect(r.valid).toBe(true);
    expect(r.errors).toEqual([]);
  });

  it("aud de production accepté sans option", () => {
    expect(
      reasons(makeBrowserGuardPresence(emitter)).some((r) => r.includes("aud")),
    ).toBe(false);
    expect(WITNESS_AUDIENCE_PRODUCTION).toBe("https://witness.hcs-u7.com");
  });

  it("aud absent du jeton : rejeté", () => {
    const full = emitterClaims();
    const withoutAud = { ...full };
    delete withoutAud.aud;
    const bg: BrowserGuardPresence = {
      token: emitter.signToken(withoutAud),
      jwk: emitter.jwk,
      claims: proofClaims(full) as BrowserGuardPresence["claims"],
      consumed_at: "2026-06-21T00:02:30Z",
      nonce_salt: DEFAULT_NONCE_SALT,
    };
    expect(reasons(bg).some((r) => r.includes("aud"))).toBe(true);
  });
});

describe("nonce du jeton", () => {
  it("un nonce arbitraire, sans rapport avec la liaison : rejeté", () => {
    const r = verifyWith(bgWithPayload({ nonce: "A".repeat(43) }));
    expect(r.valid).toBe(false);
    expect(r.errors).toContain("BROWSERGUARD_ATTESTATION_INVALID");
    expect(r.reasons?.some((x) => x.includes("nonce"))).toBe(true);
  });

  it("la liaison exacte : aucun motif nonce", () => {
    expect(
      reasons(makeBrowserGuardPresence(emitter)).some((r) =>
        r.includes("nonce"),
      ),
    ).toBe(false);
  });
});

describe("kid et empreinte RFC 7638", () => {
  it("le kid de la clé de production épinglée est son empreinte RFC 7638", () => {
    const pinned = PINNED_PRESENCE_KEYS[0]!;
    expect(rfc7638Thumbprint(pinned.jwk)).toBe(pinned.kid);
    expect(pinnedPresenceKeyFor(pinned.jwk)).toBeDefined();
  });

  it("kid différent de l'empreinte RFC 7638 : rejeté", () => {
    const bg = makeBrowserGuardPresence(emitter);
    const altered: BrowserGuardPresence = {
      ...bg,
      jwk: { ...bg.jwk, kid: `x${bg.jwk.kid.slice(1)}` },
    };
    const r = verifyWith(altered);
    expect(r.valid).toBe(false);
    expect(r.reasons?.some((x) => x.includes("RFC 7638"))).toBe(true);
  });
});

describe("liste épinglée et avertissement", () => {
  it("clé auto-déclarée : avertissement même quand tout vérifie — jamais VALID silencieux", () => {
    const r = verifyWith(makeBrowserGuardPresence(emitter));
    expect(r.valid).toBe(true);
    expect(r.warnings).toContain(BROWSERGUARD_SELF_DECLARED_KEY_WARNING);
  });

  it("clé épinglée : aucun avertissement", () => {
    const pinned = PINNED_PRESENCE_KEYS[0]!;
    expect(browserguardPresenceWarnings).toBeDefined();
    const bg = makeBrowserGuardPresence(emitter);
    const withPinnedJwk: BrowserGuardPresence = {
      ...bg,
      jwk: { ...pinned.jwk },
    };
    expect(browserguardPresenceWarnings(withPinnedJwk)).toEqual([]);
  });

  it("correspondance sur la clé entière : même kid, x différent — auto-déclarée", () => {
    const pinned = PINNED_PRESENCE_KEYS[0]!;
    const almostPinned = { ...pinned.jwk, x: `A${pinned.jwk.x.slice(1)}` };
    expect(pinnedPresenceKeyFor(almostPinned)).toBeUndefined();
  });
});

describe("sub pi1_", () => {
  it("un sub pc1_ est rejeté par le schéma — plus jamais émis", () => {
    const bg = bgWithPayload({ sub: `pc1_${"a".repeat(43)}` });
    const unsigned: UnsignedProofV7 = {
      ...unsignedV5(1),
      v: 7,
      browserguard_presence: bg,
    };
    const proof = signV2(unsigned, signers);
    const r = verifyProofV7(proof, keyset, now);
    expect(r.valid).toBe(false);
    expect(r.errors).toContain("SCHEMA_INVALID");
  });

  it("un sub pi1_ de forme exacte est accepté", () => {
    const r = verifyWith(makeBrowserGuardPresence(emitter));
    expect(r.valid).toBe(true);
  });
});

describe("garde de la liste épinglée au chargement (assertPinnedPresenceKey)", () => {
  it("chaque entrée actuelle de la liste passe le garde", () => {
    for (const entry of PINNED_PRESENCE_KEYS) {
      expect(() => {
        assertPinnedPresenceKey(entry);
      }).not.toThrow();
    }
  });

  it("une entrée littérale dont le kid n'est pas l'empreinte est refusée", () => {
    const pinned = PINNED_PRESENCE_KEYS[0]!;
    const incoherent = {
      ...pinned,
      kid: `x${pinned.kid.slice(1)}`,
      jwk: { ...pinned.jwk, kid: `x${pinned.jwk.kid.slice(1)}` },
    };
    expect(() => {
      assertPinnedPresenceKey(incoherent);
    }).toThrow(/RFC 7638/);
  });

  it("une entrée dont le kid diffère de celui de sa JWK est refusée", () => {
    const pinned = PINNED_PRESENCE_KEYS[0]!;
    const incoherent = { ...pinned, kid: `x${pinned.kid.slice(1)}` };
    expect(() => {
      assertPinnedPresenceKey(incoherent);
    }).toThrow(/kid différent/);
  });

  it("une entrée sans émetteur est refusée", () => {
    const pinned = PINNED_PRESENCE_KEYS[0]!;
    const incoherent = { ...pinned, iss: "" };
    expect(() => {
      assertPinnedPresenceKey(incoherent);
    }).toThrow(/iss absent/);
  });
});

describe("verifyBundleMembers : propagation des avertissements", () => {
  it("un membre v7 sous clé auto-déclarée porte le warning dans le résultat", () => {
    const member: UnsignedProofV7 = {
      ...unsignedV5(1),
      v: 7,
      browserguard_presence: makeBrowserGuardPresence(emitter),
    };
    const bundle = bundleV6(signers, {}, [signV2(member, signers)]);
    const result = verifyBundleMembers(
      bundle.envelope,
      bundle.members,
      keyset,
      now,
    );
    expect(result.warnings).toContain(BROWSERGUARD_SELF_DECLARED_KEY_WARNING);
  });

  it("un membre v5 sans attestation ne porte aucun warning", () => {
    const bundle = bundleV6(signers);
    const result = verifyBundleMembers(
      bundle.envelope,
      bundle.members,
      keyset,
      now,
    );
    expect(result.warnings).toBeUndefined();
  });
});

describe("liaison du nonce à l'approbation (nonce_salt)", () => {
  /* Vecteur fixe calculé en Python indépendant (contrat N5, révisé) :
   *  approval_id = apr_00000000000000000000000001
   *  sel         = t_PcJ-AQnAMWv7AITHjMTomxSR0AiXXBFAMyF7mmWAM
   *  JCS         = ["hcs-witness-nonce-v1","apr_00000000000000000000000001","t_PcJ-AQnAMWv7AITHjMTomxSR0AiXXBFAMyF7mmWAM"]
   *  nonce       = base64url(SHA-256(JCS)) sans padding. */
  const EXPECTED_NONCE = "-gy8YfKVZ_xKsPehiaI07im8hDGr0syLxIfeXLYJxVc";

  it("le nonce du jeton par défaut est exactement le vecteur fixe", () => {
    const bg = makeBrowserGuardPresence(emitter);
    const payload = JSON.parse(
      Buffer.from(bg.token.split(".")[1] as string, "base64url").toString(),
    ) as { nonce: string };
    expect(payload.nonce).toBe(EXPECTED_NONCE);
    expect(bg.nonce_salt).toBe("t_PcJ-AQnAMWv7AITHjMTomxSR0AiXXBFAMyF7mmWAM");
  });

  it("la preuve liée à cette approbation vérifie", () => {
    const r = verifyWith(makeBrowserGuardPresence(emitter));
    expect(r.valid).toBe(true);
  });

  it("le même jeton inscrit dans une autre approbation est refusé", () => {
    /* Le bloc est lié à apr_...01 mais la preuve porte apr_...02 :
     *  le nonce recomposé avec l'approval_id signé ne peut pas
     *  correspondre. */
    const bg = makeBrowserGuardPresence(emitter);
    const unsigned: UnsignedProofV7 = {
      ...unsignedV5(2),
      v: 7,
      browserguard_presence: bg,
    };
    const r = verifyProofV7(signV2(unsigned, signers), keyset, now);
    expect(r.valid).toBe(false);
    expect(r.errors).toContain("BROWSERGUARD_ATTESTATION_INVALID");
    expect(r.reasons?.some((x) => x.includes("nonce"))).toBe(true);
  });

  it("un sel modifié est refusé", () => {
    const bg = makeBrowserGuardPresence(emitter);
    const altered: BrowserGuardPresence = {
      ...bg,
      nonce_salt: `A${bg.nonce_salt.slice(1)}`,
    };
    const r = verifyWith(altered);
    expect(r.valid).toBe(false);
    expect(r.errors).toContain("BROWSERGUARD_ATTESTATION_INVALID");
    expect(r.reasons?.some((x) => x.includes("nonce"))).toBe(true);
  });

  it("un sel non canonique est refusé au schéma", () => {
    /* Dernier caractère avec des bits de remplissage non nuls. */
    const bg = makeBrowserGuardPresence(emitter);
    const altered: BrowserGuardPresence = {
      ...bg,
      nonce_salt: `${bg.nonce_salt.slice(0, 42)}B`,
    };
    const unsigned: UnsignedProofV7 = {
      ...unsignedV5(1),
      v: 7,
      browserguard_presence: altered,
    };
    const r = verifyProofV7(signV2(unsigned, signers), keyset, now);
    expect(r.valid).toBe(false);
    expect(r.errors).toContain("SCHEMA_INVALID");
  });

  it("un sel de mauvaise longueur est refusé au schéma", () => {
    const bg = makeBrowserGuardPresence(emitter);
    const altered: BrowserGuardPresence = {
      ...bg,
      nonce_salt: bg.nonce_salt.slice(0, 42),
    };
    const unsigned: UnsignedProofV7 = {
      ...unsignedV5(1),
      v: 7,
      browserguard_presence: altered,
    };
    const r = verifyProofV7(signV2(unsigned, signers), keyset, now);
    expect(r.valid).toBe(false);
    expect(r.errors).toContain("SCHEMA_INVALID");
  });
});

describe("validation de expectedAudiences", () => {
  const asOption = (v: unknown) => v as readonly string[];

  it("une chaîne seule est refusée : TypeError", () => {
    /* Le piège : "https://witness.hcs-u7.com".includes("https") est vrai
     *  traiter la chaîne comme une liste ouvrirait la porte à n'importe
     *  quel aud préfixe. */
    const bg = bgWithPayload({ aud: "https" });
    expect(() =>
      verifyProofV7(proofWith(bg), keyset, {
        ...now,
        expectedAudiences: asOption("https://witness.hcs-u7.com"),
      }),
    ).toThrow(TypeError);
  });

  it("un tableau vide est refusé", () => {
    expect(() =>
      verifyProofV7(proofWith(makeBrowserGuardPresence(emitter)), keyset, {
        ...now,
        expectedAudiences: [],
      }),
    ).toThrow(TypeError);
  });

  it("une chaîne vide dans le tableau est refusée", () => {
    expect(() =>
      verifyProofV7(proofWith(makeBrowserGuardPresence(emitter)), keyset, {
        ...now,
        expectedAudiences: [""],
      }),
    ).toThrow(TypeError);
  });

  it("un élément qui n'est pas une chaîne est refusé", () => {
    expect(() =>
      verifyProofV7(proofWith(makeBrowserGuardPresence(emitter)), keyset, {
        ...now,
        expectedAudiences: asOption([42]),
      }),
    ).toThrow(TypeError);
  });

  it("verifyDocument rejette de la même façon", () => {
    expect(() =>
      verifyDocument(proofWith(makeBrowserGuardPresence(emitter)), keyset, {
        ...now,
        expectedAudiences: asOption("https://witness.hcs-u7.com"),
      }),
    ).toThrow(TypeError);
  });

  it("un tableau d'une chaîne non vide est accepté", () => {
    const r = verifyProofV7(
      proofWith(makeBrowserGuardPresence(emitter)),
      keyset,
      { ...now, expectedAudiences: [WITNESS_AUDIENCE_PRODUCTION] },
    );
    expect(r.valid).toBe(true);
  });
});

describe("gel de la liste épinglée", () => {
  it("la liste, chaque entrée et chaque JWK sont gelées", () => {
    expect(Object.isFrozen(PINNED_PRESENCE_KEYS)).toBe(true);
    for (const entry of PINNED_PRESENCE_KEYS) {
      expect(Object.isFrozen(entry)).toBe(true);
      expect(Object.isFrozen(entry.jwk)).toBe(true);
    }
  });

  it("toute mutation de la liste est refusée", () => {
    /* Non destructif même avant la correction : tout ce qui a été
     *  muté avec succès est restauré dans le finally. */
    const arr = PINNED_PRESENCE_KEYS as unknown as unknown[];
    const len = arr.length;
    try {
      expect(() => arr.push({})).toThrow(TypeError);
    } finally {
      while (arr.length > len) arr.pop();
    }
    const entry = PINNED_PRESENCE_KEYS[0] as unknown as Record<string, unknown>;
    const kid = entry.kid;
    try {
      expect(() => {
        entry.kid = "mutation";
      }).toThrow(TypeError);
    } finally {
      if (entry.kid === "mutation") entry.kid = kid;
    }
  });
});

describe("additionalPresenceKeys", () => {
  /* L'émetteur de test dérive son kid en empreinte RFC 7638 : son
   *  entrée passe les mêmes gardes qu'une entrée épinglée. */
  const extraEntry: PinnedPresenceKey = {
    kid: emitter.jwk.kid,
    jwk: emitter.jwk,
    iss: "https://api.hcs-u7.com/hv",
  };

  it("une clé fournie par l'option vérifie sans avertissement", () => {
    const r = verifyProofV7(
      proofWith(makeBrowserGuardPresence(emitter)),
      keyset,
      { ...now, additionalPresenceKeys: [extraEntry] },
    );
    expect(r.valid).toBe(true);
    expect(r.warnings ?? []).not.toContain(
      BROWSERGUARD_SELF_DECLARED_KEY_WARNING,
    );
  });

  it("la même preuve sans l'option porte l'avertissement", () => {
    const r = verifyProofV7(
      proofWith(makeBrowserGuardPresence(emitter)),
      keyset,
      now,
    );
    expect(r.warnings).toContain(BROWSERGUARD_SELF_DECLARED_KEY_WARNING);
  });

  it("l'iss de l'entrée additionnelle est exigé, pas celui de production", () => {
    /* Une entrée additionnelle d'un émetteur de recette : le jeton
     *  portant l'iss de production ne vérifie plus contre elle. */
    const recetteEntry: PinnedPresenceKey = {
      ...extraEntry,
      iss: "https://recette.example/hv",
    };
    const r = verifyProofV7(
      proofWith(makeBrowserGuardPresence(emitter)),
      keyset,
      { ...now, additionalPresenceKeys: [recetteEntry] },
    );
    expect(r.valid).toBe(false);
    expect(r.reasons?.some((x) => x.includes("iss"))).toBe(true);
  });

  it("une entrée dont le kid n'est pas l'empreinte est refusée au chargement de l'option", () => {
    expect(() =>
      verifyProofV7(proofWith(makeBrowserGuardPresence(emitter)), keyset, {
        ...now,
        additionalPresenceKeys: [{ ...extraEntry, kid: "0".repeat(43) }],
      }),
    ).toThrow(TypeError);
  });

  it("une entrée sans émetteur est refusée", () => {
    expect(() =>
      verifyProofV7(proofWith(makeBrowserGuardPresence(emitter)), keyset, {
        ...now,
        additionalPresenceKeys: [{ ...extraEntry, iss: "" }],
      }),
    ).toThrow(TypeError);
  });

  it("une entrée informe est refusée", () => {
    for (const bad of [
      null,
      "chaine",
      { kid: 1 },
      { ...extraEntry, jwk: {} },
    ]) {
      expect(() =>
        verifyProofV7(proofWith(makeBrowserGuardPresence(emitter)), keyset, {
          ...now,
          additionalPresenceKeys: [bad as unknown as PinnedPresenceKey],
        }),
      ).toThrow(TypeError);
    }
  });

  it("browserguardPresenceWarnings tient compte des clés additionnelles", () => {
    const bg = makeBrowserGuardPresence(emitter);
    expect(browserguardPresenceWarnings(bg)).toContain(
      BROWSERGUARD_SELF_DECLARED_KEY_WARNING,
    );
    expect(browserguardPresenceWarnings(bg, [extraEntry])).toEqual([]);
  });
});

describe("enveloppe v6 : transmissions aux membres", () => {
  it("membre v7 sous clé inconnue : l'avertissement remonte dans le rapport du document", () => {
    const m5 = signV2(unsignedV5(2), signers);
    const member: UnsignedProofV7 = {
      ...unsignedV5(1),
      v: 7,
      browserguard_presence: makeBrowserGuardPresence(emitter),
    };
    const bundle = bundleV6(signers, {}, [m5, signV2(member, signers)]);
    const report = verifyDocument(bundle, keyset, now);
    expect(report.errors).toEqual([]);
    expect(report.warnings).toContain(BROWSERGUARD_SELF_DECLARED_KEY_WARNING);
  });

  it("membre v7 sous clé fournie via additionalPresenceKeys : vérifié sans erreur ni avertissement", () => {
    /* La clé d'émission de test, inconnue de la liste épinglée, est
     *  reconnue pour cette vérification : le membre vérifie et rien
     *  ne remonte. */
    const extraEntry: PinnedPresenceKey = {
      kid: emitter.jwk.kid,
      jwk: emitter.jwk,
      iss: "https://api.hcs-u7.com/hv",
    };
    const m5 = signV2(unsignedV5(2), signers);
    const member: UnsignedProofV7 = {
      ...unsignedV5(1),
      v: 7,
      browserguard_presence: makeBrowserGuardPresence(emitter),
    };
    const bundle = bundleV6(signers, {}, [m5, signV2(member, signers)]);
    const report = verifyDocument(bundle, keyset, {
      ...now,
      additionalPresenceKeys: [extraEntry],
    });
    expect(report.errors).toEqual([]);
    expect(report.verdict).not.toBe("INVALID");
    expect(report.warnings).not.toContain(
      BROWSERGUARD_SELF_DECLARED_KEY_WARNING,
    );
    /* Sans la transmission aux membres, le même document porte
     *  l'avertissement de clé auto-déclarée : c'est ce que la mutation
     *  de bundle.ts doit faire échouer. */
    const withoutKey = verifyDocument(bundle, keyset, now);
    expect(withoutKey.warnings).toContain(
      BROWSERGUARD_SELF_DECLARED_KEY_WARNING,
    );
  });

  it("une audience privée passée au document est transmise aux membres v7", () => {
    const RECETTE = "https://witness-recette.example";
    const member: UnsignedProofV7 = {
      ...unsignedV5(1),
      v: 7,
      browserguard_presence: makeBrowserGuardPresence(emitter, {
        aud: RECETTE,
      }),
    };
    const m5 = signV2(unsignedV5(2), signers);
    const bundle = bundleV6(signers, {}, [m5, signV2(member, signers)]);
    /* Sans l'option, le membre est refusé : aud différent de la
     *  production. */
    const refused = verifyDocument(bundle, keyset, now);
    expect(refused.errors).toContain("MEMBER_PROOF_INVALID");
    /* Avec l'option transmise aux membres, le même membre vérifie. */
    const accepted = verifyDocument(bundle, keyset, {
      ...now,
      expectedAudiences: [RECETTE],
    });
    expect(accepted.errors).toEqual([]);
    expect(accepted.verdict).not.toBe("INVALID");
  });
});

describe("requirePresenceAttestation", () => {
  function proofV7Bare() {
    const unsigned: UnsignedProofV7 = { ...unsignedV5(1), v: 7 };
    return signV2(unsigned, signers);
  }

  it("v7 sans bloc : refusée avec l'option, acceptée sans", () => {
    const bare = proofV7Bare();
    const withOpt = verifyProofV7(bare, keyset, {
      ...now,
      requirePresenceAttestation: true,
    });
    expect(withOpt.valid).toBe(false);
    expect(withOpt.errors).toContain("BROWSERGUARD_ATTESTATION_REQUIRED");
    const withoutOpt = verifyProofV7(bare, keyset, now);
    expect(withoutOpt.valid).toBe(true);
  });

  it("v7 avec bloc valide : acceptée avec l'option", () => {
    const r = verifyProofV7(
      proofWith(makeBrowserGuardPresence(emitter)),
      keyset,
      { ...now, requirePresenceAttestation: true },
    );
    expect(r.valid).toBe(true);
    expect(r.errors).toEqual([]);
  });

  it("le bloc est exigé même si la preuve est par ailleurs invalide", () => {
    /* Le code est informatif en toute circonstance : une preuve expirée
     *  sans bloc porte les deux codes. */
    const bare = proofV7Bare() as { expires_at: string };
    const r = verifyProofV7(bare, keyset, {
      now: new Date("2027-01-01T00:00:00Z"),
      requirePresenceAttestation: true,
    });
    expect(r.valid).toBe(false);
    expect(r.errors).toContain("BROWSERGUARD_ATTESTATION_REQUIRED");
  });

  it("une preuve v5 est refusée avec l'option, acceptée sans", () => {
    const p5 = signV2(unsignedV5(1), signers);
    const withOpt = verifyDocument(p5, keyset, {
      ...now,
      requirePresenceAttestation: true,
    });
    expect(withOpt.errors).toContain("BROWSERGUARD_ATTESTATION_REQUIRED");
    expect(withOpt.verdict).toBe("INVALID");
    const withoutOpt = verifyDocument(p5, keyset, now);
    expect(withoutOpt.errors).not.toContain(
      "BROWSERGUARD_ATTESTATION_REQUIRED",
    );
  });

  it("une preuve v1 est refusée avec l'option", () => {
    const v1 = JSON.parse(
      readFileSync("test/vectors/proof-v1-valid.json", "utf8"),
    ) as unknown;
    const keys = JSON.parse(
      readFileSync("test/vectors/keys-test.json", "utf8"),
    ) as unknown;
    const report = verifyDocument(v1, keys, {
      now: new Date("2026-03-01T00:00:00Z"),
      requirePresenceAttestation: true,
    });
    expect(report.errors).toContain("BROWSERGUARD_ATTESTATION_REQUIRED");
  });

  it("bundle : l'exigence est transmise aux membres", () => {
    /* Membre v7 sans bloc dans un bundle v6 : refusé quand l'option
     *  est passée au document, accepté sans. */
    const m5 = signV2(unsignedV5(2), signers);
    const bareMember: UnsignedProofV7 = { ...unsignedV5(1), v: 7 };
    const bundle = bundleV6(signers, {}, [m5, signV2(bareMember, signers)]);
    const withOpt = verifyDocument(bundle, keyset, {
      ...now,
      requirePresenceAttestation: true,
    });
    expect(withOpt.errors).toContain("MEMBER_PROOF_INVALID");
    const withoutOpt = verifyDocument(bundle, keyset, now);
    expect(withOpt.errors).not.toEqual(withoutOpt.errors);
    /* Les membres portant le bloc vérifient avec l'option : deux
     *  membres v7 attestés, chacun lié à son approval_id. */
    const attested1: UnsignedProofV7 = {
      ...unsignedV5(1),
      v: 7,
      browserguard_presence: makeBrowserGuardPresence(emitter),
    };
    const attested2: UnsignedProofV7 = {
      ...unsignedV5(2),
      v: 7,
      browserguard_presence: makeBrowserGuardPresence(
        emitter,
        {},
        {},
        undefined,
        { approvalId: "apr_00000000000000000000000002" },
      ),
    };
    const full = bundleV6(signers, {}, [
      signV2(attested1, signers),
      signV2(attested2, signers),
    ]);
    const ok = verifyDocument(full, keyset, {
      ...now,
      requirePresenceAttestation: true,
    });
    expect(ok.errors).toEqual([]);
  });

  it("un bundle v6 avec un membre v5 est refusé avec l'option", () => {
    /* Les membres v5 n'ont pas de bloc : l'exigence les refuse. */
    const attested: UnsignedProofV7 = {
      ...unsignedV5(1),
      v: 7,
      browserguard_presence: makeBrowserGuardPresence(emitter),
    };
    const m5 = signV2(unsignedV5(2), signers);
    const bundle = bundleV6(signers, {}, [m5, signV2(attested, signers)]);
    const report = verifyDocument(bundle, keyset, {
      ...now,
      requirePresenceAttestation: true,
    });
    expect(report.errors).toContain("MEMBER_PROOF_INVALID");
  });

  it("autre chose qu'un booléen est refusé : TypeError", () => {
    for (const bad of ["true", 1, 0, {}, []]) {
      expect(() =>
        verifyProofV7(proofV7Bare(), keyset, {
          ...now,
          requirePresenceAttestation: bad as unknown as boolean,
        }),
      ).toThrow(TypeError);
      expect(() =>
        verifyDocument(proofV7Bare(), keyset, {
          ...now,
          requirePresenceAttestation: bad as unknown as boolean,
        }),
      ).toThrow(TypeError);
    }
  });

  it("false explicite ne change rien", () => {
    const r = verifyProofV7(proofV7Bare(), keyset, {
      ...now,
      requirePresenceAttestation: false,
    });
    expect(r.valid).toBe(true);
  });
});
