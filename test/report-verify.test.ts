import { readFileSync } from "node:fs";

import { afterEach, describe, expect, it, vi } from "vitest";

const faultControl = vi.hoisted(() => ({
  failCanonicalize: false,
  failParseOts: false,
}));

vi.mock("../src/jcs.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/jcs.js")>();
  return {
    ...actual,
    canonicalBytes(value: unknown): Uint8Array {
      if (faultControl.failCanonicalize) {
        throw new Error("injected internal canonicalize failure");
      }
      return actual.canonicalBytes(value);
    },
  };
});

vi.mock("../src/ots.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/ots.js")>();
  return {
    ...actual,
    parseOtsFile(input: Uint8Array) {
      if (faultControl.failParseOts) {
        throw new Error("injected internal ots parse failure");
      }
      return actual.parseOtsFile(input);
    },
  };
});

afterEach(() => {
  faultControl.failCanonicalize = false;
  faultControl.failParseOts = false;
});

import {
  bytesToB64url,
  serializeTimestamp,
  isPresenceBenchKeyset,
  isPresenceBenchReport,
  keysetSha256,
  merkleLeafHash,
  REPORT_ML_DSA_CONTEXT,
  reportSignedPayload,
  REPORT_TYPE_V1,
  serializeOtsFile,
  verifyReport,
  type Keyset,
} from "../src/index.js";

const DIR = "test/vectors/report-v1";

function loadReport(name: string): Record<string, unknown> {
  return JSON.parse(readFileSync(`${DIR}/${name}.json`, "utf8")) as Record<
    string,
    unknown
  >;
}

const receiverContext = JSON.parse(
  readFileSync(`${DIR}/receiver-context.json`, "utf8"),
) as { keyset: Keyset; keyset_sha256: string };

function baseKeyset(): Keyset {
  return JSON.parse(JSON.stringify(receiverContext.keyset)) as Keyset;
}

const validReport = (): Record<string, unknown> =>
  loadReport("report-valid-minimal");
const anchoredReport = (): Record<string, unknown> =>
  loadReport("report-valid-anchored");
const vectorOts = (): Uint8Array =>
  new Uint8Array(readFileSync(`${DIR}/report-anchored.ots`));

describe("constantes du contrat presencebench:report:v1", () => {
  it("type et contexte ML-DSA sont les chaînes exactes du contrat", () => {
    expect(REPORT_TYPE_V1).toBe("presencebench:report:v1");
    expect(new TextDecoder().decode(REPORT_ML_DSA_CONTEXT)).toBe(
      "presencebench:report:v1",
    );
  });
});

describe("reportSignedPayload", () => {
  it("exclut sig et anchor des octets signés", () => {
    const report = anchoredReport();
    const withAnchor = reportSignedPayload(report);
    const copy = { ...report };
    delete copy.anchor;
    const withoutAnchor = reportSignedPayload(copy);
    expect(Buffer.from(withAnchor).equals(Buffer.from(withoutAnchor))).toBe(
      true,
    );
  });

  it("est stable pour un même document", () => {
    const report = validReport();
    expect(bytesToB64url(reportSignedPayload(report))).toBe(
      bytesToB64url(reportSignedPayload(report)),
    );
  });

  it("rejette une entrée qui n'est pas un objet", () => {
    expect(() => reportSignedPayload("chaine")).toThrow(
      "report is not an object",
    );
    expect(() => reportSignedPayload(null)).toThrow("report is not an object");
  });
});

describe("verifyReport - document et jeu de clés", () => {
  it("SCHEMA_INVALID pour une entrée non objet", () => {
    for (const input of [null, "x", 42, []]) {
      const r = verifyReport(input, receiverContext.keyset);
      expect(r.verdict).toBe("INVALID");
      expect(r.errors).toEqual(["SCHEMA_INVALID"]);
      expect(r.report_id).toBeUndefined();
      expect(r.anchor.status).toBe("absent");
    }
  });

  it("KEYSET_INVALID pour un jeu de clés non conforme", () => {
    for (const badKeyset of [
      null,
      {},
      { keys: [{ kty: "EC" }] },
      { keys: "x" },
    ]) {
      const r = verifyReport(validReport(), badKeyset);
      expect(r.errors).toContain("KEYSET_INVALID");
      expect(r.verdict).toBe("INVALID");
    }
  });

  it("un jeu vide est conforme au schéma : les kid deviennent inconnus", () => {
    expect(isPresenceBenchKeyset({ keys: [] })).toBe(true);
    const r = verifyReport(validReport(), { keys: [] });
    expect(r.errors).not.toContain("KEYSET_INVALID");
    expect(r.errors).toContain("ES256_KID_UNKNOWN");
    expect(r.errors).toContain("MLDSA_KID_UNKNOWN");
  });

  it("KEYSET_INVALID pour une clé dont use n'est pas sig", () => {
    const ks = baseKeyset();
    (ks.keys[0] as { use: string }).use = "enc";
    expect(isPresenceBenchKeyset(ks)).toBe(false);
    const r = verifyReport(validReport(), ks);
    expect(r.errors).toContain("KEYSET_INVALID");
  });

  it("KEYSET_PIN_MISMATCH quand l'empreinte épinglée diffère", () => {
    const r = verifyReport(validReport(), receiverContext.keyset, {
      expectedKeysetSha256: "0".repeat(64),
    });
    expect(r.errors).toContain("KEYSET_PIN_MISMATCH");
  });

  it("aucune erreur d'épinglage quand l'empreinte correspond", () => {
    const r = verifyReport(validReport(), receiverContext.keyset, {
      expectedKeysetSha256: keysetSha256(receiverContext.keyset),
    });
    expect(r.errors).not.toContain("KEYSET_PIN_MISMATCH");
    expect(r.verdict).toBe("VALID");
  });

  it("MLDSA_KID_UNKNOWN quand seule la clé ML-DSA manque", () => {
    const ks = baseKeyset();
    ks.keys = ks.keys.filter((k) => k.alg !== "ML-DSA-65");
    const r = verifyReport(validReport(), ks);
    expect(r.errors).toContain("MLDSA_KID_UNKNOWN");
    expect(r.errors).not.toContain("ES256_KID_UNKNOWN");
    // Sans clé ML-DSA, seule ES256 est vérifiée et elle est valide.
    expect(r.errors).not.toContain("ES256_SIG_INVALID");
  });

  it("les deux kid inconnus ensemble", () => {
    const ks = baseKeyset();
    // kids distincts — un kid dupliqué serait KEYSET_INVALID, pas UNKNOWN.
    ks.keys.forEach((key, index) => {
      key.kid = `autre-kid-${String(index)}`;
    });
    const r = verifyReport(validReport(), ks);
    expect(r.errors).toContain("ES256_KID_UNKNOWN");
    expect(r.errors).toContain("MLDSA_KID_UNKNOWN");
  });
});

describe("verifyReport - fenêtre de validité des clés", () => {
  const mutate = (fn: (key: Keyset["keys"][number]) => void): Keyset => {
    const ks = baseKeyset();
    for (const key of ks.keys) fn(key);
    return ks;
  };

  it("KEY_NOT_VALID_AT_ISSUANCE quand not_before est postérieur à issued_at", () => {
    const ks = mutate((key) => {
      key.not_before = "2027-01-01T00:00:00Z";
    });
    const r = verifyReport(validReport(), ks);
    expect(r.errors).toContain("KEY_NOT_VALID_AT_ISSUANCE");
  });

  it("KEY_NOT_VALID_AT_ISSUANCE pour une clé retired sans not_after", () => {
    const ks = mutate((key) => {
      key.status = "retired";
      delete key.not_after;
    });
    const r = verifyReport(validReport(), ks);
    expect(r.errors).toContain("KEY_NOT_VALID_AT_ISSUANCE");
  });

  it("clé retired avec not_after postérieur à issued_at : couverture valide", () => {
    const ks = mutate((key) => {
      key.status = "retired";
      key.not_after = "2027-01-01T00:00:00Z";
    });
    const r = verifyReport(validReport(), ks);
    expect(r.errors).not.toContain("KEY_NOT_VALID_AT_ISSUANCE");
    expect(r.verdict).toBe("VALID");
  });

  it("not_after non analysable est traité comme sans restriction", () => {
    const ks = mutate((key) => {
      key.not_after = "2026-13-45T99:99:99Z";
    });
    const r = verifyReport(validReport(), ks);
    expect(r.errors).not.toContain("KEY_NOT_VALID_AT_ISSUANCE");
  });

  it("not_before non analysable ne couvre pas issued_at", () => {
    const ks = mutate((key) => {
      key.not_before = "2026-13-45T99:99:99Z";
    });
    const r = verifyReport(validReport(), ks);
    expect(r.errors).toContain("KEY_NOT_VALID_AT_ISSUANCE");
  });

  it("issued_at non analysable : pas de contrôle de fenêtre, signatures valides", () => {
    const report = validReport();
    report.issued_at = "2026-13-45T99:99:99Z";
    const r = verifyReport(report, receiverContext.keyset);
    expect(r.errors).not.toContain("KEY_NOT_VALID_AT_ISSUANCE");
  });
});

describe("verifyReport - formes de signature", () => {
  const mutateSig = (
    alg: "es256" | "mldsa65",
    value: string,
  ): Record<string, unknown> => {
    const report = validReport();
    (report.sig as Record<string, { value: string }>)[alg]!.value = value;
    return report;
  };

  it("ES256_SIG_INVALID pour une signature ES256 tronquée", () => {
    const report = validReport();
    const sig = (report.sig as { es256: { value: string } }).es256.value;
    const r = verifyReport(
      mutateSig("es256", sig.slice(0, 40)),
      receiverContext.keyset,
    );
    expect(r.errors).toContain("ES256_SIG_INVALID");
    expect(r.errors).not.toContain("ES256_HIGH_S");
    // ML-DSA reste valide sur ce document.
    expect(r.errors).not.toContain("MLDSA_SIG_INVALID");
  });

  it("ES256_SIG_INVALID pour une signature ES256 indécodable (longueur mod 4 = 1)", () => {
    const r = verifyReport(mutateSig("es256", "AAAAA"), receiverContext.keyset);
    expect(r.errors).toContain("ES256_SIG_INVALID");
  });

  it("MLDSA_SIG_INVALID pour une signature ML-DSA tronquée", () => {
    const report = validReport();
    const sig = (report.sig as { mldsa65: { value: string } }).mldsa65.value;
    const r = verifyReport(
      mutateSig("mldsa65", sig.slice(0, 100)),
      receiverContext.keyset,
    );
    expect(r.errors).toContain("MLDSA_SIG_INVALID");
    expect(r.errors).not.toContain("ES256_SIG_INVALID");
  });

  it("ES256_SIG_INVALID quand la clé publique ES256 est inutilisable", () => {
    const ks = baseKeyset();
    const es = ks.keys.find((k) => k.alg === "ES256");
    if (es === undefined) throw new Error("fixture");
    es.x = "AAAA";
    const r = verifyReport(validReport(), ks);
    expect(r.errors).toContain("ES256_SIG_INVALID");
  });

  it("MLDSA_SIG_INVALID quand la clé publique ML-DSA est indécodable", () => {
    const ks = baseKeyset();
    const ml = ks.keys.find((k) => k.alg === "ML-DSA-65");
    if (ml === undefined) throw new Error("fixture");
    // Longueur mod 4 = 1 : b64urlToBytes retourne null.
    ml.pub = "AAAAA";
    const r = verifyReport(validReport(), ks);
    expect(r.errors).toContain("MLDSA_SIG_INVALID");
  });

  it("MLDSA_SIG_INVALID quand la clé publique ML-DSA a une mauvaise taille", () => {
    const ks = baseKeyset();
    const ml = ks.keys.find((k) => k.alg === "ML-DSA-65");
    if (ml === undefined) throw new Error("fixture");
    // 32 octets seulement : noble lève sur la taille de la clé.
    ml.pub = bytesToB64url(new Uint8Array(32).fill(7));
    const r = verifyReport(validReport(), ks);
    expect(r.errors).toContain("MLDSA_SIG_INVALID");
  });
});

describe("verifyReport - canonisation", () => {
  it("SCHEMA_INVALID quand le contenu n'est pas canonisable (NaN)", () => {
    const report = validReport();
    // NaN satisfait les comparaisons minimum/maximum du schéma mais
    // n'est pas une valeur JSON canonisable.
    const results = report.results as {
      apcer_published: { interval_wilson: { low: number } };
    };
    results.apcer_published.interval_wilson.low = Number.NaN;
    // Le schéma interne doit encore accepter la structure…
    expect(isPresenceBenchReport(report)).toBe(true);
    const r = verifyReport(report, receiverContext.keyset);
    expect(r.errors).toContain("SCHEMA_INVALID");
  });
});

describe("verifyReport - ancrage (section 7.4)", () => {
  const mutateAnchor = (
    fn: (anchor: {
      batch_id: string;
      merkle_root: string;
      leaf_index: number;
      path: string[];
    }) => void,
  ): Record<string, unknown> => {
    const report = anchoredReport();
    const anchor = (report as { anchor: never }).anchor;
    fn(anchor);
    return report;
  };

  it("sans bloc anchor : ancre absente, rapport valide", () => {
    const r = verifyReport(validReport(), receiverContext.keyset);
    expect(r.anchor.status).toBe("absent");
    expect(r.anchor.code).toBeNull();
    expect(r.verdict).toBe("VALID");
  });

  it("confirmé avec le .ots des vecteurs : hauteur et calendrier rapportés", () => {
    const r = verifyReport(anchoredReport(), receiverContext.keyset, {
      ots: vectorOts(),
    });
    expect(r.anchor.status).toBe("confirmed");
    expect(r.anchor.bitcoin_block_height).toBe(867000);
    expect(r.anchor.pending_calendars).toEqual([
      "https://calendar.test.invalid",
    ]);
    expect(r.anchor.inclusion).toBe(true);
    expect(r.anchor.ots_matches_root).toBe(true);
    expect(r.verdict).toBe("VALID");
  });

  it("ANCHOR_INVALID quand leaf_index diffère de 0", () => {
    const report = mutateAnchor((anchor) => {
      anchor.leaf_index = 1;
    });
    const r = verifyReport(report, receiverContext.keyset, {
      ots: vectorOts(),
    });
    expect(r.anchor.status).toBe("invalid");
    expect(r.anchor.code).toBe("ANCHOR_INVALID");
    expect(r.anchor.inclusion).toBe(false);
    // Le rapport signé reste valide : l'ancre ne rejette pas le rapport.
    expect(r.verdict).toBe("VALID");
  });

  it("ANCHOR_INVALID quand path est non vide", () => {
    const report = mutateAnchor((anchor) => {
      anchor.path = ["0".repeat(64)];
    });
    const r = verifyReport(report, receiverContext.keyset, {
      ots: vectorOts(),
    });
    expect(r.anchor.status).toBe("invalid");
    expect(r.anchor.code).toBe("ANCHOR_INVALID");
  });

  it("ANCHOR_INVALID quand la racine diffère de la feuille", () => {
    const r = verifyReport(
      loadReport("report-invalid-anchor-root"),
      receiverContext.keyset,
      { ots: vectorOts() },
    );
    expect(r.anchor.status).toBe("invalid");
    expect(r.anchor.code).toBe("ANCHOR_INVALID");
    expect(r.verdict).toBe("VALID");
  });

  it("la feuille recalculée correspond à la racine du vecteur ancré", () => {
    const report = anchoredReport();
    const leaf = merkleLeafHash(reportSignedPayload(report));
    const rootHex = (report.anchor as { merkle_root: string }).merkle_root;
    expect(Buffer.from(leaf).toString("hex")).toBe(rootHex);
  });

  it("sans fichier .ots fourni : ancre non confirmée, inconclusif", () => {
    const r = verifyReport(anchoredReport(), receiverContext.keyset);
    expect(r.anchor.status).toBe("pending");
    expect(r.anchor.code).toBe("ANCHOR_UNCONFIRMED");
    expect(r.anchor.ots_matches_root).toBeNull();
    expect(r.inconclusive).toEqual(["ANCHOR_UNCONFIRMED"]);
    expect(r.verdict).toBe("INCONCLUSIVE");
  });

  it("ANCHOR_INVALID pour un .ots malformé", () => {
    const r = verifyReport(anchoredReport(), receiverContext.keyset, {
      ots: new Uint8Array([1, 2, 3]),
    });
    expect(r.anchor.status).toBe("invalid");
    expect(r.anchor.code).toBe("ANCHOR_INVALID");
    expect(r.anchor.ots_matches_root).toBe(false);
  });

  it("ANCHOR_INVALID quand le condensé du .ots diffère de la racine", () => {
    const otherDigest = new Uint8Array(32).fill(9);
    const ots = serializeOtsFile(
      otherDigest,
      serializeTimestamp({
        msg: otherDigest,
        attestations: [
          { kind: "pending", uri: "https://calendar.test.invalid" },
        ],
        ops: [],
      }),
    );
    const r = verifyReport(anchoredReport(), receiverContext.keyset, { ots });
    expect(r.anchor.status).toBe("invalid");
    expect(r.anchor.code).toBe("ANCHOR_INVALID");
    expect(r.anchor.inclusion).toBe(true);
    expect(r.anchor.ots_matches_root).toBe(false);
  });

  it("en attente avec un .ots ne portant que des attestations pending", () => {
    const root = Uint8Array.from(
      Buffer.from(
        (anchoredReport().anchor as { merkle_root: string }).merkle_root,
        "hex",
      ),
    );
    const ots = serializeOtsFile(
      root,
      serializeTimestamp({
        msg: root,
        attestations: [
          { kind: "pending", uri: "https://calendar.test.invalid" },
        ],
        ops: [],
      }),
    );
    const r = verifyReport(anchoredReport(), receiverContext.keyset, { ots });
    expect(r.anchor.status).toBe("pending");
    expect(r.anchor.ots_matches_root).toBe(true);
    expect(r.anchor.pending_calendars).toEqual([
      "https://calendar.test.invalid",
    ]);
    expect(r.inconclusive).toEqual(["ANCHOR_UNCONFIRMED"]);
    expect(r.verdict).toBe("INCONCLUSIVE");
  });

  it("confirmé avec un .ots ne portant qu'une attestation bitcoin", () => {
    const root = Uint8Array.from(
      Buffer.from(
        (anchoredReport().anchor as { merkle_root: string }).merkle_root,
        "hex",
      ),
    );
    const ots = serializeOtsFile(
      root,
      serializeTimestamp({
        msg: root,
        attestations: [{ kind: "bitcoin", height: 867000 }],
        ops: [],
      }),
    );
    const r = verifyReport(anchoredReport(), receiverContext.keyset, { ots });
    expect(r.anchor.status).toBe("confirmed");
    expect(r.anchor.pending_calendars).toEqual([]);
    expect(r.inconclusive).toEqual([]);
  });
});

describe("verifyReport - requireConfirmedAnchor", () => {
  it("ancre confirmée : aucune erreur", () => {
    const r = verifyReport(anchoredReport(), receiverContext.keyset, {
      ots: vectorOts(),
      requireConfirmedAnchor: true,
    });
    expect(r.verdict).toBe("VALID");
    expect(r.errors).toEqual([]);
  });

  it("ancre en attente : ANCHOR_UNCONFIRMED en erreur, rejet", () => {
    const r = verifyReport(anchoredReport(), receiverContext.keyset, {
      requireConfirmedAnchor: true,
    });
    expect(r.errors).toContain("ANCHOR_UNCONFIRMED");
    expect(r.inconclusive).toEqual([]);
    expect(r.verdict).toBe("INVALID");
  });

  it("ancre invalide : ANCHOR_INVALID en erreur, rejet", () => {
    const r = verifyReport(
      loadReport("report-invalid-anchor-root"),
      receiverContext.keyset,
      { requireConfirmedAnchor: true, ots: vectorOts() },
    );
    expect(r.errors).toContain("ANCHOR_INVALID");
    expect(r.verdict).toBe("INVALID");
  });

  it("rapport sans ancre : aucune erreur (ancre facultative, pas de ANCHOR_REQUIRED)", () => {
    const r = verifyReport(validReport(), receiverContext.keyset, {
      requireConfirmedAnchor: true,
    });
    expect(r.verdict).toBe("VALID");
    expect(r.errors).toEqual([]);
  });

  it("sans requireConfirmedAnchor, une ancre invalide ne rejette pas le rapport", () => {
    const r = verifyReport(
      loadReport("report-invalid-anchor-root"),
      receiverContext.keyset,
    );
    expect(r.errors).not.toContain("ANCHOR_INVALID");
    expect(r.verdict).not.toBe("INVALID");
  });
});

describe("isPresenceBenchReport / isPresenceBenchKeyset", () => {
  it("les vecteurs valides passent, les altérés de forme non", () => {
    expect(isPresenceBenchReport(validReport())).toBe(true);
    expect(isPresenceBenchReport(loadReport("report-invalid-type"))).toBe(
      false,
    );
    expect(isPresenceBenchReport({ type: REPORT_TYPE_V1 })).toBe(false);
  });

  it("limits vide est refusé par le schéma (minItems)", () => {
    const report = validReport();
    report.limits = [];
    expect(isPresenceBenchReport(report)).toBe(false);
    const r = verifyReport(report, receiverContext.keyset);
    expect(r.errors).toEqual(["SCHEMA_INVALID"]);
  });

  it("le jeu de production et le jeu de test passent le schéma", () => {
    expect(isPresenceBenchKeyset(receiverContext.keyset)).toBe(true);
    expect(isPresenceBenchKeyset(null)).toBe(false);
    expect(isPresenceBenchKeyset({ keys: [{}] })).toBe(false);
  });
});

describe("verifyReport - erreurs internes non converties", () => {
  it("une défaillance interne de canonisation remonte au lieu d'un verdict", () => {
    faultControl.failCanonicalize = true;
    expect(() => verifyReport(validReport(), receiverContext.keyset)).toThrow(
      "injected internal canonicalize failure",
    );
  });

  it("une défaillance interne du parseur .ots remonte au lieu d'un verdict", () => {
    faultControl.failParseOts = true;
    expect(() =>
      verifyReport(anchoredReport(), receiverContext.keyset, {
        ots: vectorOts(),
      }),
    ).toThrow("injected internal ots parse failure");
  });
});
