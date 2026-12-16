import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

import { serializeOtsFile, serializeTimestamp } from "../src/index.js";

const hashControl = vi.hoisted(() => ({ failLeafHash: false }));

vi.mock("../src/hash.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/hash.js")>();
  return {
    ...actual,
    sha256(data: Uint8Array): Uint8Array {
      if (hashControl.failLeafHash && data.length === 33 && data[0] === 0) {
        throw new Error("injected internal leaf hash failure");
      }
      return actual.sha256(data);
    },
  };
});

async function runCliInProcess(
  args: readonly string[],
): Promise<{ code: number; out: string }> {
  vi.resetModules();
  const chunks: string[] = [];
  const writeSpy = vi
    .spyOn(process.stdout, "write")
    .mockImplementation((chunk, encodingOrCallback, callback) => {
      chunks.push(String(chunk));
      const done =
        typeof encodingOrCallback === "function"
          ? encodingOrCallback
          : callback;
      if (done !== undefined) done();
      return true;
    });
  let code = -1;
  const exitSpy = vi.spyOn(process, "exit").mockImplementation(((
    exitCode?: string | number,
  ) => {
    code = typeof exitCode === "number" ? exitCode : 0;
  }) as typeof process.exit);
  const originalArgv = process.argv;
  process.argv = ["node", "hcs-witness-verify", ...args];
  try {
    await import("../src/cli.js");
  } finally {
    process.argv = originalArgv;
    writeSpy.mockRestore();
    exitSpy.mockRestore();
  }
  return { code, out: chunks.join("") };
}

const DIR = "test/vectors/report-v1";
const KEYS = join(mkdtempSync(join(tmpdir(), "ggv-report-keys-")), "keys.json");
writeFileSync(
  KEYS,
  JSON.stringify(
    (
      JSON.parse(readFileSync(`${DIR}/receiver-context.json`, "utf8")) as {
        keyset: unknown;
      }
    ).keyset,
  ),
);

const VALID = `${DIR}/report-valid-minimal.json`;
const ANCHORED = `${DIR}/report-valid-anchored.json`;
const ANCHOR_BAD_ROOT = `${DIR}/report-invalid-anchor-root.json`;
const INVALID_SIG = `${DIR}/report-invalid-es256-sig.json`;
const OTS = `${DIR}/report-anchored.ots`;

afterEach(() => {
  hashControl.failLeafHash = false;
});

describe("CLI report - vérification nominale", () => {
  it("rapport valide, jeu de production embarqué par défaut : kid inconnus", async () => {
    // Les vecteurs sont signés par les clés de TEST : avec le jeu de
    // production par défaut, leurs kid sont inconnus — la sortie
    // affiche néanmoins le jeu embarqué.
    const r = await runCliInProcess(["verify-report", VALID]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("report_id: rpt_01JVEC0000000000000000001A");
    expect(r.out).toContain("keys: embedded production keyset");
    expect(r.out).toContain("ES256_KID_UNKNOWN");
    expect(r.out).toContain("MLDSA_KID_UNKNOWN");
  });

  it("rapport valide avec le jeu de test : sortie lisible, exit 0", async () => {
    const r = await runCliInProcess(["verify-report", VALID, "--keys", KEYS]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("status: VALID");
    expect(r.out).toContain(`keys: ${KEYS}`);
    expect(r.out).not.toContain("anchor:");
  });

  it("rapport invalide : exit 1, codes dans la sortie lisible", async () => {
    const r = await runCliInProcess([
      "verify-report",
      INVALID_SIG,
      "--keys",
      KEYS,
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("status: INVALID (ES256_SIG_INVALID)");
  });

  it("sortie JSON pour un rapport invalide", async () => {
    const r = await runCliInProcess([
      "verify-report",
      INVALID_SIG,
      "--keys",
      KEYS,
      "--json",
    ]);
    expect(r.code).toBe(1);
    const parsed = JSON.parse(r.out) as {
      verdict: string;
      errors: string[];
      report_id: string;
      anchor: { status: string };
    };
    expect(parsed.verdict).toBe("INVALID");
    expect(parsed.errors).toEqual(["ES256_SIG_INVALID"]);
    expect(parsed.report_id).toBe("rpt_01JVEC0000000000000000001A");
    expect(parsed.anchor.status).toBe("absent");
  });

  it("rapport ancré confirmé avec --ots : sortie complète, exit 0", async () => {
    const r = await runCliInProcess([
      "verify-report",
      ANCHORED,
      "--keys",
      KEYS,
      "--ots",
      OTS,
    ]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("anchor: confirmed");
    expect(r.out).toContain("anchor: merkle inclusion OK");
    expect(r.out).toContain("anchor: bitcoin block 867000");
    expect(r.out).toContain(
      "note: embedded attestation only; block confirmation is to be done with a node or an explorer",
    );
  });

  it("rapport ancré sans --ots : non concluant, exit 2", async () => {
    const r = await runCliInProcess([
      "verify-report",
      ANCHORED,
      "--keys",
      KEYS,
    ]);
    expect(r.code).toBe(2);
    expect(r.out).toContain("status: INCONCLUSIVE (ANCHOR_UNCONFIRMED)");
    expect(r.out).toContain("anchor: no .ots file given");
  });

  it("rapport ancré en attente avec un .ots pending : exit 2 et calendriers", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ggv-report-pending-"));
    const report = JSON.parse(readFileSync(ANCHORED, "utf8")) as {
      anchor: { merkle_root: string };
    };
    const root = Uint8Array.from(Buffer.from(report.anchor.merkle_root, "hex"));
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
    const otsPath = join(dir, "pending.ots");
    writeFileSync(otsPath, ots);
    const r = await runCliInProcess([
      "verify-report",
      ANCHORED,
      "--keys",
      KEYS,
      "--ots",
      otsPath,
    ]);
    expect(r.code).toBe(2);
    expect(r.out).toContain("anchor: pending (https://calendar.test.invalid)");
  });

  it("racine d'ancre différente : rapport valide exit 0, ancre rejetée affichée", async () => {
    const r = await runCliInProcess([
      "verify-report",
      ANCHOR_BAD_ROOT,
      "--keys",
      KEYS,
      "--ots",
      OTS,
    ]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("anchor: invalid");
    expect(r.out).toContain("anchor: ANCHOR_INVALID (anchor rejected)");
    expect(r.out).toContain("anchor: merkle inclusion KO");
  });

  it("condensé .ots différent de la racine : message dédié", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ggv-report-other-"));
    const other = new Uint8Array(32).fill(9);
    const otsPath = join(dir, "other.ots");
    writeFileSync(
      otsPath,
      serializeOtsFile(
        other,
        serializeTimestamp({
          msg: other,
          attestations: [{ kind: "bitcoin", height: 1 }],
          ops: [],
        }),
      ),
    );
    const r = await runCliInProcess([
      "verify-report",
      ANCHORED,
      "--keys",
      KEYS,
      "--ots",
      otsPath,
    ]);
    expect(r.out).toContain("anchor: ots file does NOT attest this root");
  });

  it("--require-confirmed-anchor sur ancre en attente : rejet, exit 1", async () => {
    const r = await runCliInProcess([
      "verify-report",
      ANCHORED,
      "--keys",
      KEYS,
      "--require-confirmed-anchor",
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("ANCHOR_UNCONFIRMED");
  });

  it("--require-confirmed-anchor sur ancre confirmée : exit 0", async () => {
    const r = await runCliInProcess([
      "verify-report",
      ANCHORED,
      "--keys",
      KEYS,
      "--ots",
      OTS,
      "--require-confirmed-anchor",
    ]);
    expect(r.code).toBe(0);
  });

  it("--expected-keyset-sha256 correct : exit 0 ; incorrect : rejet", async () => {
    const pin = (
      JSON.parse(readFileSync(`${DIR}/receiver-context.json`, "utf8")) as {
        keyset_sha256: string;
      }
    ).keyset_sha256;
    const ok = await runCliInProcess([
      "verify-report",
      VALID,
      "--keys",
      KEYS,
      "--expected-keyset-sha256",
      pin,
    ]);
    expect(ok.code).toBe(0);
    const ko = await runCliInProcess([
      "verify-report",
      VALID,
      "--keys",
      KEYS,
      "--expected-keyset-sha256",
      "0".repeat(64),
    ]);
    expect(ko.code).toBe(1);
    expect(ko.out).toContain("KEYSET_PIN_MISMATCH");
  });
});

describe("CLI report - erreurs d'usage", () => {
  it("--expected-keyset-sha256 exige 64 hexadécimaux minuscules", async () => {
    for (const value of ["A".repeat(64), "abc123"]) {
      const r = await runCliInProcess([
        "verify-report",
        VALID,
        "--keys",
        KEYS,
        "--expected-keyset-sha256",
        value,
      ]);
      expect(r.code).toBe(3);
      expect(r.out).toContain("invalid --expected-keyset-sha256 value");
    }
  });

  it("sans argument : usage, exit 3", async () => {
    const r = await runCliInProcess(["verify-report"]);
    expect(r.code).toBe(3);
    expect(r.out).toContain("missing arguments");
    expect(r.out).toContain("Usage: hcs-witness-verify verify-report");
  });

  it("option inconnue : exit 3", async () => {
    const r = await runCliInProcess(["verify-report", VALID, "--bogus"]);
    expect(r.code).toBe(3);
    expect(r.out).toContain("unknown option: --bogus");
  });

  it("argument supplémentaire : exit 3", async () => {
    const r = await runCliInProcess(["verify-report", VALID, "extra.json"]);
    expect(r.code).toBe(3);
    expect(r.out).toContain("unexpected extra argument");
  });

  it("valeur manquante pour une option : exit 3", async () => {
    for (const flag of ["--keys", "--ots", "--expected-keyset-sha256"]) {
      const r = await runCliInProcess(["verify-report", VALID, flag]);
      expect(r.code, flag).toBe(3);
      expect(r.out, flag).toContain(`missing value for ${flag}`);
    }
  });

  it("fichier rapport inexistant : exit 3", async () => {
    const r = await runCliInProcess([
      "verify-report",
      "/tmp/nope-inexistant.json",
    ]);
    expect(r.code).toBe(3);
    expect(r.out).toContain("cannot load JSON file");
  });

  it("fichier rapport non JSON : exit 3", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ggv-report-badjson-"));
    const p = join(dir, "bad.json");
    writeFileSync(p, "{ pas json");
    const r = await runCliInProcess(["verify-report", p]);
    expect(r.code).toBe(3);
    expect(r.out).toContain("cannot load JSON file");
  });

  it("fichier .ots inexistant : exit 3", async () => {
    const r = await runCliInProcess([
      "verify-report",
      ANCHORED,
      "--keys",
      KEYS,
      "--ots",
      "/tmp/nope-inexistant.ots",
    ]);
    expect(r.code).toBe(3);
    expect(r.out).toContain("cannot load file");
  });

  it("document sans report_id : unknown dans la sortie lisible", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ggv-report-noid-"));
    const p = join(dir, "empty.json");
    writeFileSync(p, "{}");
    const r = await runCliInProcess(["verify-report", p, "--keys", KEYS]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("report_id: unknown");
    expect(r.out).toContain("status: INVALID (SCHEMA_INVALID)");
  });

  it("erreur d'usage en sortie JSON", async () => {
    const r = await runCliInProcess(["verify-report", "--json"]);
    expect(r.code).toBe(3);
    const parsed = JSON.parse(r.out) as { error: { kind: string } };
    expect(parsed.error.kind).toBe("usage");
  });
});

describe("CLI report - erreur interne non convertie", () => {
  it("une défaillance interne du hachage donne internal error, exit 3", async () => {
    hashControl.failLeafHash = true;
    const r = await runCliInProcess([
      "verify-report",
      ANCHORED,
      "--keys",
      KEYS,
      "--ots",
      OTS,
      "--json",
    ]);
    expect(r.code).toBe(3);
    const parsed = JSON.parse(r.out) as {
      error: { kind: string; message: string };
    };
    expect(parsed.error.kind).toBe("internal");
    expect(parsed.error.message).toBe("internal error");
  });

  it("le même cas en sortie lisible affiche internal error sans usage", async () => {
    hashControl.failLeafHash = true;
    const r = await runCliInProcess([
      "verify-report",
      ANCHORED,
      "--keys",
      KEYS,
    ]);
    expect(r.code).toBe(3);
    expect(r.out).toContain("internal error");
    expect(r.out).not.toContain("Usage:");
  });
});

describe("CLI report - membres en double (RFC 8785 impose I-JSON)", () => {
  it("doublon dans le rapport : INVALID avec DUPLICATE_MEMBER, jamais VALID", async () => {
    // Un faux report_id placé avant le vrai est invisible pour
    // JSON.parse — le document ambigu ne peut pas être VALID.
    const raw = readFileSync(VALID, "utf8");
    const forged = raw.replace(
      '"report_id":',
      '"report_id": "rpt_FAUXFAUXFAUXFAUXFAUXFAUXFA", "report_id":',
    );
    expect(forged).not.toBe(raw);
    const dir = mkdtempSync(join(tmpdir(), "ggv-report-dup-"));
    const path = join(dir, "report.json");
    writeFileSync(path, forged);
    const r = await runCliInProcess(["verify-report", path, "--keys", KEYS]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("INVALID");
    expect(r.out).toContain("DUPLICATE_MEMBER");
    expect(r.out).not.toContain("status: VALID");
  });

  it("doublon dans le jeu de clés : INVALID avec DUPLICATE_MEMBER", async () => {
    const raw = readFileSync(KEYS, "utf8");
    // KEYS est sérialisé en JSON compact par JSON.stringify.
    const dup = raw.replace(/"kty":"EC",/, '"kty":"OKP","kty":"EC",');
    expect(dup).not.toBe(raw);
    const dir = mkdtempSync(join(tmpdir(), "ggv-report-dupkeys-"));
    const path = join(dir, "keys.json");
    writeFileSync(path, dup);
    const r = await runCliInProcess(["verify-report", VALID, "--keys", path]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("DUPLICATE_MEMBER");
  });

  it("sortie JSON : DUPLICATE_MEMBER en tête des erreurs", async () => {
    const raw = readFileSync(VALID, "utf8");
    const forged = raw.replace(
      '"report_id":',
      '"report_id": "rpt_FAUXFAUXFAUXFAUXFAUXFAUXFA", "report_id":',
    );
    const dir = mkdtempSync(join(tmpdir(), "ggv-report-dupjson-"));
    const path = join(dir, "report.json");
    writeFileSync(path, forged);
    const r = await runCliInProcess([
      "verify-report",
      path,
      "--keys",
      KEYS,
      "--json",
    ]);
    expect(r.code).toBe(1);
    const parsed = JSON.parse(r.out) as { verdict: string; errors: string[] };
    expect(parsed.verdict).toBe("INVALID");
    expect(parsed.errors[0]).toBe("DUPLICATE_MEMBER");
  });
});
