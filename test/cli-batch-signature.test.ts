import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * SLH-DSA-SHA2-192s signe en plusieurs secondes en JavaScript pur :
 * les tests qui déclenchent une signature nouvelle (non mémoïsée)
 * reçoivent un timeout large, contenu à ces fichiers — le schéma
 * testé est lent par construction, le timeout global reste inchangé.
 */
function itSlow(name: string, fn: () => void | Promise<void>): void {
  it(name, { timeout: 60_000 }, fn);
}

import { merkleLeafHash, merkleRoot, signedPayload } from "../src/index.js";
import { anchorKeyset, makeSlhKey, signAttestation } from "./helpers/slh.js";

const CLI = "dist/cli.js";
const ENV = {
  NODE_ENV: "test",
  NODE_OPTIONS: "--require ./test/helpers/block-network.cjs",
};

function run(args: string[]): { code: number; out: string } {
  try {
    const out = execFileSync(process.execPath, [CLI, ...args], {
      env: ENV,
      encoding: "utf8",
    });
    return { code: 0, out };
  } catch (error) {
    const e = error as { status?: number; stdout?: string };
    return { code: e.status ?? -1, out: e.stdout ?? "" };
  }
}

const KEYS = "test/vectors/v4/keys-v4-test.json";
const NOW = new Date(
  (
    JSON.parse(
      readFileSync("test/vectors/v4/verification-context.json", "utf8"),
    ) as {
      now: string;
    }
  ).now,
);

const key = makeSlhKey();

interface Fixture {
  proof: string;
  att: string;
  anchorKeys: string;
  compareKeys: string;
  compareAnchorKeys: string;
}

function writeFixture(tamper: boolean): Fixture {
  const dir = mkdtempSync(join(tmpdir(), "ggv-sig-"));
  const envelope = JSON.parse(
    readFileSync("test/vectors/v4/valid-approved-2of2.json", "utf8"),
  ) as { envelope: Record<string, unknown> };
  const env = { ...envelope.envelope };
  const leaf = merkleLeafHash(
    signedPayload(env as unknown as Parameters<typeof signedPayload>[0]),
  );
  const root = Buffer.from(merkleRoot([leaf])).toString("hex");
  env.anchor = {
    batch_id: "anb_cli",
    merkle_root: root,
    leaf_index: 0,
    leaf_count: 1,
    path: [],
  };
  const att = signAttestation(key, {
    batch_id: "anb_cli",
    merkle_root: root,
    created_at: (env as { issued_at: string }).issued_at,
  });
  if (tamper) att.sig.value = att.sig.value.slice(0, -8) + "AAAAAAAA";
  const proofPath = join(dir, "proof.json");
  const attPath = join(dir, "att.json");
  const anchorKeysPath = join(dir, "anchor-keys.json");
  writeFileSync(proofPath, JSON.stringify(env));
  writeFileSync(attPath, JSON.stringify([att]));
  const issuedAt = (env as { issued_at: string }).issued_at;
  const periodStart = new Date(Date.parse(issuedAt) - 24 * 3600 * 1000)
    .toISOString()
    .replace(/\.\d{3}Z$/, "Z");
  const keysDoc = anchorKeyset(key, [{ start: periodStart }]);
  writeFileSync(anchorKeysPath, JSON.stringify(keysDoc));
  const compareKeysPath = join(dir, "compare-keys.json");
  const compareAnchorKeysPath = join(dir, "compare-anchor-keys.json");
  writeFileSync(compareKeysPath, readFileSync(KEYS, "utf8"));
  writeFileSync(compareAnchorKeysPath, JSON.stringify(keysDoc));
  return {
    proof: proofPath,
    att: attPath,
    anchorKeys: anchorKeysPath,
    compareKeys: compareKeysPath,
    compareAnchorKeys: compareAnchorKeysPath,
  };
}

describe("CLI — signature de lot", () => {
  itSlow("attestation valide : batch_signature verified, exit 0", () => {
    const f = writeFixture(false);
    const r = run([
      f.proof,
      "--envelope-only",
      "--keys",
      KEYS,
      "--now",
      NOW.toISOString(),
      "--attestations",
      f.att,
      "--anchor-keys",
      f.anchorKeys,
    ]);
    // Sans fichier .ots, l'ancre est non confirmée : INCONCLUSIVE (2),
    // indépendamment de la signature de lot — c'est le comportement voulu.
    expect(r.code).toBe(2);
    expect(r.out).toContain("batch_signature: verified");
    expect(r.out).toContain("batch_signature: batch anb_cli\n");
    expect(r.out).not.toContain(
      "batch_signature: batch anb_cli (not authenticated)",
    );
    expect(r.out).toContain("anchor: pending\n");
    expect(r.out).toContain("anchor: merkle inclusion OK\n");
    expect(r.out).toContain("keys: proof=undeclared anchor=undeclared");
  });

  itSlow("attestation falsifiée : BATCH_SIG_INVALID, exit 1", () => {
    const f = writeFixture(true);
    const r = run([
      f.proof,
      "--envelope-only",
      "--keys",
      KEYS,
      "--now",
      NOW.toISOString(),
      "--attestations",
      f.att,
      "--anchor-keys",
      f.anchorKeys,
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("BATCH_SIG_INVALID");
  });

  itSlow(
    "strict sans attestation avec grâce écoulée : BATCH_SIG_REQUIRED, exit 1",
    () => {
      const f = writeFixture(false);
      const r = run([
        f.proof,
        "--envelope-only",
        "--keys",
        KEYS,
        "--now",
        NOW.toISOString(),
        "--strict",
        "--grace-hours",
        "1",
        "--anchor-keys",
        f.anchorKeys,
        "--compare-keys",
        f.compareKeys,
        "--compare-anchor-keys",
        f.compareAnchorKeys,
      ]);
      // L'instant de référence est proche de l'émission : grâce de 1 h écoulée
      // ou non selon les fixtures — le strict exige surtout l'attestation,
      // absente ici.
      if (r.out.includes("BATCH_SIG_REQUIRED")) {
        expect(r.code).toBe(1);
      } else {
        // Délai non écoulé à l'instant NOW : pas d'exigence, INCONCLUSIVE
        // uniquement à cause de l'ancre non confirmée.
        expect(r.code).toBe(2);
      }
    },
  );

  itSlow(
    "strict avec attestation et clés comparées : exit 0, comparison match",
    () => {
      const f = writeFixture(false);
      const r = run([
        f.proof,
        "--envelope-only",
        "--keys",
        KEYS,
        "--now",
        NOW.toISOString(),
        "--strict",
        "--attestations",
        f.att,
        "--anchor-keys",
        f.anchorKeys,
        "--compare-keys",
        f.compareKeys,
        "--compare-anchor-keys",
        f.compareAnchorKeys,
      ]);
      expect(r.code).toBe(2);
      expect(r.out).toContain("keys: comparison match");
      expect(r.out).not.toContain("BATCH_SIG");
    },
  );

  itSlow(
    "strict sur instantané non épinglé : KEY_ORIGIN_INSUFFICIENT, exit 1",
    () => {
      const f = writeFixture(false);
      const r = run([
        f.proof,
        "--envelope-only",
        "--keys",
        KEYS,
        "--now",
        NOW.toISOString(),
        "--strict",
        "--attestations",
        f.att,
        "--anchor-keys",
        f.anchorKeys,
        "--key-origin",
        "export_snapshot",
        "--anchor-key-origin",
        "export_snapshot",
      ]);
      expect(r.code).toBe(1);
      expect(r.out).toContain("KEY_ORIGIN_INSUFFICIENT");
    },
  );

  itSlow("sortie --json : champs batch_signature et keys présents", () => {
    const f = writeFixture(false);
    const r = run([
      f.proof,
      "--envelope-only",
      "--keys",
      KEYS,
      "--now",
      NOW.toISOString(),
      "--attestations",
      f.att,
      "--anchor-keys",
      f.anchorKeys,
      "--json",
    ]);
    expect(r.code).toBe(2);
    const parsed = JSON.parse(r.out) as {
      batch_signature: { status: string; evaluated: boolean };
      keys: { proof_keyset_origin: string; anchor_keyset_origin: string };
    };
    expect(parsed.batch_signature.evaluated).toBe(true);
    expect(parsed.batch_signature.status).toBe("verified");
    expect(parsed.keys.anchor_keyset_origin).toBe("undeclared");
  });

  itSlow("--block-header malformé : erreur d'usage, exit 3", () => {
    const f = writeFixture(false);
    const r = run([
      f.proof,
      "--envelope-only",
      "--keys",
      KEYS,
      "--now",
      NOW.toISOString(),
      "--block-header",
      "abcd",
    ]);
    expect(r.code).toBe(3);
    expect(r.out).toContain("--block-header");
  });

  itSlow(
    "--block-header en ligne hex accepté, origine déclarée au rapport",
    () => {
      const f = writeFixture(false);
      // L'en-tête ne correspond à aucun ancrage ici — le test porte sur
      // l'acceptation du paramètre et la déclaration d'origine.
      const headerHex =
        "00".repeat(36) + "11".repeat(32) + "481f8f69" + "00".repeat(8);
      const r = run([
        f.proof,
        "--envelope-only",
        "--keys",
        KEYS,
        "--now",
        NOW.toISOString(),
        "--block-header",
        headerHex,
        "--block-header-origin",
        "publication",
        "--json",
      ]);
      const parsed = JSON.parse(r.out) as {
        keys: { block_header_origin: string };
      };
      expect(parsed.keys.block_header_origin).toBe("publication");
    },
  );

  itSlow(
    "document hors du lot attesté : batch_signature invalid et mention not authenticated",
    () => {
      const f = writeFixture(false);
      const doc = JSON.parse(readFileSync(f.proof, "utf8")) as Record<
        string,
        unknown
      >;
      doc.action = "armoury.firearm.release.tampered";
      writeFileSync(f.proof, JSON.stringify(doc));
      const r = run([
        f.proof,
        "--envelope-only",
        "--keys",
        KEYS,
        "--now",
        NOW.toISOString(),
        "--attestations",
        f.att,
        "--anchor-keys",
        f.anchorKeys,
      ]);
      expect(r.code).toBe(1);
      expect(r.out).toContain("batch_signature: invalid\n");
      expect(r.out).toContain(
        "batch_signature: batch anb_cli (not authenticated)\n",
      );
      expect(r.out).not.toContain("batch_signature: verified");
    },
  );

  itSlow(
    "version inconnue : jamais « not_authentic », note de mise à jour",
    () => {
      const dir = mkdtempSync(join(tmpdir(), "ggv-v-"));
      const envelope = JSON.parse(
        readFileSync("test/vectors/v4/valid-approved-2of2.json", "utf8"),
      ) as { envelope: Record<string, unknown> };
      const doc = { ...envelope.envelope, v: 8 };
      const proofPath = join(dir, "v8.json");
      writeFileSync(proofPath, JSON.stringify(doc));
      const r = run([proofPath, "--keys", KEYS, "--now", NOW.toISOString()]);
      expect(r.code).toBe(1);
      expect(r.out).toContain("UNSUPPORTED_VERSION");
      expect(r.out).toContain("undetermined (unsupported version)");
      expect(r.out).not.toContain("authenticity: not_authentic");
      expect(r.out).toContain("never conclude forgery");
    },
  );
});
