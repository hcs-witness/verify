// caractères de contrôle dans les valeurs affichées : échappement.
import { execFileSync } from "node:child_process";
import { writeFileSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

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

function tempFile(content: string): string {
  const dir = mkdtempSync(join(tmpdir(), "ggv-ctl-"));
  const path = join(dir, "doc.json");
  writeFileSync(path, content);
  return path;
}

const V4 = "test/vectors/v4/valid-approved-2of2.json";
const V4KEYS = "test/vectors/v4/keys-v4-test.json";
const NOW = "2026-12-01T10:30:00.000Z";

// Insère dans le vecteur une action hostile écrite en ASCII pur :
// le paramètre porte des échappements JSON littéraux (backslash+n,
// backslash+u001b…) qui sont décodés à la lecture du fichier — la
// valeur réelle porte alors des octets de contrôle authentiques.
function hostileV4(actionJsonEscapes: string): string {
  const text = readFileSync(V4, "utf8");
  const needle = '"action": "ordre.virement"';
  const replacement = '"action": "' + actionJsonEscapes + '"';
  const out = text.replace(needle, replacement);
  if (out === text) throw new Error("action absente du vecteur");
  return out;
}

describe("sortie texte : caractères de contrôle échappés", () => {
  it("saut de ligne et ESC[2J : une seule ligne, tout échappé", () => {
    // En v4, action n'a pas de motif restrictif (minLength seul) : un
    // document hostile structurellement valide peut y porter des
    // caractères de contrôle. La signature devient fausse — peu
    // importe : les lignes decision/action s'affichent pour tout
    // document structurellement conforme, et ne doivent ni casser les
    // lignes ni manipuler le terminal.
    const hostile = hostileV4("a\\nb\\u001b[2J");
    const r = run([tempFile(hostile), "--keys", V4KEYS, "--now", NOW]);
    // La ligne action existe, sur UNE ligne, entièrement échappée :
    // newline affiché backslash-n, ESC affiché backslash-u001b.
    expect(r.out).toContain("action: a\\nb\\u001b[2J (not authenticated)\n");
    // Aucun octet brut hostile : ni saut de ligne interne, ni ESC.
    expect(r.out).not.toContain("a\nb");
    expect(r.out).not.toContain("\x1b");
  });

  it("bell, DEL et contrôle C1 : échappés en \\u00XX", () => {
    const hostile = hostileV4("x\\u0007y\\u007fz\\u0085");
    const r = run([tempFile(hostile), "--keys", V4KEYS, "--now", NOW]);
    expect(r.out).toContain(
      "action: x\\u0007y\\u007fz\\u0085 (not authenticated)\n",
    );
    // Aucun octet de contrôle brut ne survit dans la sortie.
    expect(r.out).not.toMatch(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/);
  });
});
describe("échappement étendu : catégories Cf, Zl, Zp, Cs (pas seulement Cc)", () => {
  it("U+202E (inversion de sens) dans action v4 : échappé", () => {
    const hostile = hostileV4("x\\u202ey");
    const r = run([tempFile(hostile), "--keys", V4KEYS, "--now", NOW]);
    expect(r.out).toContain("action: x\\u202ey (not authenticated)\n");
    expect(r.out).not.toContain("\u202e");
  });

  it("U+2028 et U+2029 (séparateurs de ligne/paragraphe) : échappés", () => {
    const hostile = hostileV4("x\\u2028y\\u2029z");
    const r = run([tempFile(hostile), "--keys", V4KEYS, "--now", NOW]);
    expect(r.out).toContain("action: x\\u2028y\\u2029z (not authenticated)\n");
  });

  it("U+200B, U+200E, U+FEFF (invisibles/format) : échappés", () => {
    const hostile = hostileV4("x\\u200by\\ufeffz\\u2066w");
    const r = run([tempFile(hostile), "--keys", V4KEYS, "--now", NOW]);
    expect(r.out).toContain(
      "action: x\\u200by\\ufeffz\\u2066w (not authenticated)\n",
    );
  });

  it("caractère de tag astral U+E0001 : échappé hors BMP", () => {
    const hostile = hostileV4("x\\udb40\\udc01y");
    const r = run([tempFile(hostile), "--keys", V4KEYS, "--now", NOW]);
    expect(r.out).toContain("action: x\\u{e0001}y (not authenticated)\n");
  });

  it("demi-paire de substitution isolée (Cs) : échappée", () => {
    const hostile = hostileV4("x\\ud800y");
    const r = run([tempFile(hostile), "--keys", V4KEYS, "--now", NOW]);
    expect(r.out).toContain("action: x\\ud800y (not authenticated)\n");
  });

  it("proof_id porteur de U+202E : échappé lui aussi", () => {
    const text = readFileSync(V4, "utf8");
    // le proof_id de l'enveloppe v4 — insertion textuelle d'un
    // caractère de format dans la valeur.
    const hostile = text.replace(
      /"proof_id": "(ggp_[^"]+)"/,
      '"proof_id": "$1\\u202e"',
    );
    expect(hostile).not.toBe(text);
    const r = run([tempFile(hostile), "--keys", V4KEYS, "--now", NOW]);
    expect(r.out).not.toContain("\u202e");
    expect(r.out).toContain("\\u202e");
  });
});
