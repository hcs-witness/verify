import { execFileSync } from "node:child_process";
import { writeFileSync, mkdtempSync } from "node:fs";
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

describe("hcs-witness-verify CLI (network blocked)", () => {
  it("exit 0 on the valid proof", () => {
    const r = run([
      "test/vectors/proof-v1-valid.json",
      "--keys",
      "test/vectors/keys-test.json",
    ]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("VALID");
  });

  it("exit 1 on a tampered proof", () => {
    const dir = mkdtempSync(join(tmpdir(), "ggv-"));
    const tampered = join(dir, "tampered.json");
    const proof = JSON.parse(
      execFileSync("cat", ["test/vectors/proof-v1-valid.json"], {
        encoding: "utf8",
      }),
    ) as { decision: string };
    proof.decision = "denied";
    writeFileSync(tampered, JSON.stringify(proof));
    const r = run([tampered, "--keys", "test/vectors/keys-test.json"]);
    expect(r.code).toBe(1);
  });

  it("exit 3 on a missing file", () => {
    const r = run([
      "does-not-exist.json",
      "--keys",
      "test/vectors/keys-test.json",
    ]);
    expect(r.code).toBe(3);
  });

  it("emits the versioned verification report with --json", () => {
    const r = run([
      "test/vectors/proof-v1-valid.json",
      "--keys",
      "test/vectors/keys-test.json",
      "--json",
    ]);
    expect(r.code).toBe(0);
    const parsed = JSON.parse(r.out) as {
      report_version: number;
      verdict: string;
      input_kind: string;
    };
    expect(parsed.report_version).toBe(1);
    expect(parsed.verdict).toBe("VALID");
    expect(parsed.input_kind).toBe("proof");
  });
});

/* ------------------------------------------------------------------ */
/* V1.3 : épinglage du jeu de clés + liaison preuve/action             */
/* ------------------------------------------------------------------ */

import { createHash } from "node:crypto";
import { canonicalBytes, keysetSha256 } from "../src/index.js";
import { makeTestSigners, signTestProof } from "./helpers/signer.js";
import type { UnsignedProof } from "../src/index.js";

const BOUND_ACTION = "armoury.firearm.release";
const BOUND_CONTEXT = { room: "vault-7", ticket: 42 };
const BOUND_DISPLAY = "Release firearm to operator-42";

function boundFixture(decision: "approved" | "denied" = "approved"): {
  proofPath: string;
  keysPath: string;
  contextPath: string;
} {
  const dev = makeTestSigners();
  const sha = (b: Uint8Array) =>
    Buffer.from(createHash("sha256").update(b).digest()).toString("hex");
  const unsigned = {
    v: 1,
    proof_id: "ggp_01ARZ3NDEKTSV4RRFFQ69G5FAV",
    tenant_id: "tnt_01ARZ3NDEKTSV4RRFFQ69G5FAW",
    approval_id: "apr_01ARZ3NDEKTSV4RRFFQ69G5FAX",
    action: BOUND_ACTION,
    subject_ref: "operator-42",
    context_sha256: sha(canonicalBytes(BOUND_CONTEXT)),
    display_sha256: sha(
      new TextEncoder().encode(BOUND_DISPLAY.normalize("NFC")),
    ),
    decision,
    human_factor: {
      method: "webauthn",
      user_verified: true,
      credential_id_sha256: "b".repeat(64),
      authenticator_aaguid: "3f6b0f42-3d5a-4b8e-9c1d-2e4f5a6b7c8d",
    },
    issued_at: "2026-01-01T00:00:00Z",
    expires_at: "2030-01-01T00:00:00Z",
  } as unknown as UnsignedProof;
  const signed = signTestProof(unsigned, dev);
  const dir = mkdtempSync(join(tmpdir(), "ggv-bound-"));
  const proofPath = join(dir, "proof.json");
  const keysPath = join(dir, "keys.json");
  const contextPath = join(dir, "context.json");
  writeFileSync(proofPath, JSON.stringify(signed));
  writeFileSync(keysPath, JSON.stringify(dev.keyset()));
  writeFileSync(contextPath, JSON.stringify(BOUND_CONTEXT));
  return { proofPath, keysPath, contextPath };
}

describe("hcs-witness-verify CLI - V1.3", () => {
  it("accepts a v:2 proof", () => {
    const r = run([
      "test/vectors/proof-v2-anchored.json",
      "--keys",
      "test/vectors/keys-local.json",
    ]);
    expect(r.code).toBe(0);
  });

  it("exit 0 when --expected-keyset-sha256 matches", () => {
    const { proofPath, keysPath } = boundFixture();
    const keysetJson: unknown = JSON.parse(
      execFileSync("cat", [keysPath], { encoding: "utf8" }),
    );
    const pin = keysetSha256(keysetJson);
    const r = run([
      proofPath,
      "--keys",
      keysPath,
      "--expected-keyset-sha256",
      pin,
    ]);
    expect(r.code).toBe(0);
  });

  it("exit 1 with KEYSET_PIN_MISMATCH on a wrong pin", () => {
    const { proofPath, keysPath } = boundFixture();
    const r = run([
      proofPath,
      "--keys",
      keysPath,
      "--expected-keyset-sha256",
      "0".repeat(64),
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("KEYSET_PIN_MISMATCH");
  });

  it("exit 3 when binding options are incomplete", () => {
    const { proofPath, keysPath } = boundFixture();
    const r = run([proofPath, "--keys", keysPath, "--action", BOUND_ACTION]);
    expect(r.code).toBe(3);
  });

  it("exit 0 when action/context/display all match", () => {
    const { proofPath, keysPath, contextPath } = boundFixture();
    const r = run([
      proofPath,
      "--keys",
      keysPath,
      "--action",
      BOUND_ACTION,
      "--context",
      contextPath,
      "--display",
      BOUND_DISPLAY,
    ]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("binding: OK");
  });

  it("exit 1 with an explicit message on action mismatch", () => {
    const { proofPath, keysPath, contextPath } = boundFixture();
    const r = run([
      proofPath,
      "--keys",
      keysPath,
      "--action",
      "armoury.firearm.seize",
      "--context",
      contextPath,
      "--display",
      BOUND_DISPLAY,
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("ACTION_MISMATCH");
  });

  it("exit 1 on context mismatch", () => {
    const { proofPath, keysPath } = boundFixture();
    const dir = mkdtempSync(join(tmpdir(), "ggv-ctx-"));
    const badContext = join(dir, "context.json");
    writeFileSync(badContext, JSON.stringify({ room: "vault-8" }));
    const r = run([
      proofPath,
      "--keys",
      keysPath,
      "--action",
      BOUND_ACTION,
      "--context",
      badContext,
      "--display",
      BOUND_DISPLAY,
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("CONTEXT_MISMATCH");
  });

  it("exit 1 on display mismatch", () => {
    const { proofPath, keysPath, contextPath } = boundFixture();
    const r = run([
      proofPath,
      "--keys",
      keysPath,
      "--action",
      BOUND_ACTION,
      "--context",
      contextPath,
      "--display",
      "Release firearm to operator-99",
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("DISPLAY_MISMATCH");
  });
});

describe("hcs-witness-verify CLI - V1.6 assurance coherence", () => {
  it("exit 1 with the reason on an inconsistent v3 proof", () => {
    const dev = makeTestSigners();
    const raw = JSON.parse(
      execFileSync("cat", ["test/vectors/proof-v3-valid.json"], {
        encoding: "utf8",
      }),
    ) as Record<string, unknown>;
    delete raw.sig;
    const signed = signTestProof(
      {
        ...raw,
        human_factor: {
          ...(raw.human_factor as Record<string, unknown>),
          confirmed_at: null,
        },
      } as unknown as UnsignedProof,
      dev,
    );
    const dir = mkdtempSync(join(tmpdir(), "ggv-v16-"));
    const proofPath = join(dir, "proof.json");
    const keysPath = join(dir, "keys.json");
    writeFileSync(proofPath, JSON.stringify(signed));
    writeFileSync(keysPath, JSON.stringify(dev.keyset()));
    const r = run([proofPath, "--keys", keysPath]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("ASSURANCE_INCONSISTENT");
    expect(r.out).toContain("enrollment_confirmed_but_confirmed_at_null");
  });
});

describe("hcs-witness-verify CLI - v4 verdicts", () => {
  const NOW = "2026-12-01T10:30:00.000Z";

  function args(file: string): string[] {
    return [file, "--keys", "test/vectors/v4/keys-v4-test.json", "--now", NOW];
  }

  it("exit 0 VALID on a complete valid v4 bundle", () => {
    const r = run(args("test/vectors/v4/valid-approved-2of2.json"));
    expect(r.code).toBe(0);
    expect(r.out).toContain("status: VALID");
  });

  it("exit 1 INVALID on an invalid v4 bundle", () => {
    const r = run(args("test/vectors/v4/invalid-member-sha256.json"));
    expect(r.code).toBe(1);
    expect(r.out).toContain("MEMBER_SHA256_MISMATCH");
  });

  it("exit 2 INCONCLUSIVE with --envelope-only and says members are not verified", () => {
    const r = run([
      ...args("test/vectors/v4/valid-approved-2of2.json"),
      "--envelope-only",
    ]);
    expect(r.code).toBe(2);
    expect(r.out).toContain("status: INCONCLUSIVE");
    expect(r.out).toContain("MEMBERS_NOT_VERIFIED");
    expect(r.out).toContain("envelope-only");
  });

  it("exit 2 MEMBERS_REQUIRED on a v4 envelope without members", () => {
    const dir = mkdtempSync(join(tmpdir(), "ggv-v4-env-"));
    const envelopePath = join(dir, "envelope.json");
    const bundle = JSON.parse(
      execFileSync("cat", ["test/vectors/v4/valid-approved-2of2.json"], {
        encoding: "utf8",
      }),
    ) as { envelope: unknown };
    writeFileSync(envelopePath, JSON.stringify(bundle.envelope));
    const r = run(args(envelopePath));
    expect(r.code).toBe(2);
    expect(r.out).toContain("MEMBERS_REQUIRED");
  });

  it("exit 1 ANCHOR_REQUIRED with --require-anchor and no anchor", () => {
    const r = run([
      ...args("test/vectors/v4/valid-approved-2of2.json"),
      "--require-anchor",
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("ANCHOR_REQUIRED");
  });

  it("stable JSON report for a v4 bundle", () => {
    const r = run([
      ...args("test/vectors/v4/valid-approved-2of2.json"),
      "--json",
    ]);
    expect(r.code).toBe(0);
    const parsed = JSON.parse(r.out) as {
      report_version: number;
      verdict: string;
      input_kind: string;
      errors: string[];
      inconclusive: string[];
      members: { checked: boolean; count: number };
      anchor: { status: string };
      binding: { status: string };
    };
    expect(parsed).toMatchObject({
      report_version: 1,
      verdict: "VALID",
      input_kind: "v4_bundle",
      errors: [],
      inconclusive: [],
      members: { checked: true, count: 2 },
      anchor: { status: "absent" },
      binding: { status: "not_checked" },
    });
  });
});

describe("hcs-witness-verify CLI - contrôles sans état A1", () => {
  const TENANT = "tnt_01ARZ3NDEKTSV4RRFFQ69G5FAW";

  it("exit 0 when --tenant matches the proof tenant", () => {
    const { proofPath, keysPath } = boundFixture();
    const r = run([proofPath, "--keys", keysPath, "--tenant", TENANT]);
    expect(r.code).toBe(0);
  });

  it("exit 1 with TENANT_MISMATCH when --tenant differs", () => {
    const { proofPath, keysPath } = boundFixture();
    const r = run([
      proofPath,
      "--keys",
      keysPath,
      "--tenant",
      "tnt_01ARZ3NDEKTSV4RRFFQ69G5FA0",
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("TENANT_MISMATCH");
  });

  it("exit 1 with NOT_APPROVED for a valid denial with --require-approved", () => {
    const { proofPath, keysPath } = boundFixture("denied");
    const r = run([proofPath, "--keys", keysPath, "--require-approved"]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("NOT_APPROVED");
  });

  it("exit 1 with PROOF_TOO_OLD beyond --max-age at --now", () => {
    const { proofPath, keysPath } = boundFixture();
    const r = run([
      proofPath,
      "--keys",
      keysPath,
      "--now",
      "2026-01-01T00:10:01Z",
      "--max-age",
      "300",
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("PROOF_TOO_OLD");
  });

  it("exit 1 with ISSUED_IN_FUTURE beyond the tolerated clock skew", () => {
    const { proofPath, keysPath } = boundFixture();
    const r = run([
      proofPath,
      "--keys",
      keysPath,
      "--now",
      "2025-12-31T23:58:00Z",
      "--max-age",
      "300",
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("ISSUED_IN_FUTURE");
  });

  it("exit 3 on a non-positive --max-age", () => {
    const { proofPath, keysPath } = boundFixture();
    const r = run([proofPath, "--keys", keysPath, "--max-age", "0"]);
    expect(r.code).toBe(3);
  });
});

describe("hcs-witness-verify CLI - ADR 0073", () => {
  it("affiche authentic et la fenêtre ouverte pour une preuve authentique", () => {
    const { proofPath, keysPath } = boundFixture();
    const r = run([
      proofPath,
      "--keys",
      keysPath,
      "--now",
      "2026-01-01T00:00:00Z",
    ]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("authenticity: authentic");
    expect(r.out).toContain(
      "execution_window: open (closes at 2030-01-01T00:00:00Z)",
    );
  });

  it("affiche authentic avec une fenêtre close pour PROOF_EXPIRED", () => {
    const { proofPath, keysPath } = boundFixture();
    const r = run([
      proofPath,
      "--keys",
      keysPath,
      "--now",
      "2030-01-01T00:00:01Z",
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("authenticity: authentic");
    expect(r.out).toContain(
      "execution_window: closed (closes at 2030-01-01T00:00:00Z)",
    );
  });

  it("affiche confirming pour une ancre encore en attente", () => {
    const dir = mkdtempSync(join(tmpdir(), "ggv-pending-"));
    const proofPath = join(dir, "proof.json");
    const proof = JSON.parse(
      execFileSync("cat", ["test/vectors/proof-v2-anchored.json"], {
        encoding: "utf8",
      }),
    ) as { anchor?: { ots?: string } };
    if (proof.anchor !== undefined) delete proof.anchor.ots;
    writeFileSync(proofPath, JSON.stringify(proof));
    const r = run([proofPath, "--keys", "test/vectors/keys-local.json"]);
    expect(r.code).toBe(2);
    expect(r.out).toContain("authenticity: confirming");
  });

  it("affiche not_authentic quand une vérification d'authenticité échoue", () => {
    const r = run([
      "test/vectors/v4/invalid-member-sha256.json",
      "--keys",
      "test/vectors/v4/keys-v4-test.json",
      "--now",
      "2026-12-01T10:30:00.000Z",
    ]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("authenticity: not_authentic");
  });

  it("--json contient authentic et execution_window sans changer le code de sortie", () => {
    const r = run([
      "test/vectors/v4/valid-approved-2of2.json",
      "--keys",
      "test/vectors/v4/keys-v4-test.json",
      "--now",
      "2026-12-01T10:30:00.000Z",
      "--json",
    ]);
    expect(r.code).toBe(0);
    const parsed = JSON.parse(r.out) as {
      authentic: boolean;
      execution_window: { state: string; closes_at: string };
    };
    expect(parsed.authentic).toBe(true);
    expect(parsed.execution_window).toEqual({
      state: "open",
      closes_at: "2026-12-01T11:00:00.000Z",
    });
  });
});
