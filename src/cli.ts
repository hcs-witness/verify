#!/usr/bin/env node
import { readFileSync } from "node:fs";

import { verifyDocument, type VerifyDocumentOptions } from "./document.js";

const USAGE =
  "Usage: hcs-witness-verify <proof-or-bundle.json> --keys <keys.json> " +
  "[--now <rfc3339>] [--expected-keyset-sha256 <hex>] " +
  "[--action <text> --context <context.json> --display <text>] " +
  "[--envelope-only] [--require-anchor] [--json]";

class UsageError extends Error {}

interface CliArgs {
  proof: string;
  keys: string;
  now?: Date;
  expectedKeysetSha256?: string;
  action?: string;
  context?: string;
  display?: string;
  envelopeOnly: boolean;
  requireAnchor: boolean;
  json: boolean;
}

function parseArgs(args: string[]): CliArgs {
  const out: CliArgs = {
    proof: "",
    keys: "",
    envelopeOnly: false,
    requireAnchor: false,
    json: false,
  };
  let proof: string | undefined;
  const next = (i: number, flag: string): string => {
    const v = args.at(i + 1);
    if (v === undefined) throw new UsageError(`missing value for ${flag}`);
    return v;
  };
  for (let i = 0; i < args.length; i += 1) {
    const a = args.at(i);
    if (a === "--keys") {
      out.keys = next(i, a);
      i += 1;
    } else if (a === "--now") {
      const t = Date.parse(next(i, a));
      if (Number.isNaN(t)) throw new UsageError("invalid --now value");
      out.now = new Date(t);
      i += 1;
    } else if (a === "--expected-keyset-sha256") {
      out.expectedKeysetSha256 = next(i, a);
      i += 1;
    } else if (a === "--action") {
      out.action = next(i, a);
      i += 1;
    } else if (a === "--context") {
      out.context = next(i, a);
      i += 1;
    } else if (a === "--display") {
      out.display = next(i, a);
      i += 1;
    } else if (a === "--envelope-only") {
      out.envelopeOnly = true;
    } else if (a === "--require-anchor") {
      out.requireAnchor = true;
    } else if (a === "--json") {
      out.json = true;
    } else if (a?.startsWith("-")) {
      throw new UsageError(`unknown option: ${a}`);
    } else if (proof === undefined) {
      proof = a;
    } else {
      throw new UsageError("unexpected extra argument");
    }
  }
  if (proof === undefined || out.keys === "") {
    throw new UsageError("missing arguments");
  }
  out.proof = proof;
  const bindingCount =
    Number(out.action !== undefined) +
    Number(out.context !== undefined) +
    Number(out.display !== undefined);
  if (bindingCount !== 0 && bindingCount !== 3) {
    throw new UsageError(
      "--action, --context and --display must be given together or not at all",
    );
  }
  return out;
}

function loadJson(path: string): unknown {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new UsageError(`cannot load JSON file ${path}: ${detail}`);
  }
}

function exitCode(verdict: "VALID" | "INVALID" | "INCONCLUSIVE"): number {
  if (verdict === "VALID") return 0;
  if (verdict === "INVALID") return 1;
  return 2;
}

try {
  const opts = parseArgs(process.argv.slice(2));
  const document = loadJson(opts.proof);
  const keys = loadJson(opts.keys);
  const obj =
    typeof document === "object" &&
    document !== null &&
    !Array.isArray(document)
      ? (document as Record<string, unknown>)
      : null;
  const isV4Input =
    obj?.v === 4 ||
    obj?.type === "hcs-witness-bundle" ||
    obj?.envelope !== undefined;
  if (opts.envelopeOnly && !isV4Input) {
    throw new UsageError("--envelope-only is only meaningful for v4 input");
  }

  const verifyOpts: VerifyDocumentOptions = {
    ...(opts.now === undefined ? {} : { now: opts.now }),
    ...(opts.expectedKeysetSha256 === undefined
      ? {}
      : { expectedKeysetSha256: opts.expectedKeysetSha256 }),
    ...(opts.envelopeOnly ? { envelopeOnly: true } : {}),
    ...(opts.requireAnchor ? { requireAnchor: true } : {}),
    ...(opts.action === undefined
      ? {}
      : {
          binding: {
            action: opts.action,
            context: loadJson(opts.context ?? "") as Record<string, unknown>,
            displayText: opts.display ?? "",
          },
        }),
  };
  const report = verifyDocument(document, keys, verifyOpts);

  if (opts.json) {
    process.stdout.write(`${JSON.stringify(report)}\n`);
  } else {
    process.stdout.write(`proof_id: ${report.proof_id ?? "unknown"}\n`);
    if (report.verdict === "VALID") {
      process.stdout.write("status: VALID\n");
    } else if (report.verdict === "INVALID") {
      process.stdout.write(
        `status: INVALID (${report.errors.join(", ") || "see errors"})\n`,
      );
    } else {
      process.stdout.write(
        `status: INCONCLUSIVE (${report.inconclusive.join(", ") || "incomplete"})\n`,
      );
    }
    if (report.errors.length > 0 && report.verdict !== "INVALID") {
      process.stdout.write(`errors: ${report.errors.join(", ")}\n`);
    }
    if (report.reasons.length > 0) {
      process.stdout.write(`reasons: ${report.reasons.join(", ")}\n`);
    }
    if (report.errors.includes("PROOF_EXPIRED")) {
      process.stdout.write(
        "note: proof is EXPIRED (signature authenticity intact)\n",
      );
    }
    if (report.input_kind !== "proof") {
      process.stdout.write(`input: ${report.input_kind}\n`);
    }
    if (report.envelope_only) {
      process.stdout.write("scope: envelope-only — members not verified\n");
    }
    if (report.members.checked) {
      process.stdout.write(
        `members: checked (${String(report.members.count)})\n`,
      );
    }

    // Bloc presence : affiché pour information, JAMAIS utilisé pour la
    // validité cryptographique.
    const presence = obj?.presence;
    if (presence !== undefined && presence !== null) {
      const p = presence as {
        challenge?: { kind?: string; completed?: boolean };
        flags?: string[];
      };
      const synced = (p.flags ?? []).includes("synced_passkey");
      process.stdout.write(
        `presence: measured, not yet rated (challenge: ${
          p.challenge?.kind ?? "unknown"
        }${synced ? ", synced passkey" : ""})\n`,
      );
    }

    if (report.anchor.status !== "absent") {
      process.stdout.write(`anchor: ${report.anchor.status}\n`);
      process.stdout.write(
        `anchor: merkle inclusion ${report.anchor.inclusion ? "OK" : "KO"}\n`,
      );
      if (report.anchor.ots_matches_root === false) {
        process.stdout.write("anchor: ots file does NOT attest this root\n");
      }
      if (report.anchor.bitcoin_block_height !== null) {
        process.stdout.write(
          `anchor: bitcoin block ${String(report.anchor.bitcoin_block_height)} (attested by the .ots file)\n`,
        );
      } else if (report.anchor.pending_calendars.length > 0) {
        process.stdout.write(
          `anchor: pending (${report.anchor.pending_calendars.join(", ")})\n`,
        );
      }
      process.stdout.write(
        "note: embedded attestation only; block confirmation is to be done with a node or an explorer\n",
      );
    }
    if (report.binding.status !== "not_checked") {
      process.stdout.write(
        report.binding.status === "match"
          ? "binding: OK\n"
          : `binding: MISMATCH (${report.binding.errors.join(", ")})\n`,
      );
    }
  }
  process.exit(exitCode(report.verdict));
} catch (error) {
  const usage = error instanceof UsageError;
  const detail = error instanceof Error ? error.message : String(error);
  const message = usage ? detail : "internal error";
  if (process.argv.includes("--json")) {
    process.stdout.write(
      `${JSON.stringify({ error: { kind: usage ? "usage" : "internal", message } })}\n`,
    );
  } else {
    process.stdout.write(`${message}\n${usage ? `${USAGE}\n` : ""}`);
  }
  process.exit(3);
}
