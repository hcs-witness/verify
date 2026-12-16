#!/usr/bin/env node
import { readFileSync } from "node:fs";

import { escapeDisplay } from "./display.js";
import {
  DuplicateMemberError,
  parseStrictJson,
  StrictJsonError,
} from "./strict-json.js";

import { runReportCli } from "./presencebench/report-cli.js";
import {
  verifyDocument,
  type DocumentErrorCode,
  type Verdict,
  type VerificationReport,
  type VerifyDocumentOptions,
} from "./document.js";
import {
  isProof,
  isProofV4,
  isWitnessBundle,
  type Proof,
  type ProofV4,
} from "./schema.js";

const USAGE =
  "Usage: hcs-witness-verify <proof-or-bundle.json> --keys <keys.json> " +
  "[--now <rfc3339>] [--expected-keyset-sha256 <hex>] " +
  "[--action <text> --context <context.json> --display <text>] " +
  "[--tenant <tenant-id>] [--require-approved] [--max-age <seconds>] " +
  "[--envelope-only] [--require-anchor] [--json] " +
  "[--attestations <attestations.json>] [--anchor-keys <anchor-keys.json>] " +
  "[--strict] [--grace-hours <n>] [--expected-anchor-keyset-sha256 <hex>] " +
  "[--compare-keys <keys.json>] [--compare-anchor-keys <anchor-keys.json>] " +
  "[--key-origin <pinned|publication|export_snapshot>] " +
  "[--anchor-key-origin <pinned|publication|export_snapshot>] " +
  "[--block-header <hex|path.json>] [--block-header-origin <pinned|publication|export_snapshot>]";

class UsageError extends Error {}

interface CliArgs {
  proof: string;
  keys: string;
  now?: Date;
  expectedKeysetSha256?: string;
  action?: string;
  context?: string;
  display?: string;
  tenant?: string;
  requireApproved: boolean;
  maxAgeSeconds?: number;
  envelopeOnly: boolean;
  requireAnchor: boolean;
  json: boolean;
  attestations?: string;
  anchorKeys?: string;
  strict: boolean;
  graceHours?: number;
  expectedAnchorKeysetSha256?: string;
  compareKeys?: string;
  compareAnchorKeys?: string;
  keyOrigin?: "pinned" | "publication" | "export_snapshot";
  anchorKeyOrigin?: "pinned" | "publication" | "export_snapshot";
  blockHeader?: string;
  blockHeaderOrigin?: "pinned" | "publication" | "export_snapshot";
}

function parseOrigin(
  value: string,
  flag: string,
): "pinned" | "publication" | "export_snapshot" {
  if (
    value === "pinned" ||
    value === "publication" ||
    value === "export_snapshot"
  ) {
    return value;
  }
  throw new UsageError(`invalid ${flag} value`);
}

function parseArgs(args: string[]): CliArgs {
  const out: CliArgs = {
    proof: "",
    keys: "",
    requireApproved: false,
    envelopeOnly: false,
    requireAnchor: false,
    json: false,
    strict: false,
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
    } else if (a === "--tenant") {
      out.tenant = next(i, a);
      i += 1;
    } else if (a === "--require-approved") {
      out.requireApproved = true;
    } else if (a === "--max-age") {
      const raw = next(i, a);
      const value = Number(raw);
      if (!Number.isFinite(value) || value <= 0 || value > 3600) {
        throw new UsageError("invalid --max-age value");
      }
      out.maxAgeSeconds = value;
      i += 1;
    } else if (a === "--envelope-only") {
      out.envelopeOnly = true;
    } else if (a === "--require-anchor") {
      out.requireAnchor = true;
    } else if (a === "--json") {
      out.json = true;
    } else if (a === "--attestations") {
      out.attestations = next(i, a);
      i += 1;
    } else if (a === "--anchor-keys") {
      out.anchorKeys = next(i, a);
      i += 1;
    } else if (a === "--strict") {
      out.strict = true;
    } else if (a === "--grace-hours") {
      const raw = next(i, a);
      const value = Number(raw);
      if (!Number.isFinite(value) || value <= 0 || value > 24 * 365) {
        throw new UsageError("invalid --grace-hours value");
      }
      out.graceHours = value;
      i += 1;
    } else if (a === "--expected-anchor-keyset-sha256") {
      out.expectedAnchorKeysetSha256 = next(i, a);
      i += 1;
    } else if (a === "--compare-keys") {
      out.compareKeys = next(i, a);
      i += 1;
    } else if (a === "--compare-anchor-keys") {
      out.compareAnchorKeys = next(i, a);
      i += 1;
    } else if (a === "--key-origin") {
      out.keyOrigin = parseOrigin(next(i, a), a);
      i += 1;
    } else if (a === "--anchor-key-origin") {
      out.anchorKeyOrigin = parseOrigin(next(i, a), a);
      i += 1;
    } else if (a === "--block-header") {
      out.blockHeader = next(i, a);
      i += 1;
    } else if (a === "--block-header-origin") {
      out.blockHeaderOrigin = parseOrigin(next(i, a), a);
      i += 1;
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

function loadBlockHeader(value: string, integrity?: InputIntegrity): string {
  if (/^[0-9a-fA-F]{160}$/.test(value)) {
    return value;
  }
  let raw: string;
  try {
    raw = readFileSync(value, "utf8").trim();
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new UsageError(`cannot load block header ${value}: ${detail}`);
  }
  if (/^[0-9a-fA-F]{160}$/.test(raw)) {
    return raw;
  }
  let loaded: unknown;
  try {
    loaded = parseStrictJson(raw);
  } catch (error) {
    if (error instanceof DuplicateMemberError) {
      integrity?.duplicates.push(`block header: ${error.member}`);
      try {
        loaded = JSON.parse(raw);
      } catch {
        throw new UsageError(
          "--block-header must be 160 hex chars or a file containing one",
        );
      }
    } else {
      throw new UsageError(
        "--block-header must be 160 hex chars or a file containing one",
      );
    }
  }
  if (typeof loaded === "string" && /^[0-9a-fA-F]{160}$/.test(loaded)) {
    return loaded;
  }
  if (
    typeof loaded === "object" &&
    loaded !== null &&
    typeof (loaded as { header?: unknown }).header === "string"
  ) {
    return (loaded as { header: string }).header;
  }
  throw new UsageError(
    "--block-header must be 160 hex chars or a file containing one",
  );
}

interface InputIntegrity {
  readonly duplicates: string[];
}

/**
 * Lecture stricte (RFC 8785 impose I-JSON) : tout nom de membre en
 * double, comparé après décodage des échappements, est collecté — le
 * verdict sera INVALID avec DUPLICATE_MEMBER quelle que soit la suite.
 * Le contenu est alors relu par JSON.parse (dernier gagne,
 * déterministe) uniquement pour produire un rapport riche ; il ne peut
 * plus jamais être VALID.
 */
function loadJson(path: string, integrity?: InputIntegrity): unknown {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new UsageError(`cannot load JSON file ${path}: ${detail}`);
  }
  try {
    return parseStrictJson(raw);
  } catch (error) {
    if (error instanceof DuplicateMemberError) {
      integrity?.duplicates.push(`${path}: ${error.member}`);
      // Le doublon a été rencontré avant la malformation : la relecture
      // peut lever à son tour — refus d'usage, jamais d'erreur interne.
      try {
        return JSON.parse(raw);
      } catch (parseError) {
        const detail =
          parseError instanceof Error ? parseError.message : String(parseError);
        throw new UsageError(`cannot load JSON file ${path}: ${detail}`);
      }
    }
    if (error instanceof StrictJsonError) {
      throw new UsageError(`cannot load JSON file ${path}: ${error.message}`);
    }
    const detail = error instanceof Error ? error.message : String(error);
    throw new UsageError(`cannot load JSON file ${path}: ${detail}`);
  }
}

function exitCode(verdict: "VALID" | "INVALID" | "INCONCLUSIVE"): number {
  if (verdict === "VALID") return 0;
  if (verdict === "INVALID") return 1;
  return 2;
}

type StatelessPolicyErrorCode =
  | "NOT_APPROVED"
  | "TENANT_MISMATCH"
  | "MEMBER_NOT_APPROVED"
  | "PROOF_TOO_OLD"
  | "ISSUED_IN_FUTURE";

type CliVerificationReport = Omit<VerificationReport, "verdict" | "errors"> & {
  readonly verdict: Verdict;
  readonly errors: readonly (DocumentErrorCode | StatelessPolicyErrorCode)[];
};

interface PolicyTarget {
  readonly topLevel: Proof | ProofV4;
  readonly members: readonly Proof[];
}

function policyTarget(
  document: unknown,
  report: Pick<VerificationReport, "input_kind">,
): PolicyTarget | null {
  if (report.input_kind === "proof" && isProof(document)) {
    return { topLevel: document, members: [] };
  }
  if (report.input_kind === "v4_envelope" && isProofV4(document)) {
    return { topLevel: document, members: [] };
  }
  if (report.input_kind !== "v4_bundle" || !isWitnessBundle(document)) {
    return null;
  }
  const members: Proof[] = [];
  for (const member of document.members) {
    if (!isProof(member)) return null;
    members.push(member);
  }
  return { topLevel: document.envelope, members };
}

function statelessPolicyErrors(
  document: unknown,
  report: VerificationReport,
  opts: CliArgs,
): StatelessPolicyErrorCode[] {
  if (report.errors.length > 0) return [];
  const target = policyTarget(document, report);
  if (target === null) return [];
  const errors: StatelessPolicyErrorCode[] = [];
  if (opts.tenant !== undefined) {
    if (
      target.topLevel.tenant_id !== opts.tenant ||
      target.members.some((member) => member.tenant_id !== opts.tenant)
    ) {
      errors.push("TENANT_MISMATCH");
    }
  }
  if (opts.requireApproved) {
    if (target.topLevel.decision !== "approved") errors.push("NOT_APPROVED");
    if (target.members.some((member) => member.decision !== "approved")) {
      errors.push("MEMBER_NOT_APPROVED");
    }
  }
  if (opts.maxAgeSeconds !== undefined) {
    const nowMs = (opts.now ?? new Date()).getTime();
    const issuedMs = Date.parse(target.topLevel.issued_at);
    if (nowMs - issuedMs > opts.maxAgeSeconds * 1000) {
      errors.push("PROOF_TOO_OLD");
    }
    if (issuedMs > nowMs + 60_000) {
      errors.push("ISSUED_IN_FUTURE");
    }
  }
  return errors;
}

function applyStatelessPolicy(
  document: unknown,
  report: VerificationReport,
  opts: CliArgs,
): CliVerificationReport {
  const policyErrors = statelessPolicyErrors(document, report, opts);
  if (policyErrors.length === 0) return report;
  return {
    ...report,
    verdict: "INVALID",
    errors: [...new Set([...report.errors, ...policyErrors])],
  };
}

function authenticityState(
  report: CliVerificationReport,
):
  | "authentic"
  | "confirming"
  | "not_authentic"
  | "undetermined (unsupported version)" {
  if (report.errors.includes("UNSUPPORTED_VERSION")) {
    return "undetermined (unsupported version)";
  }
  if (!report.authentic) return "not_authentic";
  if (
    report.errors.includes("ANCHOR_UNCONFIRMED") ||
    report.inconclusive.includes("ANCHOR_UNCONFIRMED")
  ) {
    return "confirming";
  }
  return "authentic";
}

if (process.argv.at(2) === "verify-report") {
  runReportCli(process.argv.slice(3));
} else
  try {
    const opts = parseArgs(process.argv.slice(2));
    const integrity: InputIntegrity = { duplicates: [] };
    const document = loadJson(opts.proof, integrity);
    const keys = loadJson(opts.keys, integrity);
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
      ...(opts.attestations === undefined
        ? {}
        : {
            attestations: loadJson(
              opts.attestations,
              integrity,
            ) as readonly unknown[],
          }),
      ...(opts.anchorKeys === undefined
        ? {}
        : { anchorKeys: loadJson(opts.anchorKeys, integrity) }),
      ...(opts.strict ? { strict: true } : {}),
      ...(opts.graceHours === undefined
        ? {}
        : { batchSigGraceMs: opts.graceHours * 3600 * 1000 }),
      ...(opts.expectedAnchorKeysetSha256 === undefined
        ? {}
        : { expectedAnchorKeysetSha256: opts.expectedAnchorKeysetSha256 }),
      ...(opts.compareKeys === undefined
        ? {}
        : { comparisonKeyset: loadJson(opts.compareKeys, integrity) }),
      ...(opts.compareAnchorKeys === undefined
        ? {}
        : {
            comparisonAnchorKeyset: loadJson(opts.compareAnchorKeys, integrity),
          }),
      ...(opts.blockHeader === undefined
        ? {}
        : { blockHeader: loadBlockHeader(opts.blockHeader, integrity) }),
      ...(opts.blockHeaderOrigin === undefined
        ? {}
        : { blockHeaderOrigin: opts.blockHeaderOrigin }),
      ...(opts.keyOrigin === undefined ? {} : { keyOrigin: opts.keyOrigin }),
      ...(opts.anchorKeyOrigin === undefined
        ? {}
        : { anchorKeyOrigin: opts.anchorKeyOrigin }),
      ...(opts.action === undefined
        ? {}
        : {
            binding: {
              action: opts.action,
              context: loadJson(opts.context ?? "", integrity) as Record<
                string,
                unknown
              >,
              displayText: opts.display ?? "",
            },
          }),
    };
    const verificationReport = verifyDocument(document, keys, verifyOpts);
    let report = applyStatelessPolicy(document, verificationReport, opts);
    if (integrity.duplicates.length > 0) {
      report = {
        ...report,
        verdict: "INVALID",
        errors: [
          "DUPLICATE_MEMBER",
          ...report.errors.filter((e) => e !== "DUPLICATE_MEMBER"),
        ],
      };
    }

    if (opts.json) {
      process.stdout.write(`${JSON.stringify(report)}\n`);
    } else {
      process.stdout.write(
        `proof_id: ${escapeDisplay(report.proof_id ?? "unknown")}\n`,
      );
      const decisionTarget = policyTarget(document, report);
      // La mention « (not authenticated) » suit les valeurs dès que
      // l'authenticité affichée n'est pas « authentic » — le lecteur ne
      // doit jamais croire vérifié ce qui ne l'est pas.
      const authMention =
        authenticityState(report) === "authentic" ? "" : " (not authenticated)";
      if (decisionTarget !== null) {
        if (typeof decisionTarget.topLevel.decision === "string") {
          process.stdout.write(
            `decision: ${escapeDisplay(decisionTarget.topLevel.decision)}${authMention}\n`,
          );
        }
        if (typeof decisionTarget.topLevel.action === "string") {
          process.stdout.write(
            `action: ${escapeDisplay(decisionTarget.topLevel.action)}${authMention}\n`,
          );
        }
      }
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
      process.stdout.write(`authenticity: ${authenticityState(report)}\n`);
      if (report.errors.includes("UNSUPPORTED_VERSION")) {
        process.stdout.write(
          "note: document version too recent for this verifier - upgrade, never conclude forgery\n",
        );
      }
      const closesAt = report.execution_window.closes_at;
      process.stdout.write(
        `execution_window: ${report.execution_window.state}${
          closesAt === null ? "" : ` (closes at ${closesAt})`
        }\n`,
      );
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
        process.stdout.write("scope: envelope-only - members not verified\n");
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
          `presence: measured, not yet rated (challenge: ${escapeDisplay(
            p.challenge?.kind ?? "unknown",
          )}${synced ? ", synced passkey" : ""})\n`,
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
            `anchor: pending (${report.anchor.pending_calendars.map(escapeDisplay).join(", ")})\n`,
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
      if (report.batch_signature.evaluated) {
        const bs = report.batch_signature;
        process.stdout.write(`batch_signature: ${bs.status}\n`);
        if (bs.batch_id !== null) {
          process.stdout.write(
            `batch_signature: batch ${escapeDisplay(bs.batch_id)}\n`,
          );
        }
      }
      process.stdout.write(
        `keys: proof=${report.keys.proof_keyset_origin} anchor=${report.keys.anchor_keyset_origin} block_header=${report.keys.block_header_origin}\n`,
      );
      if (report.keys.comparison !== "not_compared") {
        process.stdout.write(`keys: comparison ${report.keys.comparison}\n`);
      }
      for (const warning of report.warnings) {
        process.stdout.write(`warning: ${escapeDisplay(warning)}\n`);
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
      process.stdout.write(
        `${escapeDisplay(message)}\n${usage ? `${USAGE}\n` : ""}`,
      );
    }
    process.exit(3);
  }
