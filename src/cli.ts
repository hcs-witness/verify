#!/usr/bin/env node
import { readFileSync, statSync } from "node:fs";

import {
  DuplicateMemberError,
  parseJsonAllowingDuplicateMembers,
  parseStrictJson,
  StrictJsonError,
} from "./strict-json.js";

import { parseStrictRfc3339Utc } from "./date.js";
import { writeOutputLine } from "./output.js";
import { runReportCli } from "./presencebench/report-cli.js";
import {
  verifyDocument,
  type DocumentErrorCode,
  type Verdict,
  type VerificationReport,
  type VerifyDocumentOptions,
} from "./document.js";
import { KEYSET_V2_MAX_BYTES } from "./keyset-v2.js";
import {
  assertValidPresenceKeyEntry,
  type PinnedPresenceKey,
} from "./presence-keys.js";
import {
  isProof,
  isProofV4,
  isWitnessBundle,
  type Proof,
  type ProofV4,
} from "./schema.js";
import {
  isProofV5,
  isProofV6,
  isWitnessBundleV2,
  type ProofV5,
  type ProofV6,
} from "./schema-v5.js";
import { isProofV7, type ProofV7 } from "./schema-v7.js";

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
  "[--block-header <hex|path.json>] [--block-header-origin <pinned|publication|export_snapshot>] " +
  "[--audience <url>] [--presence-key <key.json>] [--require-presence]";

class UsageError extends Error {}

function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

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
  audience?: string;
  presenceKeys: string[];
  requirePresence: boolean;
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
    presenceKeys: [],
    requirePresence: false,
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
      const t = parseStrictRfc3339Utc(next(i, a));
      if (t === null) throw new UsageError("invalid --now value");
      out.now = new Date(t);
      i += 1;
    } else if (a === "--expected-keyset-sha256") {
      const value = next(i, a);
      if (!/^[0-9a-f]{64}$/.test(value)) {
        throw new UsageError("invalid --expected-keyset-sha256 value");
      }
      out.expectedKeysetSha256 = value;
      i += 1;
    } else if (a === "--require-presence") {
      out.requirePresence = true;
    } else if (a === "--presence-key") {
      out.presenceKeys.push(next(i, a));
      i += 1;
    } else if (a === "--audience") {
      const value = next(i, a);
      if (value.length === 0 || value.length > 256) {
        throw new UsageError("invalid --audience value");
      }
      out.audience = value;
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
      const value = next(i, a);
      if (!/^[0-9a-f]{64}$/.test(value)) {
        throw new UsageError("invalid --expected-anchor-keyset-sha256 value");
      }
      out.expectedAnchorKeysetSha256 = value;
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
        loaded = parseJsonAllowingDuplicateMembers(raw);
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
    typeof (loaded as { header?: unknown }).header === "string" &&
    /^[0-9a-fA-F]{160}$/.test((loaded as { header: string }).header)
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
 * Le contenu est alors relu par un parseur itératif qui tolère les
 * doublons (dernier gagne, déterministe) uniquement pour produire un
 * rapport riche ; il ne peut plus jamais être VALID. La limite de
 * profondeur reste celle du parseur strict.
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
      // Le doublon a été rencontré avant une éventuelle malformation ou
      // profondeur excessive : la relecture tolère le doublon pour le
      // rapport riche, mais conserve exactement les bornes strictes.
      try {
        return parseJsonAllowingDuplicateMembers(raw);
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
  readonly topLevel: Proof | ProofV4 | ProofV5 | ProofV6 | ProofV7;
  readonly members: readonly (Proof | ProofV5 | ProofV7)[];
}

function policyTarget(
  document: unknown,
  report: Pick<VerificationReport, "input_kind">,
): PolicyTarget | null {
  if (report.input_kind === "proof") {
    return isProof(document) || isProofV5(document) || isProofV7(document)
      ? { topLevel: document, members: [] }
      : null;
  }
  if (
    report.input_kind === "v4_envelope" ||
    report.input_kind === "v6_envelope"
  ) {
    return isProofV4(document) || isProofV6(document)
      ? { topLevel: document, members: [] }
      : null;
  }
  if (!isWitnessBundle(document) && !isWitnessBundleV2(document)) {
    return null;
  }
  const members: (Proof | ProofV5 | ProofV7)[] = [];
  for (const member of document.members) {
    if (!isProof(member) && !isProofV5(member) && !isProofV7(member))
      return null;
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

if (process.argv.at(2) === "--help" || process.argv.at(2) === "-h") {
  writeOutputLine(USAGE);
} else if (process.argv.at(2) === "verify-report") {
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
    const isEnvelopeInput =
      obj?.v === 4 ||
      obj?.v === 6 ||
      obj?.type === "hcs-witness-bundle" ||
      obj?.envelope !== undefined;
    if (opts.envelopeOnly && !isEnvelopeInput) {
      throw new UsageError(
        "--envelope-only is only meaningful for v4 or v6 input",
      );
    }

    const attestations =
      opts.attestations === undefined
        ? undefined
        : loadJson(opts.attestations, integrity);
    if (attestations !== undefined && !Array.isArray(attestations)) {
      throw new UsageError("--attestations must be a JSON array");
    }
    const bindingContext =
      opts.action === undefined
        ? undefined
        : loadJson(opts.context ?? "", integrity);
    if (bindingContext !== undefined && !isJsonObject(bindingContext)) {
      throw new UsageError("--context must be a JSON object");
    }
    const binding: VerifyDocumentOptions["binding"] =
      opts.action === undefined || bindingContext === undefined
        ? undefined
        : {
            action: opts.action,
            context: bindingContext,
            displayText: opts.display ?? "",
          };

    /* Clés HCS Presence additionnelles : chaque fichier porte une
     *  entrée { kid, jwk, iss } ou un tableau d'entrées, au même
     *  format et sous les mêmes gardes que la liste épinglée. Une
     *  entrée incohérente est rejetée avant toute vérification. */
    const presenceKeys: PinnedPresenceKey[] = [];
    for (const path of opts.presenceKeys) {
      const parsed: unknown = loadJson(path, integrity);
      const entries = Array.isArray(parsed) ? parsed : [parsed];
      for (const entry of entries) {
        try {
          assertValidPresenceKeyEntry(entry, `--presence-key ${path}`);
        } catch (error) {
          throw new UsageError(
            error instanceof Error ? error.message : String(error),
          );
        }
        presenceKeys.push(entry);
      }
    }
    const verifyOpts: VerifyDocumentOptions = {
      ...(opts.now === undefined ? {} : { now: opts.now }),
      ...(opts.expectedKeysetSha256 === undefined
        ? {}
        : { expectedKeysetSha256: opts.expectedKeysetSha256 }),
      ...(opts.envelopeOnly ? { envelopeOnly: true } : {}),
      ...(opts.requireAnchor ? { requireAnchor: true } : {}),
      ...(attestations === undefined ? {} : { attestations }),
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
      ...(binding === undefined ? {} : { binding }),
      ...(opts.audience === undefined
        ? {}
        : { expectedAudiences: [opts.audience] }),
      ...(presenceKeys.length === 0
        ? {}
        : { additionalPresenceKeys: presenceKeys }),
      ...(opts.requirePresence ? { requirePresenceAttestation: true } : {}),
    };
    // Plafond de la liste v2, contrôlé sur les octets du fichier : les
    // entrées d'algorithme inconnu ont un contenu libre.
    const usesKeysetV2 =
      obj?.v === 5 || obj?.v === 6 || obj?.v === 7 || obj?.version === 2;
    const keysTooLarge =
      usesKeysetV2 && statSync(opts.keys).size > KEYSET_V2_MAX_BYTES;
    const verificationReport = verifyDocument(
      document,
      keysTooLarge ? null : keys,
      verifyOpts,
    );
    let report = applyStatelessPolicy(document, verificationReport, opts);
    if (integrity.duplicates.length > 0) {
      report = {
        ...report,
        verdict: "INVALID",
        authentic: false,
        errors: [
          "DUPLICATE_MEMBER",
          ...report.errors.filter((e) => e !== "DUPLICATE_MEMBER"),
        ],
      };
    }

    if (opts.json) {
      writeOutputLine(JSON.stringify(report), true);
    } else {
      writeOutputLine(`proof_id: ${report.proof_id ?? "unknown"}`);
      const decisionTarget = policyTarget(document, report);
      // La mention « (not authenticated) » suit les valeurs dès que les
      // signatures ne sont pas établies. ANCHOR_UNCONFIRMED laisse les
      // signatures vérifiées : seule la confirmation publique du timestamp
      // est encore pendante.
      const authMention = report.authentic ? "" : " (not authenticated)";
      if (decisionTarget !== null) {
        if (typeof decisionTarget.topLevel.decision === "string") {
          writeOutputLine(
            `decision: ${decisionTarget.topLevel.decision}${authMention}`,
          );
        }
        if (typeof decisionTarget.topLevel.action === "string") {
          writeOutputLine(
            `action: ${decisionTarget.topLevel.action}${authMention}`,
          );
        }
      }
      if (report.verdict === "VALID") {
        writeOutputLine("status: VALID");
      } else if (report.verdict === "INVALID") {
        writeOutputLine(
          `status: INVALID (${report.errors.join(", ") || "see errors"})`,
        );
      } else {
        writeOutputLine(
          `status: INCONCLUSIVE (${report.inconclusive.join(", ") || "incomplete"})`,
        );
      }
      writeOutputLine(`authenticity: ${authenticityState(report)}`);
      if (authenticityState(report) === "confirming") {
        writeOutputLine(
          "note: signatures verified, public timestamp not confirmed yet",
        );
      }
      if (report.errors.includes("UNSUPPORTED_VERSION")) {
        writeOutputLine(
          "note: document version too recent for this verifier - upgrade, never conclude forgery",
        );
      }
      if (report.errors.includes("KEYSET_INVALID")) {
        writeOutputLine(
          "note: check the key list - v5 and v6 documents use hcs-witness-keys-v2.json, v1 to v4 use hcs-witness-keys.json",
        );
      }
      const closesAt = report.execution_window.closes_at;
      writeOutputLine(
        `execution_window: ${report.execution_window.state}${
          closesAt === null ? "" : ` (closes at ${closesAt})`
        }`,
      );
      if (report.errors.length > 0 && report.verdict !== "INVALID") {
        writeOutputLine(`errors: ${report.errors.join(", ")}`);
      }
      if (report.reasons.length > 0) {
        writeOutputLine(`reasons: ${report.reasons.join(", ")}`);
      }
      if (report.errors.includes("PROOF_EXPIRED")) {
        writeOutputLine(
          "note: proof is EXPIRED (signature authenticity intact)",
        );
      }
      if (report.input_kind !== "proof") {
        writeOutputLine(`input: ${report.input_kind}`);
      }
      if (report.envelope_only) {
        writeOutputLine("scope: envelope-only - members not verified");
      }
      if (report.members.checked) {
        writeOutputLine(`members: checked (${String(report.members.count)})`);
      }

      // Bloc presence : affiché pour information, JAMAIS utilisé pour la
      // validité cryptographique, et seulement quand le schéma complet de
      // la preuve est valide.
      const presence =
        report.input_kind === "proof" &&
        (isProof(document) || isProofV5(document) || isProofV7(document))
          ? document.presence
          : undefined;
      if (presence !== undefined) {
        const synced = presence.flags.includes("synced_passkey");
        writeOutputLine(
          "challenge" in presence
            ? `presence: measured, not yet rated (challenge: ${presence.challenge.kind}${synced ? ", synced passkey" : ""})`
            : `presence: measured, not yet rated${synced ? " (synced passkey)" : ""}`,
        );
      }

      // Attestation BrowserGuard (v7) : faits affichés uniquement —
      // présence, kid de la clé figée, instant de consommation. `sub`
      // n'est jamais affiché : pseudonyme inutile à la vérification.
      const bg =
        report.input_kind === "proof" && isProofV7(document)
          ? document.browserguard_presence
          : undefined;
      if (bg !== undefined) {
        writeOutputLine(
          `browserguard presence: attested (key kid: ${bg.jwk.kid}, consumed at: ${bg.consumed_at})${authMention}`,
        );
      }

      const batchAuthenticated = report.batch_signature.status === "verified";
      const anchorAuthMention = batchAuthenticated
        ? ""
        : " (not authenticated)";
      if (report.anchor.status !== "absent") {
        writeOutputLine(`anchor: ${report.anchor.status}${anchorAuthMention}`);
        writeOutputLine(
          `anchor: merkle inclusion ${report.anchor.inclusion ? "OK" : "KO"}${anchorAuthMention}`,
        );
        if (report.anchor.ots_matches_root === false) {
          writeOutputLine(
            `anchor: ots file does NOT attest this root${anchorAuthMention}`,
          );
        }
        if (report.anchor.bitcoin_block_height !== null) {
          writeOutputLine(
            `anchor: bitcoin block ${String(report.anchor.bitcoin_block_height)} (attested by the .ots file)${anchorAuthMention}`,
          );
        } else if (report.anchor.pending_calendars.length > 0) {
          writeOutputLine(
            `anchor: pending (${report.anchor.pending_calendars.join(", ")})${anchorAuthMention}`,
          );
        }
        writeOutputLine(
          "note: embedded attestation only; block confirmation is to be done with a node or an explorer",
        );
      }
      if (report.binding.status !== "not_checked") {
        writeOutputLine(
          report.binding.status === "match"
            ? "binding: OK"
            : `binding: MISMATCH (${report.binding.errors.join(", ")})`,
        );
      }
      if (report.batch_signature.evaluated) {
        const bs = report.batch_signature;
        writeOutputLine(`batch_signature: ${bs.status}`);
        if (bs.batch_id !== null) {
          writeOutputLine(
            `batch_signature: batch ${bs.batch_id}${batchAuthenticated ? "" : " (not authenticated)"}`,
          );
        }
      }
      writeOutputLine(
        `keys: proof=${report.keys.proof_keyset_origin} anchor=${report.keys.anchor_keyset_origin} block_header=${report.keys.block_header_origin}`,
      );
      if (report.keys.comparison !== "not_compared") {
        writeOutputLine(`keys: comparison ${report.keys.comparison}`);
      }
      for (const warning of report.warnings) {
        writeOutputLine(`warning: ${warning}`);
      }
    }
    process.exit(exitCode(report.verdict));
  } catch (error) {
    const usage = error instanceof UsageError;
    const detail = error instanceof Error ? error.message : String(error);
    const message = usage ? detail : "internal error";
    if (process.argv.includes("--json")) {
      writeOutputLine(
        JSON.stringify({
          error: { kind: usage ? "usage" : "internal", message },
        }),
        true,
      );
    } else {
      writeOutputLine(message);
      if (usage) writeOutputLine(USAGE);
    }
    process.exit(3);
  }
