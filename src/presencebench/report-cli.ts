import { readFileSync } from "node:fs";

import {
  DuplicateMemberError,
  StrictJsonError,
  parseJsonAllowingDuplicateMembers,
  parseStrictJson,
} from "../strict-json.js";

import { writeOutputLine } from "../output.js";

import { presenceBenchProductionKeyset } from "./report.js";
import {
  verifyReport,
  type ReportVerification,
  type VerifyReportOptions,
} from "./verify-report.js";

const REPORT_USAGE =
  "Usage: hcs-witness-verify verify-report <report.json> " +
  "[--keys <keys.json>] [--ots <proof.ots>] [--require-confirmed-anchor] " +
  "[--expected-keyset-sha256 <hex>] [--json]";

class UsageError extends Error {}

interface ReportCliArgs {
  report: string;
  keys?: string;
  ots?: string;
  requireConfirmedAnchor: boolean;
  expectedKeysetSha256?: string;
  json: boolean;
}

function parseArgs(args: string[]): ReportCliArgs {
  const out: ReportCliArgs = {
    report: "",
    requireConfirmedAnchor: false,
    json: false,
  };
  let report: string | undefined;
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
    } else if (a === "--ots") {
      out.ots = next(i, a);
      i += 1;
    } else if (a === "--require-confirmed-anchor") {
      out.requireConfirmedAnchor = true;
    } else if (a === "--expected-keyset-sha256") {
      const value = next(i, a);
      if (!/^[0-9a-f]{64}$/.test(value)) {
        throw new UsageError("invalid --expected-keyset-sha256 value");
      }
      out.expectedKeysetSha256 = value;
      i += 1;
    } else if (a === "--json") {
      out.json = true;
    } else if (a?.startsWith("-")) {
      throw new UsageError(`unknown option: ${a}`);
    } else if (report === undefined) {
      report = a;
    } else {
      throw new UsageError("unexpected extra argument");
    }
  }
  if (report === undefined) {
    throw new UsageError("missing arguments");
  }
  out.report = report;
  return out;
}

// Lecture stricte ici aussi (RFC 8785 impose I-JSON) : tout nom de
// membre en double, comparé après décodage des échappements, est
// collecté — le verdict sera INVALID avec DUPLICATE_MEMBER quelle que
// soit la suite. Le contenu est alors relu par le parseur itératif qui
// tolère les doublons (dernier gagne, déterministe) uniquement pour
// produire un rapport riche ; il ne peut plus jamais être VALID.
function loadJson(path: string, duplicates?: string[]): unknown {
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
      duplicates?.push(`${path}: ${error.member}`);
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
    /* c8 ignore next 1 — défensif : fs ne lève que des Error */
    const detail = error instanceof Error ? error.message : String(error);
    throw new UsageError(`cannot load JSON file ${path}: ${detail}`);
  }
}

function loadBytes(path: string): Uint8Array {
  try {
    return Uint8Array.from(readFileSync(path));
  } catch (error) {
    /* c8 ignore next 1 — défensif : fs ne lève que des Error */
    const detail = error instanceof Error ? error.message : String(error);
    throw new UsageError(`cannot load file ${path}: ${detail}`);
  }
}

function exitCode(verdict: "VALID" | "INVALID" | "INCONCLUSIVE"): number {
  if (verdict === "VALID") return 0;
  if (verdict === "INVALID") return 1;
  return 2;
}

/**
 * Sous-commande `verify-report` : vérification hors ligne d'un rapport de banc
 * presencebench:report:v1. Le jeu de clés de production embarqué est le
 * défaut ; --keys permet un autre jeu (jeu de test des vecteurs, jeu en
 * rotation). Mêmes codes de sortie que la commande principale : 0
 * valide, 1 invalide, 2 non concluant, 3 erreur d'usage ou interne.
 */
export function runReportCli(args: string[]): void {
  try {
    const cli = parseArgs(args);
    const duplicates: string[] = [];
    const report = loadJson(cli.report, duplicates);
    const keyset =
      cli.keys === undefined
        ? presenceBenchProductionKeyset
        : loadJson(cli.keys, duplicates);
    const verifyOpts: VerifyReportOptions = {
      ...(cli.ots === undefined ? {} : { ots: loadBytes(cli.ots) }),
      ...(cli.requireConfirmedAnchor ? { requireConfirmedAnchor: true } : {}),
      ...(cli.expectedKeysetSha256 === undefined
        ? {}
        : { expectedKeysetSha256: cli.expectedKeysetSha256 }),
    };
    let result: ReportVerification = verifyReport(report, keyset, verifyOpts);
    if (duplicates.length > 0) {
      result = {
        ...result,
        verdict: "INVALID",
        errors: [
          "DUPLICATE_MEMBER",
          ...result.errors.filter((e) => e !== "DUPLICATE_MEMBER"),
        ],
      };
    }

    if (cli.json) {
      writeOutputLine(JSON.stringify(result), true);
    } else {
      writeOutputLine(`report_id: ${result.report_id ?? "unknown"}`);
      if (result.verdict === "VALID") {
        writeOutputLine("status: VALID");
      } else if (result.verdict === "INVALID") {
        writeOutputLine(`status: INVALID (${result.errors.join(", ")})`);
      } else {
        writeOutputLine(
          `status: INCONCLUSIVE (${result.inconclusive.join(", ")})`,
        );
      }
      writeOutputLine(
        `keys: ${cli.keys === undefined ? "embedded production keyset" : cli.keys}`,
      );
      if (result.anchor.status !== "absent") {
        // Le rapport PresenceBench n'a pas de signature de lot : l'ancre,
        // hors contenu signé, n'est jamais authentifiée par ce mécanisme.
        const anchorAuthMention = " (not authenticated)";
        writeOutputLine(`anchor: ${result.anchor.status}${anchorAuthMention}`);
        writeOutputLine(
          `anchor: merkle inclusion ${result.anchor.inclusion ? "OK" : "KO"}${anchorAuthMention}`,
        );
        if (result.anchor.code === "ANCHOR_INVALID") {
          writeOutputLine(
            `anchor: ANCHOR_INVALID (anchor rejected)${anchorAuthMention}`,
          );
        }
        if (result.anchor.ots_matches_root === false) {
          writeOutputLine(
            `anchor: ots file does NOT attest this root${anchorAuthMention}`,
          );
        }
        if (result.anchor.ots_matches_root === null) {
          writeOutputLine(
            `anchor: no .ots file given; timestamping not verified${anchorAuthMention}`,
          );
        }
        if (result.anchor.bitcoin_block_height !== null) {
          writeOutputLine(
            `anchor: bitcoin block ${String(result.anchor.bitcoin_block_height)} (attested by the .ots file)${anchorAuthMention}`,
          );
        } else if (result.anchor.pending_calendars.length > 0) {
          writeOutputLine(
            `anchor: pending (${result.anchor.pending_calendars.join(", ")})${anchorAuthMention}`,
          );
        }
        writeOutputLine(
          "note: embedded attestation only; block confirmation is to be done with a node or an explorer",
        );
      }
    }
    process.exit(exitCode(result.verdict));
  } catch (error) {
    const usage = error instanceof UsageError;
    /* c8 ignore next 1 — défensif : les erreurs internes sont des Error */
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
      if (usage) writeOutputLine(REPORT_USAGE);
    }
    process.exit(3);
  }
}
