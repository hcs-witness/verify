import { readFileSync } from "node:fs";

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
      out.expectedKeysetSha256 = next(i, a);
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

function loadJson(path: string): unknown {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch (error) {
    /* c8 ignore next 1 — défensif : fs et JSON.parse ne lèvent que des Error */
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
    const report = loadJson(cli.report);
    const keyset =
      cli.keys === undefined
        ? presenceBenchProductionKeyset
        : loadJson(cli.keys);
    const verifyOpts: VerifyReportOptions = {
      ...(cli.ots === undefined ? {} : { ots: loadBytes(cli.ots) }),
      ...(cli.requireConfirmedAnchor ? { requireConfirmedAnchor: true } : {}),
      ...(cli.expectedKeysetSha256 === undefined
        ? {}
        : { expectedKeysetSha256: cli.expectedKeysetSha256 }),
    };
    const result: ReportVerification = verifyReport(report, keyset, verifyOpts);

    if (cli.json) {
      process.stdout.write(`${JSON.stringify(result)}\n`);
    } else {
      process.stdout.write(`report_id: ${result.report_id ?? "unknown"}\n`);
      if (result.verdict === "VALID") {
        process.stdout.write("status: VALID\n");
      } else if (result.verdict === "INVALID") {
        process.stdout.write(`status: INVALID (${result.errors.join(", ")})\n`);
      } else {
        process.stdout.write(
          `status: INCONCLUSIVE (${result.inconclusive.join(", ")})\n`,
        );
      }
      process.stdout.write(
        `keys: ${cli.keys === undefined ? "embedded production keyset" : cli.keys}\n`,
      );
      if (result.anchor.status !== "absent") {
        process.stdout.write(`anchor: ${result.anchor.status}\n`);
        process.stdout.write(
          `anchor: merkle inclusion ${result.anchor.inclusion ? "OK" : "KO"}\n`,
        );
        if (result.anchor.code === "ANCHOR_INVALID") {
          process.stdout.write("anchor: ANCHOR_INVALID (anchor rejected)\n");
        }
        if (result.anchor.ots_matches_root === false) {
          process.stdout.write("anchor: ots file does NOT attest this root\n");
        }
        if (result.anchor.ots_matches_root === null) {
          process.stdout.write(
            "anchor: no .ots file given; timestamping not verified\n",
          );
        }
        if (result.anchor.bitcoin_block_height !== null) {
          process.stdout.write(
            `anchor: bitcoin block ${String(result.anchor.bitcoin_block_height)} (attested by the .ots file)\n`,
          );
        } else if (result.anchor.pending_calendars.length > 0) {
          process.stdout.write(
            `anchor: pending (${result.anchor.pending_calendars.join(", ")})\n`,
          );
        }
        process.stdout.write(
          "note: embedded attestation only; block confirmation is to be done with a node or an explorer\n",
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
      process.stdout.write(
        `${JSON.stringify({ error: { kind: usage ? "usage" : "internal", message } })}\n`,
      );
    } else {
      process.stdout.write(`${message}\n${usage ? `${REPORT_USAGE}\n` : ""}`);
    }
    process.exit(3);
  }
}
