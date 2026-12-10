import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import Ajv from "ajv";
import { describe, expect, it } from "vitest";

import {
  isPresenceBenchReport,
  keysetSha256,
  verifyReport,
  type ReportVerification,
  type VerifyReportOptions,
} from "../src/index.js";

const DIR = "test/vectors/report-v1";

interface VectorEntry {
  readonly name: string;
  readonly file: string;
  readonly sha256: string;
  readonly expected: string;
  readonly context: {
    readonly keyset_file?: string;
    readonly ots_file?: string;
    readonly anchor_expected?: string;
  };
}

interface VectorIndex {
  readonly format: string;
  readonly vectors: readonly VectorEntry[];
}

const index = JSON.parse(
  readFileSync(`${DIR}/index.json`, "utf8"),
) as VectorIndex;

const receiverContext = JSON.parse(
  readFileSync(`${DIR}/receiver-context.json`, "utf8"),
) as { keyset: unknown; keyset_sha256: string };

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function loadVectorFile(entry: VectorEntry): {
  raw: Buffer;
  document: unknown;
} {
  const raw = readFileSync(`${DIR}/${entry.file}`);
  return { raw, document: JSON.parse(raw.toString("utf8")) };
}

function keysetFor(entry: VectorEntry): unknown {
  if (entry.context.keyset_file !== undefined) {
    const wrapped = JSON.parse(
      readFileSync(`${DIR}/${entry.context.keyset_file}`, "utf8"),
    ) as { keyset: unknown };
    return wrapped.keyset;
  }
  return receiverContext.keyset;
}

function otsFor(entry: VectorEntry): Uint8Array | undefined {
  if (entry.context.ots_file === undefined) return undefined;
  return new Uint8Array(readFileSync(`${DIR}/${entry.context.ots_file}`));
}

function optsFor(entry: VectorEntry): VerifyReportOptions {
  const ots = otsFor(entry);
  return ots === undefined ? {} : { ots };
}

describe("vecteurs presencebench:report:v1 du laboratoire", () => {
  it("le manifeste énumère les 15 vecteurs du contrat", () => {
    expect(index.format).toBe("report-v1-vectors");
    expect(index.vectors).toHaveLength(15);
  });

  it("le jeu de clés du contexte récepteur correspond à son empreinte épinglée", () => {
    expect(keysetSha256(receiverContext.keyset)).toBe(
      receiverContext.keyset_sha256,
    );
  });

  describe.each(index.vectors.map((v) => [v.name, v] as const))(
    "vecteur %s",
    (name, entry) => {
      it("le fichier versé correspond à l'empreinte du manifeste", () => {
        const { raw } = loadVectorFile(entry);
        expect(sha256Hex(raw)).toBe(entry.sha256);
      });

      it("verdict et codes exactement conformes au manifeste", () => {
        const { document } = loadVectorFile(entry);
        const result: ReportVerification = verifyReport(
          document,
          keysetFor(entry),
          optsFor(entry),
        );
        if (entry.expected === "accepted") {
          expect(result.verdict, name).toBe("VALID");
          expect(result.errors, name).toEqual([]);
        } else {
          const expectedCodes = entry.expected.split(",");
          expect(result.verdict, name).toBe("INVALID");
          expect([...result.errors], name).toEqual(expectedCodes);
        }
        if (entry.context.anchor_expected === "accepted") {
          expect(result.anchor.status, name).toBe("confirmed");
          expect(result.anchor.code, name).toBeNull();
          expect(result.anchor.inclusion, name).toBe(true);
          expect(result.anchor.ots_matches_root, name).toBe(true);
        }
        if (entry.context.anchor_expected === "ANCHOR_INVALID") {
          expect(result.anchor.status, name).toBe("invalid");
          expect(result.anchor.code, name).toBe("ANCHOR_INVALID");
        }
      });
    },
  );

  describe("validation indépendante des vecteurs contre les schémas (ajv)", () => {
    // Les schémas publiés sont draft 2020-12 mais n'emploient que des
    // mots-clés dont la sémantique est identique en draft-07 (const,
    // properties, patternProperties, anyOf, minItems…) : ajv 6 les
    // valide sans perte une fois les clés $schema/$id retirées de la
    // copie compilée (ajv 6 ne connaît pas le méta-schéma 2020-12).
    // Validateurs indépendant de l'évaluateur interne.
    const schemaCopy = JSON.parse(
      readFileSync("src/presencebench/rapport-banc-v1.schema.json", "utf8"),
    ) as Record<string, unknown>;
    delete schemaCopy.$schema;
    delete schemaCopy.$id;
    const ajv = new Ajv({ allErrors: true, validateSchema: false });
    const validate = ajv.compile(schemaCopy);

    for (const entry of index.vectors) {
      const schemaInvalid = entry.expected === "SCHEMA_INVALID";
      it(`${entry.name} : conformité ajv cohérente avec l'attendu`, () => {
        const { document } = loadVectorFile(entry);
        const valid = validate(document);
        if (schemaInvalid) {
          expect(valid, `${entry.name} doit être refusé par le schéma`).toBe(
            false,
          );
        } else {
          expect(
            valid,
            `${entry.name} doit passer le schéma (${JSON.stringify(validate.errors)})`,
          ).toBe(true);
        }
        // L'évaluateur interne et ajv rendent le même verdict de forme.
        expect(isPresenceBenchReport(document), entry.name).toBe(valid);
      });
    }
  });

  it("chaque vecteur accepté sans ancre reste vérifiable avec le jeu de test", () => {
    for (const entry of index.vectors) {
      if (entry.expected !== "accepted") continue;
      const { document } = loadVectorFile(entry);
      const result = verifyReport(document, keysetFor(entry), optsFor(entry));
      expect(result.verdict, entry.name).toBe("VALID");
    }
  });
});
