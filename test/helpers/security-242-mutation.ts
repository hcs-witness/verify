import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { canonicalBytes, verifyDocument } from "../../src/index.js";
import { linkageKeyset, makeLinkageBundle } from "./v4-linkage.js";

type JsonObject = Record<string, unknown>;
type PathSegment = string | number;
type Path = readonly PathSegment[];

interface PathCatalog {
  readonly all: readonly Path[];
  readonly objects: readonly Path[];
}

interface MutationSource {
  readonly name: string;
  readonly document: unknown;
  readonly keyset: unknown;
  readonly now: Date;
  readonly catalog: PathCatalog;
  readonly keysetCatalog: PathCatalog;
  readonly criticalPaths: readonly Path[];
  readonly signedContentKey: string;
}

const MUTATION_SEED = 0x24242;

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let value = Math.imul(state ^ (state >>> 15), 1 | state);
    value = (value + Math.imul(value ^ (value >>> 7), 61 | value)) ^ value;
    return ((value ^ (value >>> 14)) >>> 0) / 4294967296;
  };
}

function collectPaths(value: unknown): PathCatalog {
  const all: Path[] = [];
  const objects: Path[] = [];
  const walk = (current: unknown, path: PathSegment[]): void => {
    const frozen = [...path] as const;
    all.push(frozen);
    if (Array.isArray(current)) {
      current.forEach((item, index) => {
        walk(item, [...path, index]);
      });
      return;
    }
    if (isObject(current)) {
      objects.push(frozen);
      for (const key of Object.keys(current)) {
        walk(current[key], [...path, key]);
      }
    }
  };
  walk(value, []);
  return { all, objects };
}

function valueAt(root: unknown, path: Path): unknown {
  let current = root;
  for (const segment of path) {
    if (Array.isArray(current) && typeof segment === "number") {
      current = current[segment];
    } else if (isObject(current) && typeof segment === "string") {
      current = current[segment];
    } else {
      return undefined;
    }
  }
  return current;
}

function parentAt(root: unknown, path: Path): unknown {
  return valueAt(root, path.slice(0, -1));
}

function setAt(root: unknown, path: Path, value: unknown): boolean {
  if (path.length === 0) return false;
  const parent = parentAt(root, path);
  const key = path[path.length - 1];
  if (
    Array.isArray(parent) &&
    typeof key === "number" &&
    key >= 0 &&
    key < parent.length
  ) {
    parent[key] = value;
    return true;
  }
  if (isObject(parent) && typeof key === "string") {
    parent[key] = value;
    return true;
  }
  return false;
}

function deleteAt(root: unknown, path: Path): boolean {
  if (path.length === 0) return false;
  const parent = parentAt(root, path);
  const key = path[path.length - 1];
  if (
    Array.isArray(parent) &&
    typeof key === "number" &&
    key >= 0 &&
    key < parent.length
  ) {
    parent.splice(key, 1);
    return true;
  }
  if (
    isObject(parent) &&
    typeof key === "string" &&
    Object.hasOwn(parent, key)
  ) {
    return Reflect.deleteProperty(parent, key);
  }
  return false;
}

function uniqueKey(object: JsonObject, base: string): string {
  let candidate = base;
  let suffix = 0;
  while (Object.hasOwn(object, candidate)) {
    suffix += 1;
    candidate = `${base}_${String(suffix)}`;
  }
  return candidate;
}

function randomJsonValue(random: () => number, depth = 0): unknown {
  const primitives: readonly unknown[] = [
    null,
    true,
    false,
    0,
    1,
    -1,
    42,
    Number.MAX_SAFE_INTEGER,
    "",
    "x",
    "mutation",
    "0".repeat(64),
    "a".repeat(86),
    "2027-01-01T00:00:00Z",
    "\u001b[2J",
    "text\u202e",
    "lone\ud800surrogate",
  ];
  if (depth >= 2 || random() < 0.74) {
    return primitives[Math.floor(random() * primitives.length)];
  }
  if (random() < 0.5) {
    return Array.from({ length: 1 + Math.floor(random() * 2) }, () =>
      randomJsonValue(random, depth + 1),
    );
  }
  const object: JsonObject = {};
  const count = 1 + Math.floor(random() * 2);
  for (let index = 0; index < count; index += 1) {
    object[`added_${String(index)}`] = randomJsonValue(random, depth + 1);
  }
  return object;
}

function typeTag(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

function randomDifferentType(value: unknown, random: () => number): unknown {
  const original = typeTag(value);
  for (let attempt = 0; attempt < 20; attempt += 1) {
    const replacement = randomJsonValue(random);
    if (typeTag(replacement) !== original) return replacement;
  }
  return original === "string" ? 0 : "mutation-type-change";
}

function nonRootPath(catalog: PathCatalog, random: () => number): Path {
  return catalog.all[1 + Math.floor(random() * (catalog.all.length - 1))]!;
}

function mutationPath(
  catalog: PathCatalog,
  criticalPaths: readonly Path[],
  random: () => number,
): Path {
  if (criticalPaths.length > 0 && random() < 0.85) {
    return criticalPaths[Math.floor(random() * criticalPaths.length)]!;
  }
  return nonRootPath(catalog, random);
}

function pathsEqual(left: Path, right: Path): boolean {
  return (
    left.length === right.length &&
    left.every((segment, index) => segment === right[index])
  );
}

function pathIsPrefix(prefix: Path, path: Path): boolean {
  return (
    prefix.length < path.length &&
    prefix.every((segment, index) => segment === path[index])
  );
}

function containsReference(value: unknown, wanted: object): boolean {
  const seen = new Set<object>();
  const scan = (current: unknown): boolean => {
    if (current === wanted) return true;
    if (typeof current !== "object" || current === null) return false;
    if (seen.has(current)) return false;
    seen.add(current);
    if (Array.isArray(current)) return current.some(scan);
    return Object.values(current).some(scan);
  };
  return scan(value);
}

function duplicateOrMove(
  root: unknown,
  catalog: PathCatalog,
  random: () => number,
): boolean {
  const path = nonRootPath(catalog, random);
  const parent = parentAt(root, path);
  const key = path[path.length - 1];
  const value = valueAt(root, path);
  if (
    Array.isArray(parent) &&
    typeof key === "number" &&
    key >= 0 &&
    key < parent.length
  ) {
    parent.splice(key, 0, structuredClone(value));
    return true;
  }
  if (!isObject(parent) || typeof key !== "string") return false;
  if (!Object.hasOwn(parent, key)) return false;
  if (random() < 0.5) {
    parent[uniqueKey(parent, `${key}_copy`)] = structuredClone(value);
    return true;
  }
  for (let attempt = 0; attempt < 20; attempt += 1) {
    const targetPath =
      catalog.objects[Math.floor(random() * catalog.objects.length)]!;
    if (pathsEqual(targetPath, path) || pathIsPrefix(path, targetPath)) {
      continue;
    }
    const target = valueAt(root, targetPath);
    if (!isObject(target) || target === parent || target === value) continue;
    if (
      typeof value === "object" &&
      value !== null &&
      containsReference(value, target)
    ) {
      continue;
    }
    const movedKey = Object.hasOwn(target, key)
      ? uniqueKey(target, `${key}_moved`)
      : key;
    target[movedKey] = value;
    return Reflect.deleteProperty(parent, key);
  }
  return false;
}

function addElement(
  root: unknown,
  catalog: PathCatalog,
  random: () => number,
): boolean {
  const path = catalog.all[Math.floor(random() * catalog.all.length)]!;
  const value = valueAt(root, path);
  const added = randomJsonValue(random);
  if (Array.isArray(value)) {
    value.splice(Math.floor(random() * (value.length + 1)), 0, added);
    return true;
  }
  if (isObject(value)) {
    value[uniqueKey(value, "added_element")] = added;
    return true;
  }
  if (path.length === 0) return false;
  const parent = parentAt(root, path);
  const key = path[path.length - 1];
  if (Array.isArray(parent) && typeof key === "number" && key < parent.length) {
    parent.splice(key + 1, 0, added);
    return true;
  }
  if (isObject(parent) && typeof key === "string") {
    parent[uniqueKey(parent, `${key}_added`)] = added;
    return true;
  }
  return false;
}

function applyOneMutation(
  root: unknown,
  catalog: PathCatalog,
  criticalPaths: readonly Path[],
  random: () => number,
): number {
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const operation = Math.floor(random() * 5);
    let applied = false;
    if (operation === 0) {
      const path = mutationPath(catalog, criticalPaths, random);
      applied = setAt(root, path, randomJsonValue(random));
    } else if (operation === 1) {
      applied = deleteAt(root, mutationPath(catalog, criticalPaths, random));
    } else if (operation === 2) {
      applied = duplicateOrMove(root, catalog, random);
    } else if (operation === 3) {
      applied = addElement(root, catalog, random);
    } else {
      const path = mutationPath(catalog, criticalPaths, random);
      const current = valueAt(root, path);
      applied =
        current !== undefined &&
        setAt(root, path, randomDifferentType(current, random));
    }
    if (applied) return operation;
  }
  throw new Error("mutation harness could not apply a JSON change");
}

function mutateJson(
  value: unknown,
  catalog: PathCatalog,
  criticalPaths: readonly Path[],
  random: () => number,
  changeCount: number,
  operationCounts: number[],
): unknown {
  const mutated = structuredClone(value);
  for (let index = 0; index < changeCount; index += 1) {
    const operation = applyOneMutation(mutated, catalog, criticalPaths, random);
    operationCounts[operation] = (operationCounts[operation] ?? 0) + 1;
  }
  return mutated;
}

function stripSignatureAndAnchor(value: unknown): unknown {
  if (!isObject(value)) return value;
  const copy = { ...value };
  delete copy.sig;
  delete copy.anchor;
  return copy;
}

function canonicalKey(value: unknown): string {
  try {
    return `canonical:${Buffer.from(canonicalBytes(value)).toString("hex")}`;
  } catch {
    /* Les originaux sont canoniques ; toute valeur mutée non canonisable
     * diffère donc nécessairement de leur contenu signé. */
    return "not-canonical";
  }
}

function signedContentKey(document: unknown): string {
  if (
    isObject(document) &&
    (document.type !== undefined ||
      document.envelope !== undefined ||
      document.members !== undefined)
  ) {
    const envelope = canonicalKey(stripSignatureAndAnchor(document.envelope));
    const members = Array.isArray(document.members)
      ? document.members.map((member) =>
          canonicalKey(stripSignatureAndAnchor(member)),
        )
      : ["members-not-array"];
    return [
      `envelope:${String(envelope.length)}:${envelope}`,
      ...members.map((member) => `member:${String(member.length)}:${member}`),
    ].join("|");
  }
  return canonicalKey(stripSignatureAndAnchor(document));
}

function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8"));
}

const proofV1 = readJson("test/vectors/proof-v1-valid.json");
const proofV2 = readJson("test/vectors/proof-v2-anchored.json");
const proofV3 = readJson("test/vectors/proof-v3-valid.json");
const keysV1 = readJson("test/vectors/keys-test.json");
const keysV2 = readJson("test/vectors/keys-local.json");
const keysV3 = readJson("test/vectors/keys-v3-test.json");
const keysV4 = readJson("test/vectors/v4/keys-v4-test.json");
const approvedBundle = readJson("test/vectors/v4/valid-approved-2of2.json");
const deniedBundle = readJson("test/vectors/v4/valid-denied-single.json");
const orgBundle = readJson("test/vectors/v4/valid-org-identity-2of2.json");
const memberWindowBundle = makeLinkageBundle({
  memberSpecs: [
    {
      issuedAt: "2026-12-01T10:00:00.000Z",
      expiresAt: "2026-12-01T10:30:00.000Z",
    },
    {},
  ],
});

function envelopeOf(bundle: unknown): unknown {
  return isObject(bundle) ? bundle.envelope : undefined;
}

function existingPaths(document: unknown, paths: readonly Path[]): Path[] {
  return paths.filter((path) => valueAt(document, path) !== undefined);
}

function criticalPathsOf(document: unknown): readonly Path[] {
  if (isObject(document) && isObject(document.envelope)) {
    return existingPaths(document, [
      ["members"],
      ["members"],
      ["members"],
      ["envelope", "v"],
      ["envelope", "sig"],
      ["envelope", "approvals"],
      ["envelope", "issued_at"],
      ["envelope", "expires_at"],
      ["members", 0, "issued_at"],
      ["members", 0, "expires_at"],
      ["members", 1, "issued_at"],
      ["members", 1, "expires_at"],
    ]);
  }
  return existingPaths(document, [
    ["v"],
    ["v"],
    ["sig"],
    ["sig"],
    ["approvals"],
    ["proof_id"],
    ["issued_at"],
    ["expires_at"],
  ]);
}

function makeSource(
  name: string,
  document: unknown,
  keyset: unknown,
  now: string,
): MutationSource {
  return {
    name,
    document,
    keyset,
    now: new Date(now),
    catalog: collectPaths(document),
    keysetCatalog: collectPaths(keyset),
    criticalPaths: criticalPathsOf(document),
    signedContentKey: signedContentKey(document),
  };
}

const sources: readonly MutationSource[] = [
  makeSource("proof-v1", proofV1, keysV1, "2026-01-02T00:00:00Z"),
  makeSource("proof-v2", proofV2, keysV2, "2026-01-15T10:01:00Z"),
  makeSource("proof-v3", proofV3, keysV3, "2026-02-02T00:00:00Z"),
  makeSource(
    "v4-envelope",
    envelopeOf(approvedBundle),
    keysV4,
    "2026-12-01T10:30:00.000Z",
  ),
  makeSource(
    "v4-bundle-approved",
    approvedBundle,
    keysV4,
    "2026-12-01T10:30:00.000Z",
  ),
  makeSource(
    "v4-bundle-denied",
    deniedBundle,
    keysV4,
    "2026-12-01T10:30:00.000Z",
  ),
  makeSource(
    "v4-bundle-org-identity",
    orgBundle,
    keysV4,
    "2026-12-01T10:30:00.000Z",
  ),
  makeSource(
    "v4-bundle-member-window",
    memberWindowBundle,
    linkageKeyset,
    "2026-12-01T10:15:00.000Z",
  ),
];

const MUTATION_SHARDS = 8;
const SHARD_ITERATIONS = 2_500;
const REQUIRED_MUTATION_ITERATIONS = 20_000;
if (MUTATION_SHARDS * SHARD_ITERATIONS < REQUIRED_MUTATION_ITERATIONS) {
  throw new Error("mutation shards must cover at least 20 000 documents");
}

export function defineMutationShardTest(shardIndex: number): void {
  describe(`sécurité 2.4.2/2.4.3 — déformation permanente, shard ${String(shardIndex)}`, () => {
    it(
      "2 500 documents mutés à graine fixe : aucune exception ni verdict favorable sur contenu signé modifié",
      { timeout: 60_000 },
      () => {
        const operationCounts = [0, 0, 0, 0, 0];
        const keysetOperationCounts = [0, 0, 0, 0, 0];
        const sourceCounts = new Map<string, number>();
        const failures: string[] = [];
        let keysetDeformations = 0;
        let nonInvalidCount = 0;
        let maxVerificationMs = 0;

        for (let iteration = 0; iteration < SHARD_ITERATIONS; iteration += 1) {
          const globalIteration = shardIndex + iteration * MUTATION_SHARDS;
          const random = mulberry32(
            (MUTATION_SEED ^ Math.imul(globalIteration + 1, 0x9e3779b9)) >>> 0,
          );
          const source =
            sources[Math.floor(random() * sources.length)] ?? sources[0]!;
          sourceCounts.set(
            source.name,
            (sourceCounts.get(source.name) ?? 0) + 1,
          );
          const changeCount = 1 + Math.floor(random() * 4);
          const document = mutateJson(
            source.document,
            source.catalog,
            source.criticalPaths,
            random,
            changeCount,
            operationCounts,
          );
          let keyset = source.keyset;
          if (random() < 1 / 6) {
            keysetDeformations += 1;
            keyset = mutateJson(
              source.keyset,
              source.keysetCatalog,
              [],
              random,
              1,
              keysetOperationCounts,
            );
          }

          let report: ReturnType<typeof verifyDocument> | undefined;
          let thrown: unknown;
          const started = performance.now();
          try {
            report = verifyDocument(document, keyset, { now: source.now });
          } catch (error) {
            thrown = error;
          }
          const elapsedMs = performance.now() - started;
          maxVerificationMs = Math.max(maxVerificationMs, elapsedMs);

          if (thrown !== undefined) {
            if (failures.length < 10) {
              failures.push(
                `${String(globalIteration)} ${source.name}: exception ${thrown instanceof Error ? thrown.message : typeof thrown}`,
              );
            }
            continue;
          }
          if (report === undefined) {
            failures.push(
              `${String(globalIteration)} ${source.name}: no report`,
            );
            continue;
          }
          if (new Set(report.errors).size !== report.errors.length) {
            if (failures.length < 10) {
              failures.push(
                `${String(globalIteration)} ${source.name}: duplicated error codes`,
              );
            }
          }
          if (report.verdict === "INVALID") continue;
          nonInvalidCount += 1;
          if (signedContentKey(document) !== source.signedContentKey) {
            if (failures.length < 10) {
              failures.push(
                `${String(globalIteration)} ${source.name}: ${report.verdict} avec contenu signé modifié`,
              );
            }
          }
        }

        expect(failures).toEqual([]);
        expect(operationCounts.every((count) => count > 0)).toBe(true);
        for (const source of sources) {
          expect(sourceCounts.get(source.name) ?? 0).toBeGreaterThan(0);
        }
        expect(keysetDeformations).toBeGreaterThan(SHARD_ITERATIONS / 12);
        expect(nonInvalidCount).toBeLessThan(SHARD_ITERATIONS / 10);
        expect(maxVerificationMs).toBeLessThan(2000);
      },
    );
  });
}
