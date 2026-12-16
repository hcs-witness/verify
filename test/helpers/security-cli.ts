import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const CLI = "dist/cli.js";
export const CLI_ENV = {
  NODE_ENV: "test",
  NODE_OPTIONS: "--require ./test/helpers/block-network.cjs",
};

export function runCli(args: string[]): { code: number; out: string } {
  try {
    const out = execFileSync(process.execPath, [CLI, ...args], {
      env: CLI_ENV,
      encoding: "utf8",
    });
    return { code: 0, out };
  } catch (error) {
    const e = error as { status?: number; stdout?: string };
    return { code: e.status ?? -1, out: e.stdout ?? "" };
  }
}

export function tempJson(value: unknown, name = "doc.json"): string {
  const dir = mkdtempSync(join(tmpdir(), "ggv-sec-"));
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(value));
  return path;
}

export function tempText(content: string, name = "doc.json"): string {
  const dir = mkdtempSync(join(tmpdir(), "ggv-sec-"));
  const path = join(dir, name);
  writeFileSync(path, content);
  return path;
}

export type JsonPath = readonly (string | number)[];

export function stringPaths(value: unknown, base: JsonPath = []): JsonPath[] {
  if (typeof value === "string") return [base];
  if (Array.isArray(value)) {
    return value.flatMap((item, index) => stringPaths(item, [...base, index]));
  }
  if (typeof value === "object" && value !== null) {
    return Object.entries(value).flatMap(([key, member]) =>
      stringPaths(member, [...base, key]),
    );
  }
  return [];
}

export function setPath(
  value: unknown,
  path: JsonPath,
  replacement: unknown,
): void {
  let current = value;
  for (const part of path.slice(0, -1)) {
    if (typeof current !== "object" || current === null) {
      throw new Error("path does not exist");
    }
    current = (current as Record<string | number, unknown>)[part];
  }
  const last = path.at(-1);
  if (last === undefined || typeof current !== "object" || current === null) {
    throw new Error("path does not exist");
  }
  (current as Record<string | number, unknown>)[last] = replacement;
}

export function getPath(value: unknown, path: JsonPath): unknown {
  let current = value;
  for (const part of path) {
    if (typeof current !== "object" || current === null) {
      throw new Error("path does not exist");
    }
    current = (current as Record<string | number, unknown>)[part];
  }
  return current;
}

export function cloneJson<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}
