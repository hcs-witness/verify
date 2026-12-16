import { escapeDisplay } from "./display.js";

function jsonEscapeUnsafe(text: string): string {
  return text.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/gu, (ch) => {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp <= 0xffff) {
      return `\\u${cp.toString(16).padStart(4, "0")}`;
    }
    const offset = cp - 0x10000;
    const high = 0xd800 + (offset >> 10);
    const low = 0xdc00 + (offset & 0x3ff);
    return `\\u${high.toString(16)}\\u${low.toString(16)}`;
  });
}

/**
 * Point unique d'écriture des CLI : la ligne est toujours échappée
 * avant d'atteindre stdout. En mode JSON, l'échappement reste compatible
 * avec la grammaire JSON (paires de substitution pour l'astral).
 */
export function writeOutputLine(line: string, json = false): void {
  const safe = json ? jsonEscapeUnsafe(line) : escapeDisplay(line);
  process.stdout.write(`${safe}\n`);
}
