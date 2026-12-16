/**
 * Lecture stricte du JSON — RFC 8785 impose I-JSON (RFC 7493), donc
 * l'unicité des noms de membres, comparés APRÈS décodage des
 * échappements. JSON.parse ne le garantit pas : il accepte les
 * doublons et garde le dernier, ce qui permet à un faux membre placé
 * avant le vrai de passer pour la valeur vérifiée.
 *
 * Ce parseur accepte exactement la même grammaire que JSON.parse —
 * mêmes valeurs, mêmes nombres, mêmes échappements, y compris les
 * demi-paires de substitution que JSON.parse tolère — à trois
 * différences près, toutes des rejets :
 *  - tout nom de membre en double dans un même objet (après décodage)
 *    lève DuplicateMemberError ;
 *  - la profondeur est bornée (TOO_DEEP) ;
 *  - la taille du texte est bornée (TOO_LARGE).
 *
 * "__proto__" est construit comme propriété propre par
 * Object.defineProperty — jamais par affectation, qui écrirait dans
 * le prototype.
 */

import { escapeDisplay } from "./display.js";

export type StrictJsonErrorCode =
  "INVALID_JSON" | "DUPLICATE_MEMBER" | "TOO_DEEP" | "TOO_LARGE";

export class StrictJsonError extends Error {
  readonly code: StrictJsonErrorCode;
  constructor(code: StrictJsonErrorCode, message: string) {
    super(message);
    this.name = "StrictJsonError";
    this.code = code;
  }
}

export class DuplicateMemberError extends StrictJsonError {
  readonly member: string;
  constructor(member: string) {
    super(
      "DUPLICATE_MEMBER",
      `duplicate member name after escape decoding: ${escapeDisplay(member)}`,
    );
    this.name = "DuplicateMemberError";
    this.member = member;
  }
}

/** Bornes de ressources — généreuses pour les documents visés
 *  (preuves, clés, attestations), infranchissables pour un texte
 *  hostile. */
export const STRICT_JSON_MAX_DEPTH = 128;
export const STRICT_JSON_MAX_INPUT_CHARS = 16 * 1024 * 1024;

const WS = new Set([" ", "\t", "\n", "\r"]);
const HEX = /^[0-9a-fA-F]{4}$/;

export function parseStrictJson(text: string): unknown {
  if (text.length > STRICT_JSON_MAX_INPUT_CHARS) {
    throw new StrictJsonError(
      "TOO_LARGE",
      `input exceeds ${String(STRICT_JSON_MAX_INPUT_CHARS)} characters`,
    );
  }
  let pos = 0;

  function fail(message: string): never {
    throw new StrictJsonError(
      "INVALID_JSON",
      `${message} at offset ${String(pos)}`,
    );
  }

  function skipWs(): void {
    while (pos < text.length && WS.has(text.charAt(pos))) pos += 1;
  }

  function parseString(): string {
    // text.charAt(pos) === '"'
    pos += 1;
    let out = "";
    for (;;) {
      if (pos >= text.length) fail("unterminated string");
      const ch = text.charAt(pos);
      if (ch === '"') {
        pos += 1;
        return out;
      }
      if (ch === "\\") {
        pos += 1;
        if (pos >= text.length) fail("unterminated escape");
        const esc = text.charAt(pos);
        pos += 1;
        switch (esc) {
          case '"':
            out += '"';
            break;
          case "\\":
            out += "\\";
            break;
          case "/":
            out += "/";
            break;
          case "b":
            out += "\b";
            break;
          case "f":
            out += "\f";
            break;
          case "n":
            out += "\n";
            break;
          case "r":
            out += "\r";
            break;
          case "t":
            out += "\t";
            break;
          case "u": {
            const hex = text.slice(pos, pos + 4);
            if (!HEX.test(hex)) fail("invalid \\u escape");
            out += String.fromCharCode(parseInt(hex, 16));
            pos += 4;
            break;
          }
          default:
            fail("invalid escape");
        }
        continue;
      }
      // Caractères de contrôle bruts interdits dans une chaîne JSON.
      const code = ch.charCodeAt(0);
      if (code < 0x20) fail("raw control character in string");
      out += ch;
      pos += 1;
    }
  }

  function parseNumber(): number {
    const start = pos;
    if (text.charAt(pos) === "-") pos += 1;
    if (pos >= text.length) fail("truncated number");
    if (text.charAt(pos) === "0") {
      pos += 1;
    } else if (/[1-9]/.test(text.charAt(pos))) {
      while (pos < text.length && /[0-9]/.test(text.charAt(pos))) pos += 1;
    } else {
      fail("invalid number");
    }
    if (text.charAt(pos) === ".") {
      pos += 1;
      if (!/[0-9]/.test(text.charAt(pos))) fail("invalid fraction");
      while (pos < text.length && /[0-9]/.test(text.charAt(pos))) pos += 1;
    }
    if (text.charAt(pos) === "e" || text.charAt(pos) === "E") {
      pos += 1;
      if (text.charAt(pos) === "+" || text.charAt(pos) === "-") pos += 1;
      if (!/[0-9]/.test(text.charAt(pos))) fail("invalid exponent");
      while (pos < text.length && /[0-9]/.test(text.charAt(pos))) pos += 1;
    }
    return Number(text.slice(start, pos));
  }

  function parseObject(depth: number): Record<string, unknown> {
    // text.charAt(pos) === '{'
    pos += 1;
    const obj: Record<string, unknown> = {};
    const seen = new Set<string>();
    skipWs();
    if (text.charAt(pos) === "}") {
      pos += 1;
      return obj;
    }
    for (;;) {
      skipWs();
      if (text.charAt(pos) !== '"') fail("object member name must be a string");
      const name = parseString();
      // Comparaison APRÈS décodage des échappements : parseString a
      // déjà normalisé — "dec\u0069sion" et "decision" sont le même nom.
      if (seen.has(name)) throw new DuplicateMemberError(name);
      seen.add(name);
      skipWs();
      if (text.charAt(pos) !== ":") fail("missing colon");
      pos += 1;
      skipWs();
      const value = parseValue(depth + 1);
      Object.defineProperty(obj, name, {
        value,
        writable: true,
        enumerable: true,
        configurable: true,
      });
      skipWs();
      const ch = text.charAt(pos);
      if (ch === ",") {
        pos += 1;
        continue;
      }
      if (ch === "}") {
        pos += 1;
        return obj;
      }
      fail("missing comma or closing brace in object");
    }
  }

  function parseArray(depth: number): unknown[] {
    // text.charAt(pos) === '['
    pos += 1;
    const arr: unknown[] = [];
    skipWs();
    if (text.charAt(pos) === "]") {
      pos += 1;
      return arr;
    }
    for (;;) {
      skipWs();
      arr.push(parseValue(depth + 1));
      skipWs();
      const ch = text.charAt(pos);
      if (ch === ",") {
        pos += 1;
        continue;
      }
      if (ch === "]") {
        pos += 1;
        return arr;
      }
      fail("missing comma or closing bracket in array");
    }
  }

  function parseValue(depth: number): unknown {
    if (depth > STRICT_JSON_MAX_DEPTH) {
      throw new StrictJsonError(
        "TOO_DEEP",
        `nesting exceeds ${String(STRICT_JSON_MAX_DEPTH)} levels`,
      );
    }
    skipWs();
    const ch = text.charAt(pos);
    if (ch === "{") return parseObject(depth);
    if (ch === "[") return parseArray(depth);
    if (ch === '"') return parseString();
    if (ch === "t") {
      if (text.slice(pos, pos + 4) !== "true") fail("invalid literal");
      pos += 4;
      return true;
    }
    if (ch === "f") {
      if (text.slice(pos, pos + 5) !== "false") fail("invalid literal");
      pos += 5;
      return false;
    }
    if (ch === "n") {
      if (text.slice(pos, pos + 4) !== "null") fail("invalid literal");
      pos += 4;
      return null;
    }
    if (ch === "-" || /[0-9]/.test(ch)) return parseNumber();
    fail("unexpected character");
  }

  skipWs();
  const value = parseValue(1);
  skipWs();
  if (pos !== text.length) fail("trailing characters");
  return value;
}
