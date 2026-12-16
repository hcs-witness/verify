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

type ObjectFrame = {
  readonly kind: "object";
  readonly obj: Record<string, unknown>;
  readonly seen: Set<string>;
  state: "key-or-end" | "key" | "colon" | "value" | "comma-or-end";
  pendingName: string | undefined;
};

type ArrayFrame = {
  readonly kind: "array";
  readonly arr: unknown[];
  state: "value-or-end" | "value" | "comma-or-end";
};

type Frame = ObjectFrame | ArrayFrame;

/**
 * Parseur itératif commun. La pile des conteneurs est explicite : un
 * texte profond ne peut jamais transformer la pile d'appels JavaScript
 * en erreur interne. En mode strict, le premier doublon est rejeté ;
 * en mode reprise après doublon, le dernier gagne comme JSON.parse,
 * mais les bornes de taille et de profondeur restent identiques.
 */
function parseJson(text: string, rejectDuplicates: boolean): unknown {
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

  function failTooDeep(): never {
    throw new StrictJsonError(
      "TOO_DEEP",
      `nesting exceeds ${String(STRICT_JSON_MAX_DEPTH)} levels`,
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

  const stack: Frame[] = [];
  const root: { value: unknown; complete: boolean } = {
    value: undefined,
    complete: false,
  };

  function defineMember(
    obj: Record<string, unknown>,
    name: string,
    value: unknown,
  ): void {
    Object.defineProperty(obj, name, {
      value,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }

  function completeValue(value: unknown): void {
    const parent = stack.at(-1);
    if (parent === undefined) {
      root.value = value;
      root.complete = true;
      return;
    }
    if (parent.kind === "array") {
      parent.arr.push(value);
      parent.state = "comma-or-end";
      return;
    }
    if (parent.pendingName === undefined) {
      throw new Error("object value without pending member name");
    }
    defineMember(parent.obj, parent.pendingName, value);
    parent.pendingName = undefined;
    parent.state = "comma-or-end";
  }

  function closeFrame(): void {
    const frame = stack.pop();
    if (frame === undefined) throw new Error("closing without open value");
    completeValue(frame.kind === "object" ? frame.obj : frame.arr);
  }

  function parseValueOrOpenContainer(): void {
    // La profondeur est celle de la valeur à lire, feuille comprise,
    // exactement comme le parseur récursif précédent : racine = 1.
    const depth = stack.length + 1;
    if (depth > STRICT_JSON_MAX_DEPTH) failTooDeep();
    skipWs();
    const ch = text.charAt(pos);
    if (ch === "{") {
      pos += 1;
      stack.push({
        kind: "object",
        obj: {},
        seen: new Set<string>(),
        state: "key-or-end",
        pendingName: undefined,
      });
      return;
    }
    if (ch === "[") {
      pos += 1;
      stack.push({ kind: "array", arr: [], state: "value-or-end" });
      return;
    }
    if (ch === '"') {
      completeValue(parseString());
      return;
    }
    if (ch === "t") {
      if (text.slice(pos, pos + 4) !== "true") fail("invalid literal");
      pos += 4;
      completeValue(true);
      return;
    }
    if (ch === "f") {
      if (text.slice(pos, pos + 5) !== "false") fail("invalid literal");
      pos += 5;
      completeValue(false);
      return;
    }
    if (ch === "n") {
      if (text.slice(pos, pos + 4) !== "null") fail("invalid literal");
      pos += 4;
      completeValue(null);
      return;
    }
    if (ch === "-" || /[0-9]/.test(ch)) {
      completeValue(parseNumber());
      return;
    }
    fail("unexpected character");
  }

  for (;;) {
    const frame = stack.at(-1);
    if (frame === undefined) {
      if (root.complete) break;
      parseValueOrOpenContainer();
      continue;
    }

    if (frame.kind === "array") {
      if (frame.state === "value-or-end") {
        skipWs();
        if (text.charAt(pos) === "]") {
          pos += 1;
          closeFrame();
          continue;
        }
        parseValueOrOpenContainer();
        continue;
      }
      if (frame.state === "value") {
        parseValueOrOpenContainer();
        continue;
      }
      skipWs();
      const ch = text.charAt(pos);
      if (ch === ",") {
        pos += 1;
        frame.state = "value";
        continue;
      }
      if (ch === "]") {
        pos += 1;
        closeFrame();
        continue;
      }
      fail("missing comma or closing bracket in array");
    }

    if (frame.state === "key-or-end" || frame.state === "key") {
      skipWs();
      if (frame.state === "key-or-end" && text.charAt(pos) === "}") {
        pos += 1;
        closeFrame();
        continue;
      }
      if (text.charAt(pos) !== '"') fail("object member name must be a string");
      const name = parseString();
      // Comparaison APRÈS décodage des échappements : parseString a
      // déjà normalisé — "dec\u0069sion" et "decision" sont le même nom.
      if (frame.seen.has(name) && rejectDuplicates) {
        throw new DuplicateMemberError(name);
      }
      frame.seen.add(name);
      frame.pendingName = name;
      frame.state = "colon";
      continue;
    }
    if (frame.state === "colon") {
      skipWs();
      if (text.charAt(pos) !== ":") fail("missing colon");
      pos += 1;
      frame.state = "value";
      continue;
    }
    if (frame.state === "value") {
      parseValueOrOpenContainer();
      continue;
    }
    skipWs();
    const ch = text.charAt(pos);
    if (ch === ",") {
      pos += 1;
      frame.state = "key";
      continue;
    }
    if (ch === "}") {
      pos += 1;
      closeFrame();
      continue;
    }
    fail("missing comma or closing brace in object");
  }

  skipWs();
  if (pos !== text.length) fail("trailing characters");
  return root.value;
}

export function parseStrictJson(text: string): unknown {
  return parseJson(text, true);
}

/**
 * Relecture de secours après DUPLICATE_MEMBER : même grammaire, mêmes
 * bornes, dernier membre gagnant. Elle sert uniquement à produire un
 * rapport riche ; l'appelant conserve le rejet définitif du document.
 */
export function parseJsonAllowingDuplicateMembers(text: string): unknown {
  return parseJson(text, false);
}
