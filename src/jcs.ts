import canonicalize from "canonicalize";

function stringHasLoneSurrogate(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
      } else {
        return true;
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

export function hasLoneSurrogate(value: unknown): boolean {
  const seen = new Set<object>();
  const scan = (current: unknown): boolean => {
    if (typeof current === "string") return stringHasLoneSurrogate(current);
    if (typeof current !== "object" || current === null) return false;
    if (seen.has(current)) return false;
    seen.add(current);
    try {
      if (Array.isArray(current)) return current.some(scan);
      return Object.entries(current).some(
        ([key, member]) => stringHasLoneSurrogate(key) || scan(member),
      );
    } finally {
      seen.delete(current);
    }
  };
  return scan(value);
}

export class NonJsonValueError extends Error {
  constructor(path: string, reason: string) {
    super(`non-JSON value at ${path}: ${reason}`);
    this.name = "NonJsonValueError";
  }
}

function assertJsonValue(
  value: unknown,
  path: string,
  seen: Set<object>,
): void {
  if (value === undefined) {
    throw new NonJsonValueError(path, "undefined");
  }
  if (value === null) {
    return;
  }
  switch (typeof value) {
    case "boolean":
      return;
    case "string":
      // RFC 8785 opère sur des scalaires Unicode : une demi-paire de
      // substitution isolée rend la canonisation impossible — la valeur
      // n'est pas un texte JSON canonisable, au même titre qu'un nombre
      // non fini. Sans ce rejet, la bibliothèque de canonisation lève
      // une erreur non typée qui échappe au traitement des vérificateurs.
      if (stringHasLoneSurrogate(value)) {
        throw new NonJsonValueError(path, "lone surrogate");
      }
      return;
    case "number":
      if (!Number.isFinite(value)) {
        throw new NonJsonValueError(path, "non-finite number");
      }
      return;
    case "object":
      break;
    default:
      throw new NonJsonValueError(path, typeof value);
  }
  const obj = value;
  if (seen.has(obj)) {
    throw new NonJsonValueError(path, "cyclic reference");
  }
  seen.add(obj);
  try {
    if (Array.isArray(obj)) {
      obj.forEach((item, index) => {
        assertJsonValue(item, `${path}[${String(index)}]`, seen);
      });
      return;
    }
    const proto: unknown = Object.getPrototypeOf(obj);
    if (proto !== Object.prototype && proto !== null) {
      throw new NonJsonValueError(path, "non-plain object");
    }
    for (const [key, member] of Object.entries(obj)) {
      assertJsonValue(key, `${path}<key>`, seen);
      assertJsonValue(member, `${path}.${key}`, seen);
    }
  } finally {
    seen.delete(obj);
  }
}

export function canonicalBytes(value: unknown): Uint8Array {
  assertJsonValue(value, "$", new Set());
  const out = canonicalize(value);
  if (out === undefined) {
    throw new NonJsonValueError("$", "canonicalize returned undefined");
  }
  return new TextEncoder().encode(out);
}
