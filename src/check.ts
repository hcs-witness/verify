/**
 * Évaluateur JSON Schema minimal : couvre exactement les constructions
 * des schémas exportés (type, const, anyOf, properties, required,
 * additionalProperties, patternProperties, items, pattern, minLength,
 * maxLength, minimum, maximum, uniqueItems, minItems, maxItems,
 * maxProperties). Ce n'est PAS un moteur JSON Schema général — les schémas
 * sont fixes et internes au format de preuve HCS Witness et aux contrats
 * presencebench:report versés dans ce dépôt.
 */

import { isRfc3339UtcPattern, isStrictRfc3339Utc } from "./date.js";

export interface JsonSchema {
  readonly type?: string;
  readonly const?: unknown;
  readonly anyOf?: readonly JsonSchema[];
  readonly properties?: Record<string, JsonSchema>;
  readonly required?: readonly string[];
  readonly additionalProperties?: boolean;
  readonly patternProperties?: Record<string, JsonSchema>;
  readonly items?: JsonSchema;
  /** Unicité des items — couvre les items primitifs (chaînes). */
  readonly uniqueItems?: boolean;
  readonly minItems?: number;
  readonly maxItems?: number;
  readonly pattern?: string;
  readonly minLength?: number;
  /** En points de code Unicode, comme JSON Schema — contrôlée avant
   *  tout motif : une chaîne hors borne n'atteint jamais la regex. */
  readonly maxLength?: number;
  readonly maxProperties?: number;
  readonly minimum?: number;
  readonly maximum?: number;
}

const regexCache = new Map<string, RegExp>();

function regex(pattern: string): RegExp {
  let r = regexCache.get(pattern);
  if (r === undefined) {
    r = new RegExp(pattern);
    regexCache.set(pattern, r);
  }
  return r;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function checkType(type: string, value: unknown): boolean {
  switch (type) {
    case "object":
      return isObject(value);
    case "array":
      return Array.isArray(value);
    case "string":
      return typeof value === "string";
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    case "number":
      return typeof value === "number";
    case "boolean":
      return typeof value === "boolean";
    case "null":
      return value === null;
    default:
      return false;
  }
}

/** Vrai si la chaîne dépasse `max` points de code ; parcours borné. */
function exceedsCodePoints(value: string, max: number): boolean {
  if (value.length <= max) return false;
  if (value.length > max * 2) return true;
  return Array.from(value).length > max;
}

export function checkSchema(schema: JsonSchema, value: unknown): boolean {
  if (schema.anyOf !== undefined) {
    return schema.anyOf.some((s) => checkSchema(s, value));
  }
  if (schema.const !== undefined && value !== schema.const) {
    return false;
  }
  if (schema.type !== undefined && !checkType(schema.type, value)) {
    return false;
  }
  if (typeof value === "string") {
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      return false;
    }
    if (
      schema.maxLength !== undefined &&
      exceedsCodePoints(value, schema.maxLength)
    ) {
      return false;
    }
    if (schema.pattern !== undefined) {
      if (!regex(schema.pattern).test(value)) return false;
      if (isRfc3339UtcPattern(schema.pattern) && !isStrictRfc3339Utc(value)) {
        return false;
      }
    }
  }
  if (typeof value === "number") {
    if (schema.minimum !== undefined && value < schema.minimum) {
      return false;
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      return false;
    }
  }
  if (Array.isArray(value)) {
    if (schema.maxItems !== undefined && value.length > schema.maxItems) {
      return false;
    }
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      return false;
    }
    const items = schema.items;
    if (
      items !== undefined &&
      !value.every((item) => checkSchema(items, item))
    ) {
      return false;
    }
    if (schema.uniqueItems === true && new Set(value).size !== value.length) {
      return false;
    }
  }
  if (isObject(value)) {
    if (
      schema.maxProperties !== undefined &&
      Object.keys(value).length > schema.maxProperties
    ) {
      return false;
    }
    for (const key of schema.required ?? []) {
      if (!Object.hasOwn(value, key)) return false;
    }
    const props = schema.properties ?? {};
    const patterns = Object.entries(schema.patternProperties ?? {}).map(
      ([p, s]) => ({ r: regex(p), s }),
    );
    const strict = schema.additionalProperties === false;
    for (const [key, member] of Object.entries(value)) {
      const known = Object.hasOwn(props, key);
      let matched = false;
      if (known) {
        const sub = props[key];
        if (sub !== undefined && !checkSchema(sub, member)) {
          return false;
        }
      }
      for (const { r, s } of patterns) {
        if (r.test(key)) {
          matched = true;
          if (!checkSchema(s, member)) return false;
        }
      }
      if (!known && !matched && strict) {
        return false;
      }
    }
  }
  return true;
}
