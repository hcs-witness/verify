export const RFC3339_UTC_PATTERN =
  "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d{1,3})?Z$";
const RFC3339_UTC_NO_FRACTION_PATTERN =
  "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z$";

export function isRfc3339UtcPattern(pattern: string): boolean {
  return (
    pattern === RFC3339_UTC_PATTERN ||
    pattern === RFC3339_UTC_NO_FRACTION_PATTERN
  );
}

const RFC3339_UTC_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?Z$/;

function leapYear(year: number): boolean {
  return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
}

function daysInMonth(year: number, month: number): number {
  switch (month) {
    case 2:
      return leapYear(year) ? 29 : 28;
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    default:
      return 31;
  }
}

export function parseStrictRfc3339Utc(value: string): number | null {
  const match = RFC3339_UTC_RE.exec(value);
  if (match === null) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > daysInMonth(year, month) ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  ) {
    return null;
  }
  const fraction = match[7];
  const millisecond =
    fraction === undefined ? 0 : Number(fraction.padEnd(3, "0"));
  if (year >= 0 && year <= 99) {
    // Date.UTC traite 0-99 comme 1900-1999 et normaliserait le 29
    // février des années bissextiles concernées. Le cycle grégorien de
    // 400 ans (146097 jours) préserve exactement le calendrier.
    return (
      Date.UTC(year + 400, month - 1, day, hour, minute, second, millisecond) -
      146097 * 86_400_000
    );
  }
  return Date.UTC(year, month - 1, day, hour, minute, second, millisecond);
}

export function isStrictRfc3339Utc(value: string): boolean {
  return parseStrictRfc3339Utc(value) !== null;
}

export function parseStrictRfc3339UtcOrNaN(value: string): number {
  return parseStrictRfc3339Utc(value) ?? Number.NaN;
}
