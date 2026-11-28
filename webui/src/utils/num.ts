/**
 * Parse a numeric input value while preserving valid zero (`0`) values.
 * Only falls back when the input is empty/whitespace or not a finite number.
 */
export function numOrFallback(raw: string | number, fallback: number): number {
  if (typeof raw === "number") {
    return Number.isFinite(raw) ? raw : fallback;
  }
  const trimmed = raw.trim();
  if (trimmed === "") {
    return fallback;
  }
  const parsed = Number(trimmed);
  return Number.isFinite(parsed) ? parsed : fallback;
}
