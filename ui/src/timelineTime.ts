export const NS_PER_MINUTE = 60_000_000_000n;

// The hub returns RFC3339 timestamps with up to nine fractional digits.
// Unparsable input yields undefined instead of BigInt(NaN)'s RangeError.
export function timestampNs(value: string): bigint | undefined {
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return undefined;
  const subMs = /\.(\d{4,9})(?:Z|[+-]\d\d:\d\d)$/.exec(value)?.[1].slice(3);
  return BigInt(ms) * 1_000_000n + BigInt(subMs?.padEnd(6, "0") ?? 0);
}
