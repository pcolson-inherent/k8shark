export const NS_PER_MINUTE = 60_000_000_000n;

// The hub returns RFC3339 timestamps with up to nine fractional digits.
export function timestampNs(value: string) {
  const subMs = /\.(\d{4,9})(?:Z|[+-]\d\d:\d\d)$/.exec(value)?.[1].slice(3);
  return BigInt(Date.parse(value)) * 1_000_000n + BigInt(subMs?.padEnd(6, "0") ?? 0);
}
