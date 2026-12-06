// Protocol identities are deliberately CSS variables rather than fixed hex
// values. styles.css defines accessible dark-theme and light-theme variants;
// the same reference works for badge backgrounds and header dots while keeping
// the JS contract stable.
export const PROTO_COLORS: Record<string, string> = {
  http: "var(--proto-http)",
  dns: "var(--proto-dns)",
  redis: "var(--proto-redis)",
  valkey: "var(--proto-valkey)",
  memcached: "var(--proto-memcached)",
  postgres: "var(--proto-postgres)",
  mysql: "var(--proto-mysql)",
  mongodb: "var(--proto-mongodb)",
  kafka: "var(--proto-kafka)",
  amqp: "var(--proto-amqp)",
  ws: "var(--proto-ws)",
  tcp: "var(--proto-tcp)",
  udp: "var(--proto-udp)",
  icmp: "var(--proto-icmp)",
  cilium: "var(--proto-cilium)",
};

// Fallback for a protocol a newer worker emits but this front doesn't know:
// the neutral default token, defined in both themes in styles.css.
export const UNKNOWN_PROTO_COLOR = "var(--proto-default)";
