// Namespace skeleton (lot 0): intentionally empty. The i18n lane owning the
// components fills this in — en first, then `fr: TrafficMessages` typed against
// `typeof en` so tsc fails on any missing or mis-typed key.
// Owning components: TrafficTable, TrafficEmptyState, CompareView.

export const en = {};
export type TrafficMessages = typeof en;

export const fr: TrafficMessages = {};
