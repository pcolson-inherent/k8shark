// Namespace skeleton (lot 0): intentionally empty. The i18n lane owning the
// components fills this in — en first, then `fr: AnalysisMessages` typed against
// `typeof en` so tsc fails on any missing or mis-typed key.
// Owning components: ServiceMap, GraphEdges, TopView, FailuresView, DnsView,
// TrafficDiffView, PoliciesView, NamespacesView.

export const en = {};
export type AnalysisMessages = typeof en;

export const fr: AnalysisMessages = {};
