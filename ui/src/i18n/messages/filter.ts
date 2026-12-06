// Namespace skeleton (lot 0): intentionally empty. The i18n lane owning the
// components fills this in — en first, then `fr: FilterMessages` typed against
// `typeof en` so tsc fails on any missing or mis-typed key.
// Owning components: FilterBar, FilterSuggest, SavedViews, RangeBar,
// BaselineControl, query.ts#rangeLabel.

export const en = {};
export type FilterMessages = typeof en;

export const fr: FilterMessages = {};
