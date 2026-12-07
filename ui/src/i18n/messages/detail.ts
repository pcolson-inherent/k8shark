// Namespace skeleton (lot 0): intentionally empty. The i18n lane owning the
// components fills this in — en first, then `fr: DetailMessages` typed against
// `typeof en` so tsc fails on any missing or mis-typed key.
// Owning components: EntryDetail, ExplainError, ExplainConnection,
// ClipboardButton, Modal.

export const en = {};
export type DetailMessages = typeof en;

export const fr: DetailMessages = {};
