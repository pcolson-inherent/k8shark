import { useCallback, useEffect, useMemo, useState } from "react";
import { boundedRequest } from "./boundedRequest";
import type { FieldMeta, FieldsResponse, FieldValue } from "./types";

const POLL_MS = 15_000;

export interface FieldsState {
  fields: FieldMeta[];
  byName: Map<string, FieldMeta>;
  lazyValues: (field: string, prefix: string) => Promise<FieldValue[]>;
}

// useFields fetches the IFL field catalog (GET /api/fields) on mount and
// polls every 15s since observed values drift as traffic flows. Fetch
// failures are fail-soft: the last-known `fields` array is kept so the
// autocomplete dropdown doesn't flicker empty on a transient network blip.
export function useFields(): FieldsState {
  const [fields, setFields] = useState<FieldMeta[]>([]);

  useEffect(() => {
    let active: ReturnType<typeof boundedRequest<FieldMeta[] | undefined>> | undefined;
    let cancelled = false;

    const load = async () => {
      if (active) return;
      const attempt = boundedRequest(async (signal) => {
        const res = await fetch("/api/fields", { signal });
        if (!res.ok) return undefined;
        const data: FieldsResponse = await res.json();
        return Array.isArray(data.fields) ? data.fields : undefined;
      }, 31_000);
      active = attempt;
      try {
        const fields = await attempt.promise;
        if (!cancelled && fields) setFields(fields);
      } catch {
        // fail-soft: keep last-known fields, don't clear on transient errors.
      } finally {
        if (active === attempt) active = undefined;
      }
    };

    load();
    const id = setInterval(load, POLL_MS);
    return () => {
      clearInterval(id);
      cancelled = true;
      active?.cancel();
    };
  }, []);

  const byName = useMemo(() => {
    const m = new Map<string, FieldMeta>();
    for (const f of fields) m.set(f.name, f);
    return m;
  }, [fields]);

  const lazyValues = useCallback(async (field: string, prefix: string): Promise<FieldValue[]> => {
    try {
      const q = new URLSearchParams({ prefix, limit: "50" });
      const res = await fetch(`/api/fields/${encodeURIComponent(field)}/values?${q.toString()}`);
      if (!res.ok) return [];
      const data: { field: string; type: string; values: FieldValue[] } = await res.json();
      return data.values ?? [];
    } catch {
      return [];
    }
  }, []);

  return { fields, byName, lazyValues };
}
