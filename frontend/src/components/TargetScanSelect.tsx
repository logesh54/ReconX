import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { fmtTime } from "./ui";

export interface IntelScanBase {
  scan_id: number;
  target?: string | null;
  scan_created_at?: string | null;
  collected_at?: string | null;
}

export interface TargetScanOption {
  scan_id: number;
  target: string;
  count: number;
  scan_created_at: string | null;
  collected_at: string | null;
}

function timeValue(iso: string | null | undefined): number {
  if (!iso) return 0;
  const value = new Date(iso).getTime();
  return Number.isNaN(value) ? 0 : value;
}

export function buildTargetScanOptions<T extends IntelScanBase>(items: T[]): TargetScanOption[] {
  const map = new Map<number, TargetScanOption>();
  for (const item of items) {
    const existing = map.get(item.scan_id);
    if (existing) {
      existing.count += 1;
      if (timeValue(item.collected_at) > timeValue(existing.collected_at)) {
        existing.collected_at = item.collected_at ?? null;
      }
      if (!existing.target && item.target) existing.target = item.target;
    } else {
      map.set(item.scan_id, {
        scan_id: item.scan_id,
        target: item.target ?? `scan #${item.scan_id}`,
        count: 1,
        scan_created_at: item.scan_created_at ?? null,
        collected_at: item.collected_at ?? null,
      });
    }
  }
  return [...map.values()].sort((a, b) => {
    const byDate = timeValue(b.scan_created_at) - timeValue(a.scan_created_at);
    return byDate !== 0 ? byDate : b.scan_id - a.scan_id;
  });
}

interface IntelFetchResult<T> {
  items: T[];
}

/**
 * Shared target/scan selector state for intelligence pages.
 *
 * `fetchAll` loads the unfiltered (latest-per-target) view, whose rows provide the
 * selectable scan options. `fetchScan` then loads every result for the chosen scan via
 * the API's `scan_id` filter. The selector stays visible while the selected scan loads.
 */
export function useIntelScanResults<T extends IntelScanBase>(
  fetchAll: () => Promise<IntelFetchResult<T>>,
  fetchScan: (scanId: number) => Promise<IntelFetchResult<T>>,
  fetchOptions?: () => Promise<{ items: TargetScanOption[] }>,
) {
  const [items, setItems] = useState<T[]>([]);
  const [options, setOptions] = useState<TargetScanOption[]>([]);
  const [selected, setSelected] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [refreshToken, setRefreshToken] = useState(0);

  const fetchAllRef = useRef(fetchAll);
  const fetchScanRef = useRef(fetchScan);
  const fetchOptionsRef = useRef(fetchOptions);
  fetchAllRef.current = fetchAll;
  fetchScanRef.current = fetchScan;
  fetchOptionsRef.current = fetchOptions;
  const selectedRef = useRef<number | null>(selected);
  selectedRef.current = selected;

  useEffect(() => {
    let stopped = false;
    setLoading(true);
    const optionsRequest = fetchOptionsRef.current
      ? fetchOptionsRef.current().then((res) => res.items)
      : fetchAllRef.current().then((res) => buildTargetScanOptions(res.items));
    optionsRequest
      .then((nextOptions) => {
        if (stopped) return;
        setOptions(nextOptions);
        setError(null);
        if (nextOptions.length === 0) {
          setSelected(null);
          setItems([]);
          setLoading(false);
          return;
        }
        const previous = selectedRef.current;
        const next =
          previous !== null && nextOptions.some((o) => o.scan_id === previous)
            ? previous
            : nextOptions[0].scan_id;
        if (next !== previous) setSelected(next);
      })
      .catch((e) => {
        if (stopped) return;
        setError(e instanceof Error ? e.message : String(e));
        setOptions([]);
        setSelected(null);
        setItems([]);
        setLoading(false);
      });
    return () => {
      stopped = true;
    };
  }, [refreshToken]);

  useEffect(() => {
    if (selected === null) return;
    let stopped = false;
    setLoading(true);
    fetchScanRef
      .current(selected)
      .then((res) => {
        if (stopped) return;
        setItems(res.items);
        setError(null);
      })
      .catch((e) => {
        if (stopped) return;
        setError(e instanceof Error ? e.message : String(e));
        setItems([]);
      })
      .finally(() => {
        if (!stopped) setLoading(false);
      });
    return () => {
      stopped = true;
    };
  }, [selected, refreshToken]);

  const refresh = useCallback(() => setRefreshToken((v) => v + 1), []);

  return { items, options, selected, setSelected, loading, error, refresh };
}

export function TargetScanSelect({
  id = "intel-target",
  options,
  selected,
  onChange,
  countLabel,
}: {
  id?: string;
  options: TargetScanOption[];
  selected: number | null;
  onChange: (scanId: number) => void;
  countLabel?: (count: number) => string;
}) {
  const selectedOption = useMemo(
    () => options.find((o) => o.scan_id === selected) ?? null,
    [options, selected],
  );
  const labelFor = countLabel ?? ((count: number) => `${count} result${count === 1 ? "" : "s"}`);

  return (
    <div className="card mb-4 flex flex-wrap items-center gap-3 p-4">
      <label htmlFor={id} className="label mb-0">
        Target
      </label>
      <select
        id={id}
        aria-label="Select target scan"
        className="input max-w-xl"
        value={selected ?? ""}
        onChange={(e) => onChange(Number(e.target.value))}
      >
        {options.map((o) => (
          <option key={o.scan_id} value={o.scan_id}>
            {o.target} — scan #{o.scan_id} ({labelFor(o.count)}
            {o.scan_created_at ? `, ${fmtTime(o.scan_created_at)}` : ""})
          </option>
        ))}
      </select>
      {selectedOption && (
        <span className="ml-auto text-[12px] text-slate-500">
          {selectedOption.collected_at ? `collected ${fmtTime(selectedOption.collected_at)} · ` : ""}
          <Link to={`/scans/${selectedOption.scan_id}`} className="text-blue-300 hover:text-blue-200">
            scan #{selectedOption.scan_id}
          </Link>
        </span>
      )}
    </div>
  );
}
