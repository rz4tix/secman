import { useCallback, useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import api from '../api/client';
import { errorMessage } from './format';

interface State<T> {
  url: string | null;
  data: T | null;
  error: string | null;
}

/**
 * Loads `url`, again whenever it changes or `reload` is called; null loads
 * nothing. Only the newest request may set the result, so a slow answer never
 * replaces a newer one.
 */
export function useApi<T>(url: string | null) {
  const [state, setState] = useState<State<T>>({ url: null, data: null, error: null });
  // Counts requests; a result is used only if no newer one was started since.
  const requests = useRef({ newest: 0 });

  const reload = useCallback(async () => {
    if (url === null) return;
    const counter = requests.current;
    const request = ++counter.newest;
    try {
      const { data } = await api.get(url);
      if (request !== counter.newest) return;
      setState({ url, data: data.data, error: null });
    } catch (err) {
      if (request !== counter.newest) return;
      const error = errorMessage(err, 'The server could not load this.');
      // A failed refresh keeps what is shown; a failed new query shows nothing.
      setState((previous) => ({ url, data: previous.url === url ? previous.data : null, error }));
    }
  }, [url]);

  useEffect(() => {
    const counter = requests.current;
    // State is set when the server answers, not while the effect runs.
    // oxlint-disable-next-line react/set-state-in-effect
    reload();
    return () => { counter.newest++; };
  }, [reload]);

  // An error belongs to the query that failed, not to the one now loading.
  return { data: state.data, error: state.url === url ? state.error : null, reload };
}

/**
 * Calls `refresh` every `ms` while `active`, and once more when that ends, so
 * the last results of a scan appear. A refresh starts only after the previous
 * one finished, and none runs while the tab is hidden.
 */
export function usePolling(active: boolean, refresh: () => unknown, ms = 4000) {
  const saved = useRef(refresh);
  useEffect(() => { saved.current = refresh; });
  const wasActive = useRef(false);

  useEffect(() => {
    if (!active) {
      if (wasActive.current) {
        wasActive.current = false;
        saved.current();
      }
      return;
    }
    wasActive.current = true;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      if (!document.hidden) await saved.current();
      if (!stopped) timer = setTimeout(tick, ms);
    };
    timer = setTimeout(tick, ms);
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [active, ms]);
}

/** `value`, once it has stopped changing for `ms`. */
export function useDebounced<T>(value: T, ms = 300): T {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setSettled(value), ms);
    return () => clearTimeout(timer);
  }, [value, ms]);
  return settled;
}

/**
 * Filters, tab and page number kept in the address, so that they survive a
 * reload and the back button. Changing anything but the page returns to page 1.
 */
export function useFilters() {
  const [params, setParams] = useSearchParams();
  const get = (key: string) => params.get(key) ?? '';
  const set = (key: string, value: string | number) => {
    setParams((previous) => {
      const next = new URLSearchParams(previous);
      if (value === '') next.delete(key);
      else next.set(key, String(value));
      if (key !== 'page') next.delete('page');
      return next;
    }, { replace: true });
  };
  const page = Math.max(1, Number(params.get('page')) || 1);
  return { get, set, page };
}
