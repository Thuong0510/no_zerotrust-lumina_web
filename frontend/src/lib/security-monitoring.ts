import { useEffect, useRef, useState } from 'react';
import { api, APIError } from './client';

const intervalMs = 10000;

export function pollingDelay(failures: number, retryAfter = 0) {
  const delay = failures ? Math.min(300000, 30000 * 2 ** Math.min(failures, 4)) : intervalMs;
  return Math.max(delay, Math.min(3600000, retryAfter * 1000));
}

type ResourceState<T> = { path?: string; data?: T; error?: string; updatedAt?: string; loading: boolean };

export function useMonitoringResource<T>(path: string | undefined, revision: number, onExpired?: () => void, poll = true) {
  const [state, setState] = useState<ResourceState<T>>({ loading: Boolean(path) });
  const expireRef = useRef(onExpired);
  expireRef.current = onExpired;
  const refreshRef = useRef<() => void>(undefined);
  const previousRequest = useRef({ path, revision });

  useEffect(() => {
    if (!path) {
      setState({ loading: false });
      return;
    }

    let live = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let request: AbortController | undefined;
    let refreshPending = false;
    let failures = 0;
    let stopped = false;
    const hidden = () => document.visibilityState === 'hidden';

    async function run(manual = false) {
      if (!path || !live || request || stopped || hidden()) return;

      refreshPending = false;
      const controller = new AbortController();
      request = controller;
      const startedAt = Date.now();
      let delay = intervalMs;
      setState(previous => previous.path === path
        ? { ...previous, loading: manual || previous.loading || !previous.data }
        : { path, loading: true });

      try {
        const data = await api(path, 'GET', undefined, { signal: controller.signal, timeoutMs: 12000 }) as T;
        if (live && !controller.signal.aborted && !refreshPending) {
          setState({ path, data, loading: false, updatedAt: new Date().toISOString() });
          failures = 0;
        }
      } catch (error: unknown) {
        if (live && !controller.signal.aborted && !refreshPending) {
          const e = error as APIError;
          delay = pollingDelay(++failures, e.retryAfterSeconds);
          setState(previous => ({
            ...(previous.path === path ? previous : {}),
            path,
            error: e.message || 'Không thể tải dữ liệu giám sát.',
            loading: false,
          }));
          stopped = [400, 401, 403, 404, 422].includes(e.status);
          if (e.status === 401) expireRef.current?.();
        }
      } finally {
        request = undefined;
        if (live && !hidden() && !stopped) {
          if (refreshPending) void run(true);
          else if (poll) {
            const remaining = failures ? delay : Math.max(0, delay - (Date.now() - startedAt));
            timer = setTimeout(() => void run(), remaining);
          }
        }
      }
    }

    const refresh = () => {
      clearTimeout(timer);
      stopped = false;
      refreshPending = true;
      if (request && !hidden()) setState(previous => ({ ...previous, loading: true }));
      void run(true);
    };
    const visibility = () => {
      clearTimeout(timer);
      if (hidden()) {
        if (request) refreshPending = true;
        request?.abort();
      } else if (poll || refreshPending) {
        void run(refreshPending);
      }
    };

    // Also load non-polling resources if mounted while the document is hidden.
    refreshPending = hidden();
    refreshRef.current = refresh;
    document.addEventListener('visibilitychange', visibility);
    void run();
    return () => {
      live = false;
      refreshRef.current = undefined;
      request?.abort();
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', visibility);
    };
  }, [path, poll]);

  useEffect(() => {
    const previous = previousRequest.current;
    previousRequest.current = { path, revision };
    if (previous.path === path && previous.revision !== revision) refreshRef.current?.();
  }, [path, revision]);

  return state.path === path ? state : { loading: Boolean(path), data: undefined, error: undefined, updatedAt: undefined };
}

export const monitoringTime = (value: string) => new Date(value).toLocaleString('vi-VN');
