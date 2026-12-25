// useSourcesStatus.js - how much of each source's limit is used
// (GET /api/sources/status: numbers only, never keys or IOCs).
//
// Asked once when the page opens, again after every lookup or job change
// (refreshKey), and every 5 seconds while a bulk job is running (live).

import { useEffect, useState } from 'react';
import { sourcesStatus } from '../api/client.js';

export const STATUS_REFRESH_MS = 5000;

export function useSourcesStatus({ refreshKey, live }) {
  const [sources, setSources] = useState(null);

  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    let timer = null;

    const load = () => {
      sourcesStatus({ signal: controller.signal })
        .then((data) => {
          if (cancelled) return;
          setSources(data.sources);
          if (live) timer = setTimeout(load, STATUS_REFRESH_MS);
        })
        // The status line is a nice-to-have: if it fails, just don't show it.
        .catch(() => {});
    };
    load();

    return () => {
      cancelled = true;
      clearTimeout(timer);
      controller.abort();
    };
  }, [refreshKey, live]);

  return sources;
}
