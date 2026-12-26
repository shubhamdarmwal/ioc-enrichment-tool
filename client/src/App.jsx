// App.jsx - the whole page: one input box, and the answers under it.
//
// A single lookup and a bulk job can be on screen at the same time: looking
// up one IOC while a long bulk job runs doesn't hide the job.

import { useState } from 'react';
import { IocInput } from './components/IocInput.jsx';
import { VerdictCard } from './components/VerdictCard.jsx';
import { ErrorBanner } from './components/ErrorBanner.jsx';
import { BulkResults } from './components/BulkResults.jsx';
import { useLookup } from './hooks/useLookup.js';
import { useBulkJob } from './hooks/useBulkJob.js';
import { useSourcesStatus } from './hooks/useSourcesStatus.js';
import { SourceStatus } from './components/SourceStatus.jsx';

export function App() {
  const [text, setText] = useState('');
  const single = useLookup();
  const bulk = useBulkJob();
  const bulkBusy = bulk.status === 'starting' || bulk.status === 'running';
  // Refresh the limits line whenever a lookup or job changes state, and every
  // few seconds while a job runs.
  const sources = useSourcesStatus({ refreshKey: `${single.status}:${bulk.status}:${bulk.job?.done ?? 0}`, live: bulkBusy });

  return (
    <div className="page">
      <header className="page-head">
        <h1>IOC Enrichment Tool</h1>
        <p className="muted">One verdict from VirusTotal, AbuseIPDB, AlienVault OTX and URLhaus, with the reasons behind it.</p>
      </header>

      <main>
        <IocInput
          value={text}
          onChange={setText}
          onLookup={single.run}
          onBulk={bulk.start}
          busy={single.status === 'loading'}
          bulkBusy={bulkBusy}
        />
        <SourceStatus sources={sources} bulkSecondsLeft={bulkBusy ? bulk.job?.estimatedSecondsLeft : 0} />

        {single.status === 'loading' && <p className="muted" aria-live="polite">Asking the sources…</p>}
        <ErrorBanner error={single.error} />
        {single.result && <VerdictCard result={single.result} />}

        {bulk.status === 'starting' && <p className="muted" aria-live="polite">Starting the bulk job…</p>}
        <ErrorBanner error={bulk.error} />
        {/* key: a new job starts with a fresh table (no row selected) */}
        {bulk.job && <BulkResults key={bulk.job.jobId} job={bulk.job} status={bulk.status} />}
      </main>

      <footer className="page-foot muted">
        IOCs are shown defanged (evil[.]com) so they can't be opened by accident.
      </footer>
    </div>
  );
}
