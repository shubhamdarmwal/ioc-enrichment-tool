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

export function App() {
  const [text, setText] = useState('');
  const single = useLookup();
  const bulk = useBulkJob();
  const bulkBusy = bulk.status === 'starting' || bulk.status === 'running';

  return (
    <div className="page">
      <header className="page-head">
        <h1>IOC Enrichment Tool</h1>
        <p className="muted">One verdict from VirusTotal, AbuseIPDB and AlienVault OTX, with the reasons behind it.</p>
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
