// App.jsx - the whole page: one input box, and the answers under it.
//
// A single lookup and a bulk job can be on screen at the same time: looking
// up one IOC while a long bulk job runs doesn't hide the job.

import { useRef, useState } from 'react';
import { PageHeader } from './components/PageHeader.jsx';
import { Examples } from './components/Examples.jsx';
import { IocInput } from './components/IocInput.jsx';
import { Loading } from './components/Loading.jsx';
import { VerdictCard } from './components/VerdictCard.jsx';
import { ErrorBanner } from './components/ErrorBanner.jsx';
import { BulkResults } from './components/BulkResults.jsx';
import { useLookup } from './hooks/useLookup.js';
import { useBulkJob } from './hooks/useBulkJob.js';
import { useSourcesStatus } from './hooks/useSourcesStatus.js';
import { SourceStatus } from './components/SourceStatus.jsx';

export function App() {
  const [text, setText] = useState('');
  const mainRef = useRef(null);
  const single = useLookup();
  const bulk = useBulkJob();
  const bulkBusy = bulk.status === 'starting' || bulk.status === 'running';
  const nothingYet = single.status === 'idle' && bulk.status === 'idle';
  // Refresh the limits line whenever a lookup or job changes state, and every
  // few seconds while a job runs.
  const sources = useSourcesStatus({ refreshKey: `${single.status}:${bulk.status}:${bulk.job?.done ?? 0}`, live: bulkBusy });

  function tryExample(ioc) {
    setText(ioc);
    single.run(ioc);
    // The clicked button disappears, so keyboard users continue from here.
    mainRef.current?.focus();
  }

  return (
    <div className="page">
      <PageHeader />

      <main ref={mainRef} tabIndex={-1}>
        <IocInput
          value={text}
          onChange={setText}
          onLookup={single.run}
          onBulk={bulk.start}
          busy={single.status === 'loading'}
          bulkBusy={bulkBusy}
        />
        <SourceStatus sources={sources} bulkSecondsLeft={bulkBusy ? bulk.job?.estimatedSecondsLeft : 0} />
        {nothingYet && <Examples onPick={tryExample} />}

        {single.status === 'loading' && <Loading text="Asking the sources…" />}
        <ErrorBanner error={single.error} />
        {single.result && <VerdictCard result={single.result} />}

        {bulk.status === 'starting' && <Loading text="Starting the bulk job…" />}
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
