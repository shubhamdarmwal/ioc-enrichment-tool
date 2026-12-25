// BulkResults.jsx - everything for one bulk job: progress, Export, the table,
// and the verdict card of the row you clicked.

import { useState } from 'react';
import { JobProgress } from './JobProgress.jsx';
import { ExportButton } from './ExportButton.jsx';
import { BulkResultsTable } from './BulkResultsTable.jsx';
import { VerdictCard } from './VerdictCard.jsx';

export function BulkResults({ job, status }) {
  const [selectedIndex, setSelectedIndex] = useState(null);
  const items = job.items ?? [];
  const selected = selectedIndex === null ? null : items[selectedIndex]?.result;

  return (
    <section className="card bulk-results" aria-label="Bulk job">
      <header className="bulk-head">
        <h2>Bulk job</h2>
        {job.jobId && <ExportButton jobId={job.jobId} finished={status === 'done'} />}
      </header>
      <JobProgress job={job} status={status} />
      {items.length > 0 && <BulkResultsTable items={items} selectedIndex={selectedIndex} onSelect={setSelectedIndex} />}
      {selected && (
        <div className="bulk-detail">
          <VerdictCard result={selected} />
        </div>
      )}
    </section>
  );
}
