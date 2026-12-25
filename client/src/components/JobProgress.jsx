// JobProgress.jsx - "12 of 50 done, about 9 min left", with a progress bar.

import { formatSeconds } from '../utils/format.js';

export function JobProgress({ job, status }) {
  const total = job.total ?? 0;
  const done = job.done ?? 0;
  const finished = status === 'done';

  let text;
  if (finished) text = `Done: ${total} of ${total}.`;
  else if (job.estimatedSecondsLeft > 0) text = `${done} of ${total} done, about ${formatSeconds(job.estimatedSecondsLeft)} left.`;
  else text = `${done} of ${total} done…`;

  const extra = [];
  if (job.invalid > 0) extra.push(`${job.invalid} not an IOC`);
  if (job.duplicatesRemoved > 0) extra.push(`${job.duplicatesRemoved} duplicate${job.duplicatesRemoved === 1 ? '' : 's'} removed`);

  return (
    <div className="job-progress">
      <progress max={total || 1} value={finished ? total : done} aria-label="Bulk job progress" />
      <p aria-live="polite">
        {text}
        {extra.length > 0 && <span className="muted"> ({extra.join(', ')})</span>}
      </p>
      {!finished && job.estimatedSecondsLeft > 60 && (
        <p className="muted small">VirusTotal allows 4 lookups a minute on the free plan, so big jobs take a while. You can leave this page open.</p>
      )}
    </div>
  );
}
