// ExportButton.jsx - downloads the job's results as CSV.
// A plain link: the browser downloads the file itself (the server sends
// Content-Disposition: attachment). It also works while the job still runs.

import { jobCsvUrl } from '../api/client.js';

export function ExportButton({ jobId, finished }) {
  return (
    <a className="button secondary" href={jobCsvUrl(jobId)} download>
      {finished ? 'Export CSV' : 'Export CSV (so far)'}
    </a>
  );
}
