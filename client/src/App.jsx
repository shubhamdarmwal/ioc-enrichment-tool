// App.jsx - the whole page: one input box, and the answer under it.

import { useState } from 'react';
import { IocInput } from './components/IocInput.jsx';
import { VerdictCard } from './components/VerdictCard.jsx';
import { ErrorBanner } from './components/ErrorBanner.jsx';
import { useLookup } from './hooks/useLookup.js';

export function App() {
  const [text, setText] = useState('');
  const single = useLookup();

  return (
    <div className="page">
      <header className="page-head">
        <h1>IOC Enrichment Tool</h1>
        <p className="muted">One verdict from VirusTotal, AbuseIPDB and AlienVault OTX, with the reasons behind it.</p>
      </header>

      <main>
        <IocInput value={text} onChange={setText} onLookup={single.run} busy={single.status === 'loading'} />

        {single.status === 'loading' && <p className="muted" aria-live="polite">Asking the sources…</p>}
        <ErrorBanner error={single.error} />
        {single.result && <VerdictCard result={single.result} />}
      </main>

      <footer className="page-foot muted">
        IOCs are shown defanged (evil[.]com) so they can't be opened by accident.
      </footer>
    </div>
  );
}
