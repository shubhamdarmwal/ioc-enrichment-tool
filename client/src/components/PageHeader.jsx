// PageHeader.jsx - the logo, with an eye as the "O", and what the tool does.

import { Eye } from './Eye.jsx';

export function PageHeader() {
  return (
    <header className="page-head">
      {/* aria-label: screen readers say "IOCyou" instead of "I C you" */}
      <h1 className="logo" aria-label="IOCyou">
        I<Eye />C<span className="logo-you">you</span>
      </h1>
      <p className="tagline">Four sources. One clear verdict.</p>
      <p className="muted">VirusTotal, AbuseIPDB, AlienVault OTX and URLhaus, with the reasons behind the score.</p>
    </header>
  );
}
