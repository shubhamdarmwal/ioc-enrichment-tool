import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import { RiskMeter } from '../components/RiskMeter.jsx';
// The server decides the verdict with these numbers; the bar only draws them.
import { VERDICT_BANDS } from '../../../server/src/scoring/weights.js';

describe('RiskMeter', () => {
  it("has its marks where the server's verdicts begin", () => {
    const { container } = render(<RiskMeter score={40} />);
    const { SUSPICIOUS_FROM, MALICIOUS_FROM } = VERDICT_BANDS;
    expect(screen.getByText(`Suspicious ${SUSPICIOUS_FROM}+`)).toBeInTheDocument();
    expect(screen.getByText(`Malicious ${MALICIOUS_FROM}+`)).toBeInTheDocument();
    const marks = [...container.querySelectorAll('.risk-mark')].map((m) => m.style.left);
    expect(marks).toEqual([`${SUSPICIOUS_FROM}%`, `${MALICIOUS_FROM}%`]);
  });
});
