// Eye.jsx - the eye from the IOCyou logo, drawn as SVG (a picture made of shapes).
// It is decoration only, so screen readers skip it.

import { useId } from 'react';

const OUTLINE = 'M5 52 C38 2 122 2 155 52 C122 98 38 98 5 52Z';

export function Eye() {
  // ids must be unique on the page, even when two eyes are shown.
  const id = useId();
  const clipId = `${id}clip`;
  const irisId = `${id}iris`;
  return (
    <svg className="eye" viewBox="0 0 160 100" aria-hidden="true">
      <defs>
        <clipPath id={clipId}>
          <path d={OUTLINE} />
        </clipPath>
        <radialGradient id={irisId}>
          <stop offset="35%" stopColor="#79b0ff" />
          <stop offset="100%" stopColor="#1f6feb" />
        </radialGradient>
      </defs>
      <path d={OUTLINE} fill="#fff" />
      <g clipPath={`url(#${clipId})`}>
        <g className="iris">
          <circle cx="80" cy="49" r="32" fill={`url(#${irisId})`} stroke="#0b3d91" strokeWidth="4" />
          <circle cx="80" cy="49" r="15" fill="#0a0d12" />
          <circle cx="90" cy="38" r="7" fill="#fff" />
        </g>
      </g>
      {/* currentColor: the outline follows the text colour, in light and dark */}
      <path d={OUTLINE} fill="none" stroke="currentColor" strokeWidth="7" strokeLinejoin="round" />
    </svg>
  );
}
