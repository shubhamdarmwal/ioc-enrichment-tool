// ReasonList.jsx - "Why?": the plain-language reasons behind the verdict.
// Text from the API is shown as text only (React escapes it), never as HTML.

export function ReasonList({ reasons }) {
  if (!reasons?.length) return null;
  return (
    <section className="reasons">
      <h3>Why?</h3>
      <ul>
        {reasons.map((reason, i) => (
          <li key={i}>{reason}</li>
        ))}
      </ul>
    </section>
  );
}
