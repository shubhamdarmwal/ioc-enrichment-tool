// Examples.jsx - three safe IOCs to try, shown until the first lookup.
// All three are public and harmless, so anyone can click them.

const EXAMPLES = [
  { ioc: '44d88612fea8a8f36de82e1278abb02f', about: 'EICAR: a harmless antivirus test file' },
  { ioc: '8.8.8.8', about: "Google's public DNS server" },
  { ioc: 'example.com', about: 'A domain reserved for examples' },
];

/** @param {{ onPick: (ioc: string) => void }} props */
export function Examples({ onPick }) {
  return (
    <section className="examples" aria-labelledby="examples-title">
      <h2 id="examples-title">Try a safe example</h2>
      <div className="example-list">
        {EXAMPLES.map(({ ioc, about }) => (
          <button key={ioc} type="button" className="example" onClick={() => onPick(ioc)}>
            <code>{ioc}</code>
            <span className="muted small">{about}</span>
          </button>
        ))}
      </div>
    </section>
  );
}
