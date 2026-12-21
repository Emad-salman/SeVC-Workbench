export function App() {
  return (
    <main className="workspace" aria-labelledby="workbench-title">
      <header className="masthead">
        <span className="wordmark">SeVC / Workbench</span>
        <span className="context">C/C++ source analysis</span>
      </header>
      <section className="intro">
        <p className="eyebrow">Analysis workspace</p>
        <h1 id="workbench-title">SeVC Workbench</h1>
        <p className="description">
          Review candidate slices, inspect the evidence behind each model
          verdict, and follow the MCP calls that produced it.
        </p>
      </section>
    </main>
  );
}
