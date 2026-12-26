// Panel pieces for the notes sidebar.

interface PanelProps {
  title: string;
  count: number;
}

export function PanelHeader(props: PanelProps) {
  return (
    <header className="panel-head">
      <h2>{props.title}</h2>
      <span className="panel-count">{props.count} notes</span>
    </header>
  );
}

export function EmptyPanel(props: { message: string }) {
  return (
    <div className="panel-empty">
      <p>{props.message}</p>
      <p className="muted">Nothing is recorded here yet.</p>
    </div>
  );
}

export function PanelFooter(props: { updatedAt: string; pinned: boolean }) {
  return (
    <footer className="panel-foot">
      <span>Updated {props.updatedAt}</span>
      {props.pinned ? <span className="pinned">pinned</span> : null}
    </footer>
  );
}
