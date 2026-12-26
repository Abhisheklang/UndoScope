// Row pieces for the notes list.

interface NoteRowProps {
  title: string;
  updatedAt: string;
  pinned: boolean;
}

export function NoteRow(props: NoteRowProps) {
  return (
    <li className="note-row">
      <span className="note-title">{props.title}</span>
      <span className="muted">{props.updatedAt}</span>
      {props.pinned ? <span className="pinned">pinned</span> : null}
    </li>
  );
}

export function NoteList(props: { notes: NoteRowProps[] }) {
  return (
    <ul className="note-list">
      {props.notes.map((note) => (
        <NoteRow
          key={note.title}
          title={note.title}
          updatedAt={note.updatedAt}
          pinned={note.pinned}
        />
      ))}
    </ul>
  );
}
