// Slug helpers for note titles.

export function slugifyTitle(title) {
  const lowered = title.toLowerCase().normalize("NFKD");
  const ascii = lowered.replace(/[\u0300-\u036f]/g, "");
  const dashed = ascii.replace(/[^a-z0-9]+/g, "-");
  return dashed.replace(/^-+|-+$/g, "").slice(0, 80);
}

export function noteUrl(note) {
  return `/notes/${note.id}-${slugifyTitle(note.title)}`;
}

export function tagUrl(tag) {
  const clean = tag.trim().toLowerCase();
  return `/tags/${encodeURIComponent(clean)}`;
}
