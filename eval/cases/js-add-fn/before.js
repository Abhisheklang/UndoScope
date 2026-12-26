// Small formatting helpers for the notes list.

export function truncateTitle(title, maxLength) {
  const clean = title.trim().replace(/\s+/g, " ");
  if (clean.length <= maxLength) {
    return clean;
  }
  return clean.slice(0, maxLength - 1).trimEnd() + "...";
}

export function pluralise(count, singular, plural) {
  if (count === 1) {
    return `1 ${singular}`;
  }
  return `${count} ${plural}`;
}
