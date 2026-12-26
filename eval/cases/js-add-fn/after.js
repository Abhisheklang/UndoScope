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

export function formatBytes(bytes) {
  const units = ["B", "KB", "MB", "GB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value = value / 1024;
    unit += 1;
  }
  const rounded = unit === 0 ? String(value) : value.toFixed(1);
  return `${rounded} ${units[unit]}`;
}
