# UndoScope web UI: design notes

## Where this came from

The brief was to pick a direction from Dribbble, the way the DeskDora UI
was picked. Dribbble could not be read from this machine: its search and
tag pages return an empty body behind a bot check (HTTP 202, zero bytes),
through both the page reader and a direct request. So the direction here
is grounded in two design systems that were read live instead:

- Vercel's Geist documentation (colors and typography pages). The useful
  parts: a gray scale where each step has one job (100 default
  background, 200 hover, 300 active, 400 default border, 900 secondary
  text, 1000 primary text), two page background levels, borders drawn
  once rather than doubled up, a 14px label as the everyday text size,
  13px for dense secondary lines, and mono type paired with labels
  wherever numbers or code appear.
- GitHub's Primer principles: calm, compact, familiar patterns, favour
  focus over features. A file history tool is a list you scan, not a
  dashboard you admire.

The result deliberately matches the system the same author's recent
projects settled on (system type stack, hairlines over boxes, one cyan
accent, no gradients in the chrome), because a person running several of
these tools should not have to relearn each one. Geist supplied the
token discipline; the family resemblance is on purpose.

## The system

- Type: the system stack (`-apple-system, "Segoe UI", Roboto, "Helvetica
  Neue", Arial`) for UI text, the system mono stack for paths, hashes,
  timestamps and code. Body text 14px, secondary lines 13px, page titles
  20px at weight 600. Numbers use tabular figures where the browser
  offers them.
- Spacing: a 4px grid. Page padding 24px, section gaps 16px, row
  padding 8px vertical. Content column capped at 1080px, left aligned.
- Colour, light: page background #fdfdfd, raised surface #f5f5f5, text
  #171717, secondary text #666666, hairline border #e5e5e5.
- Colour, dark: page background #111111, raised surface #1a1a1a, text
  #ededed, secondary text #a1a1a1, hairline border #2e2e2e.
- Accent: one cyan, #0891b2 in light mode and #22d3ee in dark, used for
  links, the primary button, and the detected-event marker. Nothing else
  is coloured except diff lines (green/red washes at low alpha) and the
  destructive button, which is red text on a hairline border, never a
  red slab.
- Shape: 6px radius on buttons and inputs, 8px on panels. Borders are
  1px hairlines; panels are separated by a border and a background step,
  not by shadows. No gradients anywhere in the chrome.
- Theme: follows `prefers-color-scheme`, with a manual toggle in the
  header that stores the choice in the browser. Both themes are the
  same layout; only the tokens change.

## Layout

- A slim header: the word UndoScope, the watched folder path in mono,
  links to Files, Timeline, Search, Rewind and Retention, the pause
  button, the theme toggle. One line, hairline underneath.
- The search page (added in v1.1) is the same system with no new
  parts: one text input, one select, the primary button, and results
  as version rows with the matching event or content line under each.
- Whole-machine mode (v2.0) adds one row and no new parts: when the
  server fronts several stores, a switcher row under the header lists
  every watched folder in mono, the current one in the accent colour,
  each a link. With one store the row does not exist.
- Home is the file list: one row per file, path in mono, latest change
  in words, version count and size right aligned. Rows are links, not
  cards.
- The timeline is a single column of versions, newest first, each with
  its semantic events indented under it, the same sentences the CLI
  prints. Detected events carry the word "detected" and the confidence,
  in the accent colour, never hidden in a tooltip.
- A version page shows the events, a line diff against the previous
  version, the content, and one restore button. Rewind and prune live
  on their own pages with the form first and the warnings in plain
  text above the button, not in a modal.

## Rules the UI keeps

- Nothing the CLI would not say: no marketing copy, no badges, no
  counts dressed up as achievements.
- Every destructive action (restore, rewind, prune) states what it
  does to the current state before the button, in the same size text
  as everything else.
- The word "detected" appears wherever the engine guessed. Certainty
  is never implied by styling.
