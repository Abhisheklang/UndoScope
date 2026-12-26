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
  padding 8px vertical. Content column capped at 1080px and centred
  (`margin: 0 auto` on the header inner row and on `main`).
- Colour, light: page background #fdfdfd, raised surface #f5f5f5, text
  #171717, secondary text #666666, hairline border #e5e5e5.
- Colour, dark: page background #111111, raised surface #1a1a1a, text
  #ededed, secondary text #a1a1a1, hairline border #2e2e2e.
- Accent: one cyan, #0891b2 in light mode and #22d3ee in dark, used for
  links, the primary button, focus outlines, and the selected item in
  a picker. Detected events are not accent-coloured; they sit in the
  muted event list with the word and the number. Nothing else
  is coloured except diff lines (green/red washes at low alpha) and the
  destructive button, which is red text on a hairline border, never a
  red slab.
- Shape: 6px radius on buttons and inputs, 8px on panels. Borders are
  1px hairlines; panels are separated by a border and a background step,
  not by shadows. The one exception is a picker popover, which carries
  a soft shadow so it reads as floating over the page. No gradients
  anywhere in the chrome.
- Theme: follows `prefers-color-scheme`, with a manual toggle in the
  header that stores the choice in the browser. Both themes are the
  same layout; only the tokens change.

## Layout

- A slim header: the word UndoScope, the watched folder path in mono,
  links to Files, Timeline, Search, Rewind and Retention, the pause
  button, the theme toggle. The header row wraps instead of clipping;
  under 560px the nav takes the full width on its own line. Hairline
  underneath.
- Access: the server prints an address carrying a per-run token, and
  the pages and actions require it. There are no accounts; the token
  is what stops another local process or a random web page driving
  the UI. Nothing in the layout advertises it.
- The search page is the same system with no new parts: one text
  input, one custom dropdown for the event kind, the primary button,
  and results as version rows with the matching event or content line
  under each. There is no native select or native date/time picker
  anywhere in the UI; every dropdown and the date/time picker are
  custom-built in this system, one style across all forms, and their
  popover panels are the only shadowed surfaces.
- Whole-machine mode adds one row and no new parts: when the server
  fronts several stores, a switcher row under the header lists every
  watched folder in mono, the current one in the accent colour, each
  a link. With one store the row does not exist.
- Home is the file list: one row per file, path in mono, latest
  change in words, version count and size right aligned, and a
  "pinned" label where a file is pinned. Rows are links, not cards.
  Below the list sit the Moments table (name, recorded time, a
  Rewind link that preselects that moment) and the Retention
  section; the header's Retention link goes to that section on the
  home page, not to a separate page.
- The timeline is a single column of versions, newest first, each
  with its semantic events indented under it, the same sentences the
  CLI prints, in muted text. Detected events carry the word
  "detected" and the confidence in the sentence itself, never hidden
  in a tooltip and never carried by colour alone. The timeline and
  search show the newest 100 results and say so when more exist.
- A version page shows the events, a line diff against the previous
  version, and the content. Restore is two steps: "Preview this
  restore" first, then a confirm page; only the confirmation
  restores. The file page carries pin/unpin and the compare form
  (two custom version pickers, then a compare page with the diff
  and the named events between the two versions).
- Rewind has its own page: a custom moment dropdown, a custom
  date/time picker, the warnings in plain text, and a confirmation
  step before anything moves. Prune lives in the Retention section
  on the home page, also behind a confirmation step. No modal
  anywhere; confirmations are pages in the same system.
- Responsive: the layout is checked at phone, tablet, desktop and
  intermediate widths. Buttons and fields keep full touch height,
  fields use a size that stops phones zooming on focus, tables stay
  inside the screen on narrow phones, and long paths wrap instead
  of pushing the page sideways.

## Rules the UI keeps

- Nothing the CLI would not say: no marketing copy, no badges, no
  counts dressed up as achievements.
- Every destructive action (restore, rewind, prune) states what it
  does to the current state before the button, in the same size text
  as everything else, and runs only after a preview or confirmation
  step. One click never destroys.
- The word "detected" appears wherever the engine guessed. Certainty
  is never implied by styling.
