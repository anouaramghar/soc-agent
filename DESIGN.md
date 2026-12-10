---
name: Agent SOC IA
description: Analyst web app where every Wazuh alert is a tracked case and the visa is the one stop that waits for a human.
colors:
  ground: "#f4f6fb"
  card: "#ffffff"
  ink: "#14213d"
  muted: "#5c6785"
  line: "#e3e7f1"
  line-strong: "#c5cce0"
  blue: "#3b5bdb"
  blue-deep: "#2f4ac0"
  blue-soft: "#edf1ff"
  visa-bar: "#fbfcff"
  row-hover: "#f8f9fd"
  red: "#c92a2a"
  red-soft: "#fff0f0"
  red-line: "#ffd0d0"
  injection-mark: "#ffc9c9"
  amber: "#b8460b"
  amber-soft: "#fff4e6"
  warning-ink: "#6f2c06"
  green: "#237032"
  green-soft: "#ebfbee"
  notice-green-ink: "#1b5225"
  notice-red-ink: "#8a1c1c"
  hour-1: "#dbe2fb"
  hour-2: "#9fb0f0"
  notify-mark: "#8da2f2"
  ignore-mark: "#9aa3b8"
typography:
  display: { fontFamily: "Onest, Segoe UI, system-ui, sans-serif", fontSize: "2.75rem", fontWeight: 800, lineHeight: 1, letterSpacing: "-0.03em", fontFeature: "tnum" }
  headline: { fontFamily: "Onest, Segoe UI, system-ui, sans-serif", fontSize: "2rem", fontWeight: 800, lineHeight: 1.15, letterSpacing: "-0.02em" }
  file-title: { fontFamily: "Onest, Segoe UI, system-ui, sans-serif", fontSize: "1.6rem", fontWeight: 800, lineHeight: 1.2, letterSpacing: "-0.02em" }
  title: { fontFamily: "Onest, Segoe UI, system-ui, sans-serif", fontSize: "1.25rem", fontWeight: 700, lineHeight: 1.3, letterSpacing: "-0.01em" }
  body: { fontFamily: "Onest, Segoe UI, system-ui, sans-serif", fontSize: "15px", fontWeight: 400, lineHeight: 1.5 }
  label: { fontFamily: "Onest, Segoe UI, system-ui, sans-serif", fontSize: "0.8rem", fontWeight: 600, lineHeight: 1.5 }
  case-number: { fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace", fontSize: "0.875rem", fontWeight: 600, letterSpacing: "0.01em", fontFeature: "tnum" }
  mono: { fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace", fontSize: "0.82rem", fontWeight: 400, lineHeight: 1.65 }
rounded:
  mark: "4px"
  cell: "6px"
  field: "10px"
  inner: "12px"
  index: "14px"
  card: "16px"
  pill: "999px"
spacing:
  xs: "0.35rem"
  sm: "0.65rem"
  md: "1rem"
  lg: "1.25rem"
  xl: "1.5rem"
  2xl: "1.75rem"
components:
  button-outline: { backgroundColor: "{colors.card}", textColor: "{colors.ink}", rounded: "{rounded.inner}", padding: "0.5rem 1.35rem", height: "3rem" }
  button-outline-hover: { backgroundColor: "{colors.ink}", textColor: "{colors.card}" }
  button-primary: { backgroundColor: "{colors.blue}", textColor: "{colors.card}", rounded: "{rounded.inner}", padding: "0.5rem 1.35rem", height: "3rem" }
  button-primary-hover: { backgroundColor: "{colors.blue-deep}" }
  button-visa: { backgroundColor: "{colors.card}", textColor: "{colors.ink}", rounded: "{rounded.inner}", padding: "0.5rem 1.25rem", height: "3rem", width: "11rem" }
  button-visa-hover: { backgroundColor: "{colors.ink}", textColor: "{colors.card}" }
  input-field: { backgroundColor: "{colors.card}", textColor: "{colors.ink}", rounded: "{rounded.field}", padding: "0.4rem 0.8rem", height: "2.75rem" }
  card: { backgroundColor: "{colors.card}", textColor: "{colors.ink}", rounded: "{rounded.card}", padding: "1.25rem 1.5rem" }
  fact: { backgroundColor: "{colors.ground}", textColor: "{colors.ink}", rounded: "{rounded.inner}", padding: "0.65rem 0.9rem" }
  nav-pill: { backgroundColor: "{colors.card}", textColor: "{colors.muted}", rounded: "{rounded.pill}", padding: "0 1rem", height: "2.5rem" }
  nav-pill-current: { backgroundColor: "{colors.ink}", textColor: "{colors.card}" }
  badge: { backgroundColor: "{colors.blue}", textColor: "{colors.card}", rounded: "{rounded.pill}", padding: "0.05rem 0.5rem" }
  tag-attack: { backgroundColor: "{colors.red-soft}", textColor: "{colors.red}", rounded: "{rounded.pill}", padding: "0.15rem 0.65rem" }
  tag-suspicious: { backgroundColor: "{colors.amber-soft}", textColor: "{colors.amber}", rounded: "{rounded.pill}", padding: "0.15rem 0.65rem" }
  tag-benign: { backgroundColor: "{colors.green-soft}", textColor: "{colors.green}", rounded: "{rounded.pill}", padding: "0.15rem 0.65rem" }
  tag-pending: { backgroundColor: "{colors.blue-soft}", textColor: "{colors.blue-deep}", rounded: "{rounded.pill}", padding: "0.15rem 0.65rem" }
  tag-neutral: { backgroundColor: "{colors.ground}", textColor: "{colors.muted}", rounded: "{rounded.pill}", padding: "0.15rem 0.65rem" }
  piece: { backgroundColor: "{colors.red-soft}", textColor: "{colors.ink}", rounded: "{rounded.inner}", padding: "0.9rem 1.1rem" }
  warning: { backgroundColor: "{colors.amber-soft}", textColor: "{colors.warning-ink}", rounded: "{rounded.inner}", padding: "0.8rem 1.1rem" }
  notice: { backgroundColor: "{colors.green-soft}", textColor: "{colors.notice-green-ink}", rounded: "{rounded.inner}", padding: "0.8rem 1.1rem" }
  visa-bar: { backgroundColor: "{colors.visa-bar}", padding: "1rem 1.75rem" }
---

# Design System: Agent SOC IA

## Overview

**Creative North Star: "Le suivi de dossier"**

Every alert is a tracked shipment. It gets a case number (SOC-0035) and a five-stop journey: Reçue, Investiguée, Proposée, Visée, Appliquée (Inscrite for a notification). The visa is the only stop that waits for a human. The app works like a parcel-tracking page for security decisions: white cards on a cool grey ground, a tracking blue for what is done, one amber ring for the stop that is waiting, and a monospaced case number that names each file everywhere it appears. The design refuses the admin-dashboard default of KPI cards sitting over a flat table. Even the dashboard counts the day as one journey.

The world is light, calm and modern, and it has to read on a defense-room projector. Hierarchy comes from scale (a big blue pending count, heavy titles), from the line form of the journey track, and from three semantic hues held to strict roles. Red is reserved for attacks and attacker-controlled text. Motion is functional. The track grows in once, the current stop pulses, and new cases settle into place. All of it sits behind a reduced-motion guard and none of it replays on the live refresh.

**Key Characteristics:**
- A white sticky top bar with pill navigation. The current page is an ink pill, and the À viser pill carries a blue count badge.
- Every case is a card with a mono SOC-NNNN number, a title, and a journey track. Line form carries state: solid when done, a pulsing amber ring for the current stop, dashed for waiting, struck through when stopped.
- The queue is a sticky index of compact tracking cards beside full case files, and each file closes with a visa bar holding two equal outlined ink buttons.
- Soft 12 to 16px radii, a hairline border and a whisper shadow. A blue-tinted lift shadow appears only on hover and on the targeted file.
- Onest for everything you read, JetBrains Mono for case numbers, IPs, timestamps under the track, and raw logs.

## Colors

The palette is a cool blue-grey neutral set with one tracking blue and three semantic hues that each keep one job.

### Primary
- **Tracking Blue** (blue): completed journey stops and the track fill, the pending count, case numbers, links, the count badge, the tool-budget meter, primary buttons (Se connecter, Filtrer), focus outlines, text selection, non-attack severity dots, and the strongest hour cell.
- **Deep Tracking Blue** (blue-deep): primary-button hover and PENDING tag text.
- **Tracking Wash** (blue-soft): PENDING and "+N alertes" chips.

### Semantic
- **Alarm Red** (red, with red-soft, red-line, injection-mark): true_positive verdicts, the "Injection possible" chip, attack severity dots and the hour-cell attack dot, the flagged-log ring and count on the dashboard, and the attacker-text piece (frame, heading, note, marked instruction wording).
- **Waiting Amber** (amber, amber-soft, warning-ink): the current journey stop (ring and pulse), the Visées count on the dashboard while cases wait, suspicious verdicts, and warnings (target mismatch, already blocked).
- **Settled Green** (green, green-soft, notice-green-ink): false_positive and APPROVED tags, and success notices.

### Neutral
- **Night Ink** (ink): text, the current nav pill, the visa buttons' outline and hover fill.
- **Slate Muted** (muted): labels, captions, journey stop names, REJECTED and "none" tags, and struck stops.
- **Cool Ground** (ground): the page, fact tiles, trace and related-alert wells, and empty hour cells.
- **Card White** (card): cards, the top bar, inputs, and the index cards.
- **Hairline** (line) for card borders and dividers. **Strong Hairline** (line-strong) for input borders, the dashed waiting track, empty stop rings, and the timeline baseline.
- **Visa Bar** (visa-bar) and **Row Hover** (row-hover) are two near-white tints for the visa footer and table-row hover.

### Data marks
Hour cells step from ground to hour-1 (1 to 2 alerts), hour-2 (3 to 5) and blue (6 or more). In the action split, blue marks block, notify-mark marks notify, and ignore-mark marks ignore. In the verdict split, red, amber and green mark attack, suspicious and benign.

### Named Rules
**The Red Is The Attacker Rule.** Alarm Red (#c92a2a) appears only on attacks and on text the attacker controls. It never goes on a button, a heading, a decoration, "Rejeter", or chrome.

**The One Amber Stop Rule.** Amber marks what is waiting: the current journey stop, suspicious verdicts, and warnings. Only one stop in a track is ever amber.

## Typography

**UI Font:** Onest variable (100 to 900), self-hosted from `/static/fonts/onest-latin-wght.woff2`, falling back to Segoe UI and system-ui.
**Mono Font:** JetBrains Mono variable (100 to 800), self-hosted from `/static/fonts/jetbrains-mono-latin-wght.woff2`, falling back to ui-monospace and Consolas.

**Character:** Onest is a friendly geometric grotesque. It runs heavy (800) for counts and titles and regular for reading. JetBrains Mono gives the case number and the evidence a tracking-label identity. Tabular figures apply to table cells, times, journey timestamps, fact values and case numbers. The root size is 15px.

### Hierarchy
- **Display** (800, 2.75rem, line-height 1, blue): the pending count in "N dossiers à viser". Dashboard journey counts use a 2.6rem/800 sibling, and the login headline is clamp(2.2rem, 4vw, 3.4rem).
- **Headline** (800, 2rem, 1.15, -0.02em): the page h1.
- **File title** (800, 1.6rem, -0.02em): case-file titles, led by the mono case number at the same size.
- **Title** (700, 1.25rem, 1.3): card heads (h2). h3 is a muted 600 at 0.9rem.
- **Body** (400, 15px, 1.5): reasons at line-height 1.55, and fact values at 700/1.1rem.
- **Label** (0.8rem): fact labels, table heads (600, muted), journey stop names, and tags (700).
- **Case number** (mono 600, 0.875rem, blue): SOC-NNNN wherever a case is named.
- **Mono** (0.82rem, 1.65): raw logs in the piece. Trace output is 0.78rem, IP cells 0.9rem, and journey timestamps 500 at 0.75rem.

### Named Rules
**The Case Number Is Identity Rule.** A proposal is always named `SOC-` followed by its zero-padded four-digit id, in blue mono, through the `case_no` macro. It is never "Dossier n° 34".

**The Two Faces Rule.** Onest is for reading and JetBrains Mono is for identifiers and evidence. No third face.

## Layout

The shell is a 4rem sticky top bar over `main`, which is padded `1.75rem clamp(1rem, 2.4vw, 2.25rem) 4rem` and capped at 100rem. A page head (a flex row with the title on the left and muted context on the right) sits 1.5rem above the content.

- **Queue (À viser):** a two-column grid, `minmax(16rem, 22rem)` index plus files, with a 1.5rem gap. The index is sticky at 5.5rem. Each file is a header (number, title, large journey), a body of evidence plus a 17rem "Motif de l'agent" aside, and a visa footer. File insets are 1.75rem.
- **Dashboard:** a full-width "Parcours des dossiers" band of five stops (count, stop name, detail), then a 12-column grid with 1.25rem gaps. The timeline spans 12 columns, and three span-4 cards hold verdicts, actions and sources. The timeline places 24 whole-hour cells above an SVG scatter on the same time scale.
- **Alert detail:** a fact card plus a 28rem column of proposals.
- **Tables** scroll inside their card (`min-width` 52 to 54rem).
- **Login:** a split layout, story on the left with an example case card, a white form panel on the right.

Facts use `auto-fit minmax(10rem, 1fr)` with 0.65rem gaps. Breakpoints: 80rem (dashboard span-4 cards go full width), 70rem (alert detail stacks), 64rem (the top bar wraps with a scrolling nav, the queue goes to one column, and the index turns into a grid of cards), 56rem (login stacks and the demo card hides), 48rem (file bodies stack, the large journey drops its timestamps, the index becomes a horizontal scroll-snap strip without tracks, visa buttons go full width, and the dashboard journey turns vertical), and 40rem (hour cells drop their numbers).

## Elevation & Depth

The system is lightly layered. Cards sit on the grey ground with a 1px hairline and an almost invisible ambient shadow. Lift is a response to interaction, not a resting state.

### Shadow Vocabulary
- **Rest** (`box-shadow: 0 1px 2px rgba(20, 33, 61, .05)`): every card and index card.
- **Lift** (`box-shadow: 0 10px 28px -14px rgba(59, 91, 219, .45)`): index-card hover (with a 1px rise and a blue border), the `:target` file, and the login example card.

### Named Rules
**The Lift On Intent Rule.** Only hover, the linked target, and the login showcase earn the blue lift. Nothing floats at rest.

## Shapes

Corners are gently rounded, and the radius shrinks as elements nest: 16px cards and empty states, 14px index cards, 12px fact tiles, pieces, warnings, notices and buttons, 10px inputs and trace wells, 6px hour cells, 4px instruction marks. Pills (999px) are reserved for nav items, the count badge, tags, the logout button and the meter. Circles are journey stops (14px, 18px on the dashboard band) and data marks. Borders are 1px hairlines, a 2px ink outline on buttons, and a 2px dashed strong hairline for the waiting track.

## Components

### Journey (signature component)
This is an ordered list of five stops over a track. The dashed strong-hairline base runs the full length, and a 4px blue fill overlays it up to the reached stop. The fill width is set by an `upto-0..4` class (0 to 80%), never by inline style. Stops are 14px circles:
- **done:** solid blue.
- **now:** a white fill with a 3px amber ring that pulses (`wait`). Text is ink at 700.
- **wait:** a white fill with a strong-hairline ring.
- **stop:** a ground fill with a muted ring and struck-through label (rejected, or block refused).

The fourth stop reads "À viser" while PENDING and "Visée" afterwards. The last stop reads "Appliquée", or "Inscrite" for a notification. The large variant adds mono timestamps and notes ("en 35 s", "attend votre visa"). The index variant hides every label except the current one. The dashboard "Parcours des dossiers" band reuses the grammar at a larger scale: a 3px solid blue line, 18px stops, the Visées stop ringed in amber with an amber count while cases are pending, and each stop topped by a 2.6rem count.

### Buttons
- **Shape:** gently rounded (12px), min-height 3rem, min-width 9rem, 700 at 1rem.
- **Outline (default):** white fill, 2px ink border, ink text. On hover it fills with ink and the text turns white.
- **Primary:** blue fill and border with white text. On hover it turns deep blue. Used only for Se connecter and Filtrer.
- **Focus:** a 3px blue outline with a 2px offset, on everything.

### Visa bar
A near-white footer closes each case file. On the left it shows the case number, "proposé il y a …", and a note that the decision is recorded under the analyst's name. On the right it shows Rejeter then Approuver. They are identical outlined ink buttons (min-width 11rem, 700 at 1.05rem) that invert to ink on hover. Neither is primary and neither is coloured. Read-only accounts see a muted line instead.

### Cards / Containers
- **Corner Style:** 16px.
- **Background:** white on the cool ground, with a 1px hairline and the rest shadow.
- **Card head:** 1.1rem 1.5rem padding over a hairline, with the title left and muted context right.
- **Internal Padding:** 1.25rem 1.5rem in the body, 1.35rem 1.75rem in case files.

### Fact tiles
A definition list of ground-filled 12px tiles. Each has a muted 0.8rem label and a 700/1.1rem value. IP values are mono, single-line and ellipsized. The Wazuh level is drawn with the severity mark.

### Severity mark
A 24px SVG circle with radius `2.5 + level * 0.55`. It is red when the case is judged an attack and blue otherwise. The dashboard timeline uses the same size ramp, adds a 1.5px white stroke, and draws a red ring at `r + 3.5` for logs flagged with instruction wording.

### Chips
Pills at 700/0.8rem, coloured by verdict or status (tag tokens). Confidence is appended as "· 93 %".

### Piece (attacker-controlled text)
A red-soft 12px panel with a red-line border. The red 0.85rem heading reads "Journal brut · texte contrôlé par l'attaquant". Below it, the mono log is pre-wrapped at 0.82rem/1.65. Instruction-like wording is wrapped in a 4px injection-mark highlight with ink text and counted in a red note. The text is always autoescaped and never interpreted.

### Tool budget meter
A 10px pill track in line colour, filled blue in quarter steps (`fill-0..4`), with the "3 / 4 · tool names" caption below it.

### Inputs / Fields
White, 1px strong hairline, 10px radius, 2.75rem tall, blue caret. On focus the border turns blue and a 3px blue outline appears at 0 offset. Labels are 600/0.875rem above the field.

### Navigation
A white 4rem top bar with a hairline bottom. On the left is the brand: a blue 8px-rounded tile with a white check mark, and "Agent SOC IA" at 800. Pill links are muted at 600 and 2.5rem tall. On hover they get a ground fill and ink text. The current page is an ink pill with white text. The À viser link carries a blue count badge that inverts to white on ink when that page is current. The account block on the right holds the bold username, the role, and an outlined pill logout button. Below 64rem the bar wraps and the nav scrolls horizontally.

### Motion
Motion is defined only inside `@media (prefers-reduced-motion: no-preference)`, with easing `cubic-bezier(.16, 1, .3, 1)`.
- **grow** (1.1s): the journey fill scales in from the left. The meter uses 1.3s.
- **wait** (1.8s, infinite): a fading amber halo on the current stop.
- **settle** (0.5 to 0.7s): case files, hour cells and fresh items rise 6px out of half opacity.
- **pop** (0.6s): timeline dots fade in.

After the first 5 s refresh the page adds `html.live`, which switches off journey, meter and file entrances. Only cases that arrived during the session (`.fresh`, on both the file and its index card) grow and settle again.

## Do's and Don'ts

### Do:
- **Do** keep a strict CSP. All CSS lives in the nonce'd `<style>` of base.html or a template's `style` block, and scripts carry `nonce="{{ page_nonce }}"`. Never write `style=""` attributes. Pass widths and other dynamic values through classes (`.upto-0..4` on the journey, `.fill-0..4` on the meter) or SVG presentation attributes (`r`, `fill`, `width`).
- **Do** self-host every asset. Onest and JetBrains Mono ship from `/static/fonts` with their OFL licences.
- **Do** write all UI copy in French with French typography: a space before ":" and "%", "·" separators, dd/mm dates, and UTC stated.
- **Do** name every case with the `case_no` macro (SOC-NNNN, blue mono).
- **Do** draw every case's state with the `journey` macro and its five stops: solid done, pulsing amber now, dashed wait, struck stop. PENDING shows "À viser".
- **Do** give Rejeter and Approuver identical outlined ink styling and size, Rejeter first. Keep the form contract: `action` is immediately followed by the hidden `csrf_token` input, and the buttons carry class `reject` or `approve`.
- **Do** show any Wazuh level with the single size ramp `r = 2.5 + level * 0.55`.
- **Do** render attacker-controlled text only through the `piece` macro.
- **Do** wrap every animation in the reduced-motion guard, and suppress entrances under `html.live` except for `.fresh` cases.

### Don't:
- **Don't** use Alarm Red (#c92a2a) for anything except attacks and attacker-controlled text. Never use it on a button, heading, chrome or "Rejeter".
- **Don't** make Approuver (or Rejeter) a coloured primary button.
- **Don't** add a `style` attribute or an inline script without the page nonce.
- **Don't** replay entrance animations on the 5 s refresh.
- **Don't** fall back to KPI cards over a flat table. Counts belong on a journey.
- **Don't** load anything from a CDN or third-party origin (fonts, scripts, icons).
- **Don't** invent a second severity scale or colour severity by level.
- **Don't** add uppercase kickers, eyebrows or glyph icons above titles. Inline SVG icons only.
