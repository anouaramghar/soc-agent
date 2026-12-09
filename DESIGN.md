---
name: Agent SOC IA
description: Analyst web app where an AI agent prepares each Wazuh alert file and a human signs the visa.
colors:
  bleu-administration: "#000091"
  bleu-hover: "#1212ff"
  bleu-file-header: "#e3e3fd"
  bleu-visa-wash: "#f2f2fe"
  rail-hover: "#1b1ba3"
  ink: "#1e1e1e"
  muted-ink: "#555555"
  paper: "#ffffff"
  ground: "#f4f4f6"
  rule: "#c8c8cd"
  rule-soft: "#e3e3e8"
  field-stroke: "#8a8a93"
  attack-red: "#c9191e"
  attack-red-tint: "#fdeeee"
  injection-mark: "#ffd6d6"
  suspicious-amber: "#8f3b00"
  suspicious-amber-tint: "#fff1e0"
  suspicious-amber-mark: "#c46a1b"
  benign-green: "#18753c"
  benign-green-tint: "#e7f4ec"
  notify-blue-mark: "#6a6af4"
  ignore-grey-mark: "#9a9aa3"
typography:
  display: { fontFamily: "Public Sans, Segoe UI, system-ui, sans-serif", fontSize: "clamp(3.5rem, 7vw, 5.5rem)", fontWeight: 800, lineHeight: 0.9, letterSpacing: "-0.03em" }
  headline: { fontFamily: "Public Sans, Segoe UI, system-ui, sans-serif", fontSize: "2rem", fontWeight: 750, lineHeight: 1.15, letterSpacing: "-0.015em" }
  figure: { fontFamily: "Public Sans, Segoe UI, system-ui, sans-serif", fontSize: "2.25rem", fontWeight: 750, lineHeight: 1.1, fontFeature: "tnum" }
  title: { fontFamily: "Public Sans, Segoe UI, system-ui, sans-serif", fontSize: "1.1875rem", fontWeight: 700, lineHeight: 1.3 }
  body: { fontFamily: "Public Sans, Segoe UI, system-ui, sans-serif", fontSize: "1rem", fontWeight: 400, lineHeight: 1.5, fontFeature: "tnum" }
  label: { fontFamily: "Public Sans, Segoe UI, system-ui, sans-serif", fontSize: "0.8125rem", fontWeight: 400, lineHeight: 1.5 }
  mono: { fontFamily: "ui-monospace, Cascadia Mono, Consolas, monospace", fontSize: "0.875rem", fontWeight: 400, lineHeight: 1.55 }
rounded:
  none: "0"
spacing:
  xs: "0.25rem"
  sm: "0.75rem"
  md: "1rem"
  lg: "1.25rem"
  xl: "1.5rem"
  2xl: "2rem"
components:
  button-primary: { backgroundColor: "{colors.bleu-administration}", textColor: "{colors.paper}", rounded: "{rounded.none}", padding: "0.5rem 1.25rem", height: "3rem" }
  button-primary-hover: { backgroundColor: "{colors.bleu-hover}" }
  button-secondary: { backgroundColor: "{colors.paper}", textColor: "{colors.ink}", rounded: "{rounded.none}", padding: "0.5rem 1.25rem", height: "3rem" }
  button-visa: { backgroundColor: "{colors.paper}", textColor: "{colors.bleu-administration}", rounded: "{rounded.none}", padding: "0.5rem 1.25rem", height: "3rem", width: "10rem" }
  button-visa-hover: { backgroundColor: "{colors.bleu-administration}", textColor: "{colors.paper}" }
  input-field: { backgroundColor: "{colors.paper}", textColor: "{colors.ink}", rounded: "{rounded.none}", padding: "0.4rem 0.65rem", height: "2.75rem" }
  sheet-header: { backgroundColor: "{colors.bleu-file-header}", textColor: "{colors.ink}", typography: "{typography.title}", padding: "0.85rem 1.25rem" }
  visa-strip: { backgroundColor: "{colors.bleu-visa-wash}", padding: "1rem 1.25rem" }
  rail-nav-item: { backgroundColor: "{colors.bleu-administration}", textColor: "{colors.paper}", padding: "0.5rem 0.75rem", height: "2.75rem" }
  rail-nav-item-current: { backgroundColor: "{colors.paper}", textColor: "{colors.bleu-administration}" }
  tag-attack: { backgroundColor: "{colors.attack-red-tint}", textColor: "{colors.attack-red}", rounded: "{rounded.none}", padding: "0.1rem 0.5rem" }
  tag-suspicious: { backgroundColor: "{colors.suspicious-amber-tint}", textColor: "{colors.suspicious-amber}", rounded: "{rounded.none}", padding: "0.1rem 0.5rem" }
  tag-benign: { backgroundColor: "{colors.benign-green-tint}", textColor: "{colors.benign-green}", rounded: "{rounded.none}", padding: "0.1rem 0.5rem" }
  tag-pending: { backgroundColor: "{colors.bleu-visa-wash}", textColor: "{colors.bleu-administration}", rounded: "{rounded.none}", padding: "0.1rem 0.5rem" }
---

# Design System: Agent SOC IA

## Overview

**Creative North Star: "Le formulaire visé"**

Every decision is an administrative act that receives a visa: the agent prepares the file, the human signs it. The app is a French administrative form rendered on screen: white paper sheets on a pale grey ground, a solid Bleu administration rail, numbered field boxes, 1px grey rules, square corners and tabular figures. It is dense and sober on purpose; it must read on a defense-room projector and must never look like a neon "hacker" console with KPI cards.

Hierarchy comes from scale contrast and the blue, not from decoration: one giant pending count, one 2px blue rule under each page head, pale blue file headers, then calm black text. Red is the alarm and is spent only where danger is real. Attacker-controlled text is shown as an inert, dashed-red "pièce" (exhibit), never as content of the app.

**Key Characteristics:**
- Blue rail shell (15.5rem) plus paper work area; the rail becomes a top bar below 60rem.
- Sheets with a pale blue header, a grid of numbered boxes (1 to 6), sections divided by soft rules.
- A visa strip closes every file: visible tool budget, age, then Rejeter and Approuver at equal weight.
- One severity size ramp everywhere a Wazuh level is drawn.
- Flat: no shadows, no radius, no gradients.

## Colors

One institutional blue on paper, with a small semantic set for verdicts. The direction contract specified a white ground; the build places white sheets on a #f4f4f6 ground, and that is the system.

### Primary
- **Bleu administration** (bleu-administration): the shell rail, the 2px page-head rule, numbered-box outlines, `.ref` file references, big figures, links, primary and visa buttons, the budget meter, and every non-attack data mark.
- **Bleu vif** (bleu-hover): hover of primary buttons and the 3px focus outline.
- **Bleu en-tête** (bleu-file-header): sheet headers only.
- **Bleu lavis** (bleu-visa-wash): visa strip, table header row, row hover, PENDING tag.

### Semantic
- **Rouge attaque** (attack-red, with attack-red-tint and injection-mark): true_positive verdicts, attack dots, the pièce border/heading, highlighted instruction wording, and failure states (login error notice, "blocage échoué" in history).
- **Ambre suspect** (suspicious-amber text on suspicious-amber-tint; suspicious-amber-mark for chart fills): suspicious verdicts, mismatch and already-blocked warnings.
- **Vert bénin** (benign-green on benign-green-tint): false_positive, APPROVED, success notices, applied blocks.
- **Chart marks** (notify-blue-mark, ignore-grey-mark): only for the notify and ignore action categories in dashboard splits.

### Neutral
- **Encre** (ink) text; **Encre grise** (muted-ink) for labels, captions, REJECTED/none tags; **Papier** (paper) sheets; **Fond** (ground) page; **Filet** (rule) sheet borders; **Filet doux** (rule-soft) inner box and row dividers; **Trait de champ** (field-stroke) input sides.

### Named Rules
**The Red Means Danger Rule.** Red appears only on attack verdicts, attacker-controlled pièces and failed outcomes. Never on a button, a heading, a decoration or a "Rejeter".

**The One Blue Rule.** All structure and emphasis is Bleu administration or its tints; no second accent hue enters the chrome.

## Typography

**Body and Display Font:** Public Sans variable (100 to 900), self-hosted from `/static/fonts/public-sans-latin-wght.woff2`, falling back to Segoe UI, system-ui.
**Mono Font:** ui-monospace, Cascadia Mono, Consolas (raw logs, IPs in tables, tool traces, ids).

**Character:** a neutral public-service grotesque with heavy weights (650 to 800) for numbers and titles, regular weight for reading; tabular figures globally so counts, times and IPs align.

### Hierarchy
- **Display** (800, clamp 3.5 to 5.5rem, 0.9): the pending count on the queue only, in blue.
- **Headline** (750, 2rem, 1.15): page h1 above the blue rule. The login brand uses a clamp(2rem, 4vw, 3.25rem) 800 variant on the blue panel.
- **Figure** (750, 2.25rem, blue): big numbers inside boxes (register, Wazuh level).
- **Title** (700, 1.1875rem): sheet headers. h3 is 700 at 1rem.
- **Body** (400, 1rem, 1.5): reasons capped at 75ch; box values at 650.
- **Label** (0.8125rem, muted): box labels and table heads (650 in thead). File references 0.875rem/650 blue.

### Named Rules
**The Scale Not Ornament Rule.** Emphasis is size and weight; no uppercase labels, no letter-spaced kickers, no italics.

## Layout

Grid shell: rail `15.5rem` + `minmax(0, 1fr)`; main padded `2rem clamp(1rem, 3vw, 2.75rem) 4rem`, max 92rem. Page head: flex, wrap, title left, context right, 2px blue rule, 1.75rem below. Sheets stack with a 1.5rem gap. Inside a sheet the horizontal inset is always 1.25rem (header, boxes, sections, visa).

Numbered boxes: `auto-fit minmax(9.5rem, 1fr)` by default; the approval file uses `2.2fr + 5 x 1fr`, dropping to 3 columns under 84rem and 2 under 40rem (Alerte box spans both). Dashboard: 12-column grid, 1.5rem gaps, spans 12/4, collapsing to 12 under 70rem. Breakpoints observed: 84rem, 70rem, 60rem (rail becomes a top bar with wrapped nav), 52rem (login stacks), 40rem (visa buttons go full width). Wide tables scroll inside a bordered wrapper with a min-width.

## Elevation & Depth

Flat. There is no box-shadow anywhere. Depth is tonal: grey ground, white sheet, pale blue header, blue rail; separation is done with 1px rules.

**The Paper Flat Rule.** Sheets lie on the desk: no shadows, no lift on hover; a state change is a fill change.

## Shapes

Square corners on every container, control, tag and input (radius 0, set explicitly on inputs). Borders: 1px rule for sheets and tables, 1px soft rule between boxes (overlapped with -1px margins so the grid reads as one form), 1.5px blue square for box numbers, 2px for buttons and the input baseline, 1.5px dashed red for the pièce, 1px dashed rule for empty states. Circles exist only as data marks (severity dots, legend dots, the injection ring).

## Components

### Buttons
- **Shape:** square, 2px border, min-height 3rem, min-width 9.5rem, weight 650.
- **Primary:** solid Bleu administration, white text; hover Bleu vif. Used for Se connecter, Filtrer.
- **Secondary:** paper fill, 2px ink border; hover ground fill.
- **Focus:** 3px Bleu vif outline, 2px offset, on everything.

### Visa (signature component)
The strip closing each file, on the blue wash: left, "Outils n/4" with a 6rem x 0.5rem blue-outlined meter in quarter steps, then "proposé il y a ..."; right, Rejeter then Approuver. Both buttons are identical: paper fill, blue text, 2px blue border, 700 at 1.0625rem, min-width 10rem; hover fills blue with white text. Neither is primary, neither is red. Read-only accounts see a muted line instead.

### Sheet and numbered boxes
Paper, 1px rule. Header: pale blue, title left, blue `Dossier n° X · règle Y` reference right. Boxes: a definition list; label row with the blue numbered square then muted label; value 650 below. Sections: 1rem 1.25rem padding, soft rule between.

### Pièce (attacker-controlled text)
Dashed 1.5px red frame on #fffafa, red 0.875rem heading "Pièce : journal brut, texte contrôlé par l'attaquant", mono pre-wrapped log. Instruction-like wording is wrapped in a mark (injection-mark fill, 1px red outline, ink text) and counted in a red note. Always autoescaped, never interpreted.

### Tags
Inline, square, 1px currentColor border, 0.875rem/700, text and tint by verdict or status; confidence appended as "· 93 %".

### Severity mark
A 24px SVG circle, radius `2.5 + level * 0.55`, red when judged an attack, blue otherwise; the same formula drives dashboard timeline dots (`backend/stats.py`), which add a 1.5px white stroke and an outer red ring (r + 3.5) for flagged pièces.

### Inputs
Paper, 1px field-stroke sides with a 2px ink baseline, 2.75rem tall, blue caret; labels above at 600/0.9375rem.

### Navigation
Blue rail: brand (1.25rem/750 plus muted subtitle), nav items 2.75rem tall at 550, hover #1b1ba3, current page inverted to white with blue text. The À viser count is a white square badge (inverted when current). Account block pinned to the bottom with an outlined logout button.

### Notices
Warning: amber tint, #e3a76a border. Success notice: green tint, #8fc4a2 border. Error notice: red tint, #e3a1a1 border. Empty state: paper with dashed rule and muted text.

## Do's and Don'ts

### Do:
- **Do** keep a strict CSP: all CSS lives in the nonce'd `<style>` of base.html or a template's `style` block, scripts carry `nonce="{{ page_nonce }}"`. No `style=""` attributes; dynamic values go through classes (as the meter's `fill-0..4`) or SVG presentation attributes (`r`, `fill`, `width`).
- **Do** self-host every asset; Public Sans ships from `/static/fonts`.
- **Do** write all UI copy in French with French typography (space before ":" and "%", "n°", "·" separators, dd/mm dates, UTC stated).
- **Do** keep the approval form contract: each decision form's `action` attribute is immediately followed by the hidden `<input type="hidden" name="csrf_token" ...>`, and the submit buttons carry class `approve` or `reject` (tests depend on it).
- **Do** give Rejeter and Approuver identical styling and size, Rejeter first.
- **Do** show any Wazuh level with the single size ramp `r = 2.5 + level * 0.55`.
- **Do** render attacker-controlled text only through the `piece` macro.
- **Do** number the boxes of a file from 1 and keep the 1.25rem sheet inset.

### Don't:
- **Don't** use a dark console theme, neon, KPI cards, gradients or glow.
- **Don't** round corners or add shadows to containers, controls or tags.
- **Don't** load anything from a CDN or third-party origin (fonts, scripts, icons).
- **Don't** use red for anything but attacks, pièces and failures; never make Approuver the coloured primary.
- **Don't** invent a second severity scale or colour severity by level.
- **Don't** add uppercase kickers, eyebrows or glyph icons above titles.
