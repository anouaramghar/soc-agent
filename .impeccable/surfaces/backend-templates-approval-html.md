---
version: 1
slug: "backend-templates-approval-html"
primary_target: "backend/templates/approval.html"
related_targets: ["backend/templates/approval_list.html"]
---

# Surface: analyst web app (login, À viser, tableau de bord, alertes, historique)

Mode: operate. Users: SOC analyst (approver) and the defense jury watching on a
projector. Task: decide each block proposal safely and fast; see the evidence,
including attacker-controlled text, before deciding. Constraints: server-rendered
Jinja in the existing FastAPI api, strict CSP nonce, no CDN or webfonts, French,
approval behaviour unchanged (grouping by target IP, mismatch warning, CSRF,
5 s refresh). Home = the "À viser" queue. Must not look like a neon "hacker" console.

## Direction contract

THESIS: Every decision is an administrative act that receives a visa: the agent
prepares the file, the human signs it. Refuses the category default of a dark
console with KPI cards and a table of rows with a blue primary "Approve".

OWN-WORLD: white paper ground, Bleu administration #000091 ink for the shell rail,
rules and numbered boxes, near-black #1e1e1e text, red #c9191e only for attack
verdicts and suspect pieces, pale blue #e3e3fd file headers. System sans, square
corners, 1px grey rules, numbered field boxes (1 to 6), tabular figures.

STORY: the analyst sees how many files await a visa, reads each file's numbered
boxes and its "pièce suspecte" (raw attacker text, inert), then signs Approuver or
Rejeter with equal weight; the jury understands the chain alert → verdict →
human visa at a glance.

FIRST VIEWPORT: left blue rail (brand, Tableau de bord, À viser with count,
Alertes, Historique, signed-in user + logout). Main: giant pending count
"3 dossiers à viser" over a blue rule; the files stacked as forms (title "Bloquer
IP pendant N min", reference "Dossier n° X · règle Y", six numbered boxes, reason,
pièce suspecte, visa strip with tool budget n/4 and expiry, then Rejeter and
Approuver buttons of equal weight). Right column: last-hour alert dots
(size = Wazuh level, injected ringed red) and today's counts.

FORM: "Le formulaire visé", French administrative form with numbered boxes and a
visa block; 5th of my grounded list (assigned by the roll); raises kept: visible
budget, one modular grid, density courage, single size ramp for severity, scale
contrast hierarchy. seed:e803303173dd4bd1

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
