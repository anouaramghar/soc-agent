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
Jinja in the existing FastAPI api, strict CSP nonce, no CDN (fonts self-hosted),
French, approval behaviour unchanged (grouping by target IP, mismatch warning,
CSRF, 5 s refresh). Home = the "À viser" queue. Redesign requested by Anouar
(2026-12-09): light, modern, clean, with motion; replaces "Le formulaire visé".

## Direction contract

THESIS: Every alert is a tracked shipment: a case number and a journey Reçue,
Investiguée, Proposée, Visée, Appliquée, and the visa is the one stop that waits
for a human. Refuses the admin-dashboard default of KPI cards over a flat table.

OWN-WORLD: cool grey ground #f4f6fb, white cards with 12-18px radii and a soft
offset shadow, ink #14213d, tracking blue #3b5bdb, red #c92a2a only for attacks
and attacker text, amber #b8460b for the waiting stop. Onest for UI, JetBrains
Mono for case numbers, IPs and logs. Journey tracks: solid done, pulsing current,
dashed waiting.

STORY: the analyst sees how many cases wait, scans each case's journey and
flags, opens it, reads the marked raw log, and signs Rejeter or Approuver with
equal weight; the jury sees the alert-to-visa chain as one moving track.

FIRST VIEWPORT: white top bar (brand, pill nav À viser with count, Tableau de
bord, Alertes, Historique, user and logout). Left 470px: "N dossiers à viser",
status line, compact index of cases (SOC-0035, action, mini journey, flag chip).
Right: the case files, each a large card: SOC number, title, big journey with
timestamps, facts row (niveau dot, source, verdict, MITRE), raw log with marked
instructions, warnings, reason and tool budget, sticky visa bar.
Signature move: the journey track grows in and the current stop pulses.

FORM: "Le suivi de dossier", parcel-tracking journeys; 7th of my grounded list
(assigned by the roll); raises: line-form state, visible budget, case number as
identity, same time scale, one face four sizes, whole hour cells on the
dashboard. seed:3033a4134f0ec8c5

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
