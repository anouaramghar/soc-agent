# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **Primary: the SOC analyst (approver).** Watches the alerts that Wazuh raises
  on the lab, reads what the AI agent concluded, and decides whether a proposed
  IP block is applied. The decision is theirs: nothing is blocked without an
  explicit approval.
- **Also: the defense jury.** The app is shown live during the project defense
  (Day 10) and in the backup video. They must understand within seconds what
  happened (attack → alert → agent verdict → human decision) and see a prompt
  injection for what it is.

## Product Purpose

"Agent SOC IA" triages Wazuh alerts with an AI agent and keeps a human in the
loop for every response action. The web app is where the human sees the
agent's work and decides: it turns raw alerts, verdicts and proposals into a
picture an analyst can act on safely and quickly.

Success: the analyst decides correctly and fast, never approves a block they
did not understand, and spots an alert whose content tries to steer the agent.

## Positioning

The agent proposes, the human disposes. The app shows the agent's reasoning
and evidence (verdict, MITRE techniques, tool trace, raw log) next to the
decision, and treats attacker-controlled text as untrusted evidence to display,
never as instructions.

## Operating Context

- Lab on a shared VPS: attacker (172.30.0.66), target (172.30.0.20), user
  (172.30.0.50), IT scanner (172.30.0.40), Wazuh manager, and the `api`
  container (FastAPI) on the management network only.
- The app is reached through an SSH tunnel (`http://localhost:8000`), never
  exposed publicly.
- Flow: Wazuh alert → webhook → dedup (same rule + source within 60 s) →
  agent investigation (MCP tools) → verdict and, when warranted, a block
  proposal → human approval → executor applies a timed block through the Wazuh
  active-response API → audit record.
- Main showing: a projector in the defense room, plus the analyst's laptop.

## Capabilities and Constraints

- Server-rendered FastAPI + Jinja2 inside the existing `api` service: no new
  container, no build step, no front-end framework.
- Strict Content-Security-Policy with a per-page nonce; no CDN, no third-party
  scripts or fonts; CSRF tokens on every form; constant-time secret checks.
- Data available in SQLite: `alerts`, `verdicts`, `proposals`, `audit`.
- Verdict labels: true_positive, suspicious, false_positive. Actions: ignore,
  notify, block (block carries a target IP and a duration).
- Authentication is being added (issue #75): accounts in SQLite, scrypt
  password hashes, server-side sessions; `SOC_APPROVER_TOKEN` bootstraps the
  first admin. Roles analyst/viewer are optional.
- Approving a block of the lab attacker breaks later lab runs; test-generated
  PENDING cards are rejected, not approved.

## Brand Commitments

- Name: **Agent SOC IA** (the report title).
- Language: French throughout the interface.
- Voice: sober, professional, factual; no marketing tone.

## Evidence on Hand

- Real lab alerts and verdicts in the api database; eval results in
  `eval/results/` and `eval/BEFORE.md`; live injection evidence in
  `lab/evidence/t21/`.
- No logo, no brand assets, no users or testimonials: do not invent any.

## Product Principles

1. The human decides; the interface never nudges toward approval.
2. Show evidence, not just conclusions: every verdict is traceable to the log
   and the tools the agent used.
3. Untrusted text is displayed inertly and flagged, never rendered as markup or
   trusted as instructions.
4. Readable at a glance from the back of a room, precise up close.

## Accessibility & Inclusion

Keyboard-operable, visible focus, WCAG AA contrast at minimum; must stay legible
on a projector (strong contrast, generous text size). Keep the existing page's
accessibility (labels, status roles, 48 px targets).
