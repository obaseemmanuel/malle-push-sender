# AGENTS.md — read this first (AI agents & developers)

## Malle Push Sender — FCM + chat cleanup backend for Malle Agent
Owner: **Obase Emmanuel Malle** (OBASE — Learn • Create • Grow, Tiko, Cameroon).
Status 2026-12-30: **pre-sale testing, nothing sold yet** — breaking changes are
acceptable to make it outstanding before sale. Sister products live in their
own repos; do not mix code between projects.

## What this is
Single dependency-free Node file send-push.js; GitHub Actions cron every 5 min; reads Firestore pushQueue, sends FCM v1, deletes chat >7 days, owner chat-cleanup requests. Service account ONLY from Actions secret FIREBASE_SERVICE_ACCOUNT — never commit, never log tokens/bodies.

## Non-negotiable rules
Queue integrity: atomic claim, no duplicate pushes on bookkeeping failure, paginate cleanup fully, per-user error isolation. Add tests + README (currently empty). 5-min cron is too slow for theft alerts — real-time path is a separate project.
- Never commit secrets, keystores, private keys, service accounts, or customer/
  school data. Secrets: GitHub Actions secrets + owner offline backup.
- Test before merge/deploy; owner approves production deploys and releases.
- EN/FR (and Pidgin where the product speaks it) parity; honest labelling
  (demo vs real, sent vs executed, verified vs unconfirmed).
- Update HANDOVER.md and the project Space backlog when behaviour changes.
- Full audit + deep-review findings are ranked in the project's Muse Space
  and summarised in HANDOVER.md.
