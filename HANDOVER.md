# HANDOVER — Malle Push Sender — FCM + chat cleanup backend for Malle Agent

- Owner: Obase Emmanuel Malle. Pre-sale testing (2026-12-30), nothing sold.
- Single dependency-free Node file send-push.js; GitHub Actions cron every 5 min; reads Firestore pushQueue, sends FCM v1, deletes chat >7 days, owner chat-cleanup requests. Service account ONLY from Actions secret FIREBASE_SERVICE_ACCOUNT — never commit, never log tokens/bodies.
- Queue integrity: atomic claim, no duplicate pushes on bookkeeping failure, paginate cleanup fully, per-user error isolation. Add tests + README (currently empty). 5-min cron is too slow for theft alerts — real-time path is a separate project.
- Build/release: see repo workflows/installer docs; EXE via GitHub Actions;
  signing certificate not yet in place (SmartScreen warnings expected).
- Secrets: none in repo. Actions secrets + owner offline backup only.
