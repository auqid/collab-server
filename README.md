# Collab Server (Hocuspocus, OSS)

Self-hosted realtime collaboration service for the LawTechAI editor. Speaks
Yjs over WebSocket (Hocuspocus v3), persists document state through Django's
internal collab API, and enforces per-user access on every connection.

## Run locally

```bash
npm install
npm run dev
```

## Build and run

```bash
npm run build
npm run start
```

## Test

```bash
npm test
```

## Environment variables

Required:

- `EDITOR_COLLAB_JWT_SECRET` — must match the Django side
- `EDITOR_COLLAB_INTERNAL_SERVICE_TOKEN` — must match the Django side
- `COLLAB_CONTROL_TOKEN` — must match the Django side (control-plane endpoints)

Optional (defaults in parentheses):

- `EDITOR_COLLAB_JWT_ALGORITHM` (`HS256`)
- `EDITOR_COLLAB_JWT_ISSUER` (`lawtechai.editor.collab`)
- `DJANGO_INTERNAL_BASE_URL` (`http://127.0.0.1:8000`)
- `COLLAB_SERVER_PORT` (`1234`)
- `COLLAB_SERVER_HOST` (`0.0.0.0`)
- `COLLAB_STORE_DEBOUNCE_MS` (`1500`)
- `COLLAB_STORE_MAX_DEBOUNCE_MS` (`3000`)
- `COLLAB_ACCESS_CHECK_INTERVAL_MS` (`30000`) — periodic background
  revalidation of connected sessions
- `COLLAB_MESSAGE_ACCESS_CHECK_INTERVAL_MS` (`5000`) — how long a session's
  access check stays fresh on the hot message path. `0` re-checks Django on
  every message (strictest, but adds one HTTP roundtrip per keystroke batch —
  avoid when Django runs on a different host). Explicit invalidations pushed
  from Django always bypass this cache, so revocations stay immediate.
- `COLLAB_WS_MAX_PAYLOAD_BYTES` (`262144`)
- `COLLAB_DOC_STATELESS_WINDOW_MS` (`10000`)
- `COLLAB_DOC_STATELESS_MAX_EVENTS` (`240`)
- `COLLAB_REDIS_ENABLED` (`false`)
- `COLLAB_REDIS_HOST` (required when redis enabled)
- `COLLAB_REDIS_PORT` (`6379`)
- `COLLAB_REDIS_PASSWORD` (optional)
- `COLLAB_REDIS_PREFIX` (`hocuspocus`)

## Health check

- `GET /healthz` -> `200 {"status":"ok"}`

## Deploying on Render (free tier)

Create a Web Service from this repo:

- Runtime: `Node`
- Build command: `npm install && npm run build`
- Start command: `npm run start`
- Set the required env vars above, plus:
  - `NODE_ENV=production`
  - `DJANGO_INTERNAL_BASE_URL=https://<your-backend-host>`
  - `COLLAB_REDIS_ENABLED=false` (single instance)
  - No port config needed: the server binds Render's injected `PORT`
    automatically (`COLLAB_SERVER_PORT` overrides it if set — leave it unset
    on Render)

The Django backend then needs:

- `EDITOR_COLLAB_WS_URL=wss://<service>.onrender.com`
- `EDITOR_COLLAB_CONTROL_BASE_URL=https://<service>.onrender.com`
- matching `EDITOR_COLLAB_JWT_SECRET`, `EDITOR_COLLAB_INTERNAL_SERVICE_TOKEN`,
  `COLLAB_CONTROL_TOKEN`

### Keeping the free service awake

Render free services spin down after ~15 minutes without inbound HTTP traffic
and take up to a minute to wake. Two options:

1. **GitHub Actions (in this repo):** `.github/workflows/keep-alive.yml` pings
   `/healthz` every 10 minutes. Set the repo Actions variable
   `RENDER_HEALTH_URL` to `https://<service>.onrender.com/healthz`. Note that
   GitHub cron is best-effort and pauses after 60 days of repo inactivity.
2. **UptimeRobot (recommended):** free plan monitors the same URL every
   5 minutes and doubles as an uptime alert.

Render's free tier includes 750 instance-hours/month — enough to keep one
service awake continuously.

## Operational notes

- `COLLAB_REDIS_ENABLED=true` is strongly recommended for multi-instance
  deployments; this build additionally refuses clustered production startup.
- If Redis is disabled, run a single collab-server instance.
- State store success triggers a best-effort internal checkpoint marker call
  to Django.
