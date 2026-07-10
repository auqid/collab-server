# Collab Server (Hocuspocus, OSS)

Self-hosted realtime collaboration service for the editor.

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

## Required environment variables

- `EDITOR_COLLAB_JWT_SECRET`
- `EDITOR_COLLAB_JWT_ALGORITHM` (default: `HS256`)
- `EDITOR_COLLAB_JWT_ISSUER` (default: `lawtechai.editor.collab`)
- `EDITOR_COLLAB_INTERNAL_SERVICE_TOKEN`
- `DJANGO_INTERNAL_BASE_URL` (default: `http://127.0.0.1:8000`)
- `COLLAB_SERVER_PORT` (default: `1234`)
- `COLLAB_SERVER_HOST` (default: `0.0.0.0`)
- `COLLAB_STORE_DEBOUNCE_MS` (default: `1500`)
- `COLLAB_STORE_MAX_DEBOUNCE_MS` (default: `10000`)
- `COLLAB_ACCESS_CHECK_INTERVAL_MS` (default: `5000`)
- `COLLAB_ACCESS_CHECK_FAILURE_GRACE_MS` (default: `30000`)
- `COLLAB_ALLOW_LEGACY_ACCESS_FALLBACK` (default: `false`)
- `COLLAB_REDIS_ENABLED` (default: `false`)
- `COLLAB_REDIS_HOST` (required when redis enabled)
- `COLLAB_REDIS_PORT` (default: `6379`)
- `COLLAB_REDIS_PASSWORD` (optional)
- `COLLAB_REDIS_PREFIX` (default: `hocuspocus`)

## Health check

- `GET /healthz` -> `200 {"status":"ok"}`

## Operational notes

- `COLLAB_REDIS_ENABLED=true` is strongly recommended for multi-instance deployments.
- If Redis is disabled, run a single collab-server instance or enforce sticky sessions.
- State store success triggers a best-effort internal checkpoint marker call to Django.
