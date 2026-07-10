export type CollabServerConfig = {
  port: number;
  host: string;
  nodeEnv: string;
  instanceCount: number;
  jwtSecret: string;
  jwtAlgorithm: string;
  jwtIssuer: string;
  collabControlToken: string;
  djangoBaseUrl: string;
  djangoServiceToken: string;
  storeDebounceMs: number;
  storeMaxDebounceMs: number;
  accessCheckIntervalMs: number;
  accessCheckFailureGraceMs: number;
  wsMaxPayloadBytes: number;
  documentStatelessWindowMs: number;
  documentStatelessMaxEvents: number;
  redisEnabled: boolean;
  redisHost: string;
  redisPort: number;
  redisPassword: string;
  redisPrefix: string;
};

const SUPPORTED_JWT_ALGORITHMS: ReadonlySet<string> = new Set([
  "HS256",
  "HS384",
  "HS512",
]);

function readInt(value: string | undefined, fallback: number, allowZero: boolean = false): number {
  const parsed = Number.parseInt(value || "", 10);
  if (!Number.isFinite(parsed)) {
    return fallback;
  }
  if (parsed < 0) {
    return fallback;
  }
  if (!allowZero && parsed === 0) {
    return fallback;
  }
  return parsed;
}

function readBool(value: string | undefined, fallback: boolean): boolean {
  if (typeof value !== "string") {
    return fallback;
  }
  const normalized = value.trim().toLowerCase();
  if (!normalized) {
    return fallback;
  }
  if (["1", "true", "yes", "on"].includes(normalized)) {
    return true;
  }
  if (["0", "false", "no", "off"].includes(normalized)) {
    return false;
  }
  return fallback;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): CollabServerConfig {
  const rawStoreMaxDebounceMs = readInt(env.COLLAB_STORE_MAX_DEBOUNCE_MS, 3000);
  const normalizedStoreMaxDebounceMs = Math.max(1, Math.min(rawStoreMaxDebounceMs, 3000));
  const rawStoreDebounceMs = readInt(env.COLLAB_STORE_DEBOUNCE_MS, 1500);
  const normalizedStoreDebounceMs = Math.max(1, Math.min(rawStoreDebounceMs, normalizedStoreMaxDebounceMs));
  const config: CollabServerConfig = {
    port: readInt(env.COLLAB_SERVER_PORT, 1234),
    host: env.COLLAB_SERVER_HOST || "0.0.0.0",
    nodeEnv: String(env.NODE_ENV || "development").trim().toLowerCase(),
    instanceCount: Math.max(1, readInt(env.COLLAB_INSTANCE_COUNT, 1)),
    jwtSecret: env.EDITOR_COLLAB_JWT_SECRET || "",
    jwtAlgorithm: (env.EDITOR_COLLAB_JWT_ALGORITHM || "HS256").toUpperCase(),
    jwtIssuer: (env.EDITOR_COLLAB_JWT_ISSUER || "lawtechai.editor.collab").trim(),
    collabControlToken: (env.COLLAB_CONTROL_TOKEN || "").trim(),
    djangoBaseUrl: (env.DJANGO_INTERNAL_BASE_URL || "http://127.0.0.1:8000").replace(/\/+$/, ""),
    djangoServiceToken: env.EDITOR_COLLAB_INTERNAL_SERVICE_TOKEN || "",
    storeDebounceMs: normalizedStoreDebounceMs,
    storeMaxDebounceMs: normalizedStoreMaxDebounceMs,
    accessCheckIntervalMs: readInt(env.COLLAB_ACCESS_CHECK_INTERVAL_MS, 30_000),
    accessCheckFailureGraceMs: readInt(env.COLLAB_ACCESS_CHECK_FAILURE_GRACE_MS, 0, true),
    wsMaxPayloadBytes: readInt(env.COLLAB_WS_MAX_PAYLOAD_BYTES, 256 * 1024),
    documentStatelessWindowMs: readInt(env.COLLAB_DOC_STATELESS_WINDOW_MS, 10_000),
    documentStatelessMaxEvents: readInt(env.COLLAB_DOC_STATELESS_MAX_EVENTS, 240),
    redisEnabled: readBool(env.COLLAB_REDIS_ENABLED, false),
    redisHost: (env.COLLAB_REDIS_HOST || "").trim(),
    redisPort: readInt(env.COLLAB_REDIS_PORT, 6379),
    redisPassword: env.COLLAB_REDIS_PASSWORD || "",
    redisPrefix: (env.COLLAB_REDIS_PREFIX || "hocuspocus").trim(),
  };

  if (!config.jwtSecret) {
    throw new Error("Missing required env var: EDITOR_COLLAB_JWT_SECRET");
  }
  if (!SUPPORTED_JWT_ALGORITHMS.has(config.jwtAlgorithm)) {
    throw new Error(`Unsupported EDITOR_COLLAB_JWT_ALGORITHM: ${config.jwtAlgorithm}`);
  }
  if (!config.djangoServiceToken) {
    throw new Error("Missing required env var: EDITOR_COLLAB_INTERNAL_SERVICE_TOKEN");
  }
  if (!config.collabControlToken) {
    throw new Error("Missing required env var: COLLAB_CONTROL_TOKEN");
  }
  if (!config.jwtIssuer) {
    throw new Error("Missing required env var: EDITOR_COLLAB_JWT_ISSUER");
  }
  if (config.redisEnabled && !config.redisHost) {
    throw new Error("COLLAB_REDIS_ENABLED=true requires COLLAB_REDIS_HOST");
  }
  if (config.instanceCount > 1 && !config.redisEnabled) {
    throw new Error(
      "SECURITY: unsafe clustered deployment. COLLAB_INSTANCE_COUNT>1 requires COLLAB_REDIS_ENABLED=true.",
    );
  }
  if (config.nodeEnv === "production" && config.instanceCount > 1) {
    throw new Error(
      "SECURITY: clustered deployment is disabled for this collab-server build. Run a single instance.",
    );
  }

  return config;
}
