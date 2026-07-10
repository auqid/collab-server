import { afterEach, describe, expect, it, vi } from "vitest";

import type { CollabServerConfig } from "../config.js";
import {
  AccessDeniedError,
  AccessEndpointUnavailableError,
  createDjangoApiClient,
  ImmutableDocumentError,
  StaleStateError,
} from "../djangoApi.js";

const DOC_ID = "11111111-1111-4111-8111-111111111111";

const CONFIG: CollabServerConfig = {
  port: 1234,
  host: "127.0.0.1",
  nodeEnv: "test",
  instanceCount: 1,
  jwtSecret: "test-secret",
  jwtAlgorithm: "HS256",
  jwtIssuer: "lawtechai.editor.collab",
  collabControlToken: "control-token",
  djangoBaseUrl: "http://127.0.0.1:8000",
  djangoServiceToken: "service-token",
  storeDebounceMs: 100,
  storeMaxDebounceMs: 1000,
  accessCheckIntervalMs: 0,
  accessCheckFailureGraceMs: 0,
  messageAccessCheckIntervalMs: 0,
  wsMaxPayloadBytes: 262144,
  documentStatelessWindowMs: 10000,
  documentStatelessMaxEvents: 240,
  redisEnabled: false,
  redisHost: "",
  redisPort: 6379,
  redisPassword: "",
  redisPrefix: "hocuspocus",
};

describe("django api client", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("classifies 409 with current_updated_at as stale state conflict", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(JSON.stringify({ error: "conflict", current_updated_at: "2026-01-01T00:00:00Z" }), {
          status: 409,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );

    const client = createDjangoApiClient(CONFIG);
    await expect(client.storeState(DOC_ID, new Uint8Array([1, 2, 3]))).rejects.toBeInstanceOf(
      StaleStateError,
    );
  });

  it("classifies 409 without current_updated_at as immutable lifecycle conflict", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(JSON.stringify({ error: "Document locked", status: "signed" }), {
          status: 409,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );

    const client = createDjangoApiClient(CONFIG);
    await expect(client.storeState(DOC_ID, new Uint8Array([1]))).rejects.toBeInstanceOf(
      ImmutableDocumentError,
    );
  });

  it("treats non-JSON 404 from access endpoint as unavailable endpoint", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("Not Found", { status: 404 })),
    );

    const client = createDjangoApiClient(CONFIG);
    await expect(client.fetchAccess(DOC_ID, "1")).rejects.toBeInstanceOf(
      AccessEndpointUnavailableError,
    );
  });

  it("does not classify JSON 404 access response as unavailable endpoint", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(JSON.stringify({ error: "Not found" }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );

    const client = createDjangoApiClient(CONFIG);
    await expect(client.fetchAccess(DOC_ID, "1")).rejects.toBeInstanceOf(
      AccessDeniedError,
    );
  });
});
