import http from "node:http";
import { PassThrough } from "node:stream";
import { SignJWT } from "jose";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as Y from "yjs";
import { createDjangoApiClient } from "../djangoApi.js";
import { createCollabHooks } from "../hooks.js";
import { bootstrapDocFromCanonicalJson, materializeCanonicalJsonFromDoc, } from "../yjsCanonical.js";
const DOC_ID = "11111111-1111-4111-8111-111111111111";
const TOKEN_SECRET = "hook-test-secret";
const SERVICE_TOKEN = "hook-test-service-token";
const CONTROL_TOKEN = "hook-control-token";
const ISSUER = "lawtechai.editor.collab";
function buildConfig(baseUrl, overrides = {}) {
    return {
        port: 1234,
        host: "127.0.0.1",
        nodeEnv: "test",
        instanceCount: 1,
        jwtSecret: TOKEN_SECRET,
        jwtAlgorithm: "HS256",
        jwtIssuer: ISSUER,
        collabControlToken: CONTROL_TOKEN,
        djangoBaseUrl: baseUrl,
        djangoServiceToken: SERVICE_TOKEN,
        storeDebounceMs: 100,
        storeMaxDebounceMs: 1000,
        accessCheckIntervalMs: 0,
        accessCheckFailureGraceMs: 0,
        // 0 = strictest mode: re-check access on every message. The immediate-
        // revocation tests below rely on this; the message-path caching behavior
        // has its own test that overrides it.
        messageAccessCheckIntervalMs: 0,
        wsMaxPayloadBytes: 1024 * 1024,
        documentStatelessWindowMs: 10_000,
        documentStatelessMaxEvents: 100,
        redisEnabled: false,
        redisHost: "",
        redisPort: 6379,
        redisPassword: "",
        redisPrefix: "hocuspocus",
        ...overrides,
    };
}
async function signToken(documentId, sub = "1") {
    return new SignJWT({
        sub,
        document_id: documentId,
        read_only: false,
    })
        .setProtectedHeader({ alg: "HS256" })
        .setIssuer(ISSUER)
        .setIssuedAt()
        .setExpirationTime("5m")
        .sign(new TextEncoder().encode(TOKEN_SECRET));
}
function createMockResponse() {
    return {
        statusCode: 0,
        headers: {},
        body: "",
        writeHead(status, headers) {
            this.statusCode = status;
            this.headers = headers;
            return this;
        },
        end(payload) {
            this.body = payload || "";
            return this;
        },
    };
}
function createJsonRequest(url, method, body, headers) {
    const request = new PassThrough();
    request.url = url;
    request.method = method;
    request.headers = headers || {};
    process.nextTick(() => {
        request.write(Buffer.from(JSON.stringify(body), "utf8"));
        request.end();
    });
    return request;
}
describe("collab hooks security hardening", () => {
    let server;
    let baseUrl = "";
    let storedState = Buffer.alloc(0);
    let stateUpdatedAt = "2026-01-01T00:00:00Z";
    let canonicalSource = {
        type: "doc",
        content: [
            {
                type: "paragraph",
                content: [{ type: "text", text: "bootstrap source" }],
            },
        ],
    };
    let latestCheckpointPayload = null;
    let accessReadOnly = false;
    let accessCanComment = true;
    let accessCanRead = true;
    let forceImmutableStore = false;
    let accessCallCount = 0;
    beforeEach(async () => {
        storedState = Buffer.alloc(0);
        stateUpdatedAt = "2026-01-01T00:00:00Z";
        latestCheckpointPayload = null;
        accessReadOnly = false;
        accessCanComment = true;
        accessCanRead = true;
        forceImmutableStore = false;
        accessCallCount = 0;
        canonicalSource = {
            type: "doc",
            content: [
                {
                    type: "paragraph",
                    content: [{ type: "text", text: "bootstrap source" }],
                },
            ],
        };
        server = http.createServer((req, res) => {
            const providedToken = String(req.headers["x-collab-service-token"] || "");
            const expectedBuf = Buffer.from(SERVICE_TOKEN, "utf8");
            const providedBuf = Buffer.from(providedToken, "utf8");
            const tokenMatch = expectedBuf.length === providedBuf.length &&
                require("node:crypto").timingSafeEqual(expectedBuf, providedBuf);
            if (!tokenMatch) {
                res.writeHead(403, { "Content-Type": "application/json" });
                res.end(JSON.stringify({ error: "forbidden" }));
                return;
            }
            const accessMatch = req.url?.match(new RegExp(`^/editor/internal/collab/documents/${DOC_ID}/users/(\\d+)/access/$`));
            if (accessMatch) {
                if (req.method !== "GET") {
                    res.writeHead(405);
                    res.end();
                    return;
                }
                accessCallCount += 1;
                const requestedUserId = accessMatch[1] || "1";
                const userReadOnly = requestedUserId === "1" ? accessReadOnly : false;
                const userCanComment = requestedUserId === "1" ? accessCanComment : true;
                const userCanRead = requestedUserId === "1" ? accessCanRead : true;
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end(JSON.stringify({
                    success: true,
                    document_id: DOC_ID,
                    user_id: requestedUserId,
                    read_only: userReadOnly,
                    permissions: {
                        read: userCanRead,
                        edit: !userReadOnly,
                        comment: userCanComment,
                    },
                    status: userReadOnly ? "in_review" : "draft",
                }));
                return;
            }
            if (req.url === `/editor/internal/collab/documents/${DOC_ID}/canonical/`) {
                if (req.method !== "GET") {
                    res.writeHead(405);
                    res.end();
                    return;
                }
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end(JSON.stringify({
                    success: true,
                    document_id: DOC_ID,
                    revision: 1,
                    content_json: canonicalSource,
                }));
                return;
            }
            if (req.url === `/editor/internal/collab/documents/${DOC_ID}/state/`) {
                if (req.method === "GET") {
                    res.writeHead(200, {
                        "Content-Type": "application/octet-stream",
                        "X-Editor-Yjs-Updated-At": stateUpdatedAt,
                    });
                    res.end(storedState);
                    return;
                }
                if (req.method === "PUT") {
                    if (forceImmutableStore) {
                        res.writeHead(409, { "Content-Type": "application/json" });
                        res.end(JSON.stringify({
                            error: "Document cannot be modified in 'In Review' status.",
                            status: "in_review",
                        }));
                        return;
                    }
                    const expectedHash = String(req.headers["x-editor-yjs-state-sha256"] || "");
                    const baseUpdatedAt = String(req.headers["x-editor-yjs-base-updated-at"] || "");
                    if (storedState.byteLength > 0) {
                        if (!baseUpdatedAt || baseUpdatedAt !== stateUpdatedAt) {
                            res.writeHead(409, { "Content-Type": "application/json" });
                            res.end(JSON.stringify({
                                error: "State version conflict. Reload required.",
                                current_updated_at: stateUpdatedAt,
                            }));
                            return;
                        }
                    }
                    const chunks = [];
                    req.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
                    req.on("end", () => {
                        storedState = Buffer.concat(chunks);
                        stateUpdatedAt = "2026-01-01T00:00:01Z";
                        expect(expectedHash.length).toBe(64);
                        res.writeHead(200, {
                            "Content-Type": "application/json",
                            "X-Editor-Yjs-Updated-At": stateUpdatedAt,
                        });
                        res.end(JSON.stringify({
                            success: true,
                            updated_at: stateUpdatedAt,
                        }));
                    });
                    return;
                }
                res.writeHead(405);
                res.end();
                return;
            }
            if (req.url === `/editor/internal/collab/documents/${DOC_ID}/checkpoint/`) {
                if (req.method !== "POST") {
                    res.writeHead(405);
                    res.end();
                    return;
                }
                const chunks = [];
                req.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
                req.on("end", () => {
                    latestCheckpointPayload = JSON.parse(Buffer.concat(chunks).toString("utf8"));
                    res.writeHead(200, { "Content-Type": "application/json" });
                    res.end(JSON.stringify({
                        success: true,
                        revision: 2,
                        checkpointed_at: "2026-01-01T00:00:01Z",
                    }));
                });
                return;
            }
            res.writeHead(404);
            res.end();
        });
        await new Promise((resolve) => {
            server.listen(0, "127.0.0.1", () => resolve());
        });
        const address = server.address();
        if (!address || typeof address === "string") {
            throw new Error("Unable to get server address");
        }
        baseUrl = `http://127.0.0.1:${address.port}`;
    });
    afterEach(async () => {
        await new Promise((resolve) => {
            server.close(() => resolve());
        });
    });
    it("bootstraps empty state on load via canonical source (server-side seed)", async () => {
        const hooks = createCollabHooks({
            config: buildConfig(baseUrl),
            apiClient: createDjangoApiClient(buildConfig(baseUrl)),
        });
        const loadedDoc = new Y.Doc();
        await hooks.onLoadDocument({
            documentName: DOC_ID,
            document: loadedDoc,
        });
        const materialized = materializeCanonicalJsonFromDoc(loadedDoc, "content");
        expect(materialized).toMatchObject({
            type: "doc",
            content: [
                {
                    type: "paragraph",
                    content: [{ type: "text", text: "bootstrap source" }],
                },
            ],
        });
        expect(storedState.byteLength).toBeGreaterThan(0);
        loadedDoc.destroy();
    });
    it("handles concurrent first-load bootstrap without duplicate client seeding", async () => {
        const config = buildConfig(baseUrl);
        const hooks = createCollabHooks({
            config,
            apiClient: createDjangoApiClient(config),
        });
        const docA = new Y.Doc();
        const docB = new Y.Doc();
        await Promise.all([
            hooks.onLoadDocument({ documentName: DOC_ID, document: docA }),
            hooks.onLoadDocument({ documentName: DOC_ID, document: docB }),
        ]);
        const docAJson = materializeCanonicalJsonFromDoc(docA, "content");
        const docBJson = materializeCanonicalJsonFromDoc(docB, "content");
        expect(JSON.stringify(docAJson)).toBe(JSON.stringify(docBJson));
        expect(docAJson).toMatchObject({
            type: "doc",
            content: [
                {
                    type: "paragraph",
                    content: [{ type: "text", text: "bootstrap source" }],
                },
            ],
        });
        docA.destroy();
        docB.destroy();
    });
    it("bootstraps when canonical source is an empty doc", async () => {
        canonicalSource = {
            type: "doc",
            content: [],
        };
        const hooks = createCollabHooks({
            config: buildConfig(baseUrl),
            apiClient: createDjangoApiClient(buildConfig(baseUrl)),
        });
        const loadedDoc = new Y.Doc();
        await hooks.onLoadDocument({
            documentName: DOC_ID,
            document: loadedDoc,
        });
        const materialized = materializeCanonicalJsonFromDoc(loadedDoc, "content");
        expect(materialized).toEqual({
            type: "doc",
            content: [],
        });
        expect(storedState.byteLength).toBeGreaterThan(0);
        loadedDoc.destroy();
    });
    it("enforces immediate stateless revocation checks (no grace window)", async () => {
        const config = buildConfig(baseUrl);
        const hooks = createCollabHooks({
            config,
            apiClient: createDjangoApiClient(config),
        });
        const token = await signToken(DOC_ID);
        await hooks.onAuthenticate({
            token,
            documentName: DOC_ID,
            socketId: "socket-stateless",
        });
        accessCanComment = false;
        accessReadOnly = true;
        const broadcastStateless = vi.fn();
        await hooks.onStateless({
            documentName: DOC_ID,
            socketId: "socket-stateless",
            connection: { id: "sender-1" },
            document: {
                broadcastStateless,
            },
            payload: JSON.stringify({
                type: "comments.invalidate",
                documentId: DOC_ID,
                eventId: "revoked-now",
            }),
        });
        expect(broadcastStateless).not.toHaveBeenCalled();
    });
    it("broadcasts lifecycle invalidation events for authorized readers", async () => {
        const config = buildConfig(baseUrl);
        const hooks = createCollabHooks({
            config,
            apiClient: createDjangoApiClient(config),
        });
        const token = await signToken(DOC_ID);
        await hooks.onAuthenticate({
            token,
            documentName: DOC_ID,
            socketId: "socket-lifecycle",
        });
        accessCanComment = false;
        accessReadOnly = true;
        const broadcastStateless = vi.fn();
        await hooks.onStateless({
            documentName: DOC_ID,
            socketId: "socket-lifecycle",
            connection: { id: "sender-lifecycle" },
            document: {
                broadcastStateless,
            },
            payload: JSON.stringify({
                type: "lifecycle.invalidate",
                documentId: DOC_ID,
                status: "approved",
                revision: 3,
                eventId: "lifecycle-event-1",
            }),
        });
        expect(broadcastStateless).toHaveBeenCalledTimes(1);
    });
    it("marks active connection readOnly immediately when permissions downgrade", async () => {
        const config = buildConfig(baseUrl);
        const hooks = createCollabHooks({
            config,
            apiClient: createDjangoApiClient(config),
        });
        const token = await signToken(DOC_ID);
        await hooks.onAuthenticate({
            token,
            documentName: DOC_ID,
            socketId: "socket-write",
        });
        accessReadOnly = true;
        const connection = { readOnly: false, close: vi.fn() };
        const context = {
            readOnly: false,
            permissions: { read: true, edit: true, comment: true },
        };
        await hooks.beforeHandleMessage({
            socketId: "socket-write",
            documentName: DOC_ID,
            connection,
            context,
        });
        expect(connection.readOnly).toBe(true);
        expect(context.readOnly).toBe(true);
        expect(context.permissions.edit).toBe(false);
    });
    it("caches message-path access checks within the configured window", async () => {
        const config = buildConfig(baseUrl, { messageAccessCheckIntervalMs: 60_000 });
        const hooks = createCollabHooks({
            config,
            apiClient: createDjangoApiClient(config),
        });
        const token = await signToken(DOC_ID);
        await hooks.onAuthenticate({
            token,
            documentName: DOC_ID,
            socketId: "socket-cached",
        });
        expect(accessCallCount).toBe(1);
        const connection = { readOnly: false, close: vi.fn() };
        await hooks.connected({
            socketId: "socket-cached",
            documentName: DOC_ID,
            connection,
        });
        const context = {
            readOnly: false,
            permissions: { read: true, edit: true, comment: true },
        };
        await hooks.beforeHandleMessage({
            socketId: "socket-cached",
            documentName: DOC_ID,
            connection,
            context,
        });
        await hooks.beforeHandleMessage({
            socketId: "socket-cached",
            documentName: DOC_ID,
            connection,
            context,
        });
        // Both messages within the window reuse the check done at authenticate.
        expect(accessCallCount).toBe(1);
        // Explicit control-plane invalidation bypasses the cache: the downgrade on
        // the Django side is fetched immediately even inside the window, and the
        // session is closed to force a reconnect under the new permissions.
        accessReadOnly = true;
        const response = createMockResponse();
        await hooks.onRequest({
            request: createJsonRequest("/internal/access/invalidate", "POST", { document_id: DOC_ID, user_id: "1", action: "refresh" }, { "x-collab-control-token": CONTROL_TOKEN }),
            response,
            instance: { documents: new Map() },
        }).catch((error) => {
            if (error !== null) {
                throw error;
            }
        });
        expect(response.statusCode).toBe(200);
        expect(accessCallCount).toBe(2);
        expect(connection.close).toHaveBeenCalled();
    });
    it("materializes authoritative checkpoint through control endpoint", async () => {
        const config = buildConfig(baseUrl);
        const hooks = createCollabHooks({
            config,
            apiClient: createDjangoApiClient(config),
        });
        const token = await signToken(DOC_ID);
        await hooks.onAuthenticate({
            token,
            documentName: DOC_ID,
            socketId: "socket-checkpoint",
        });
        const seeded = bootstrapDocFromCanonicalJson({
            type: "doc",
            content: [
                {
                    type: "paragraph",
                    content: [{ type: "text", text: "checkpoint text" }],
                },
            ],
        }, "content");
        const activeDoc = new Y.Doc();
        Y.applyUpdate(activeDoc, Y.encodeStateAsUpdate(seeded));
        seeded.destroy();
        const mockInstance = {
            documents: new Map([[DOC_ID, activeDoc]]),
        };
        const request = createJsonRequest("/internal/checkpoint", "POST", {
            document_id: DOC_ID,
            expected_revision: 1,
            reason: "manual_save",
            actor_user_id: 1,
        }, { "x-collab-control-token": CONTROL_TOKEN });
        const response = createMockResponse();
        await expect(hooks.onRequest({
            request,
            response,
            instance: mockInstance,
        })).rejects.toBeNull();
        expect(response.statusCode).toBe(200);
        const payload = JSON.parse(response.body);
        expect(payload.success).toBe(true);
        expect(payload.revision).toBe(2);
        expect(latestCheckpointPayload?.content_json).toBeTruthy();
        expect(latestCheckpointPayload?.state_sha256).toMatch(/^[a-f0-9]{64}$/);
        expect(latestCheckpointPayload?.state_vector_sha256).toMatch(/^[a-f0-9]{64}$/);
        activeDoc.destroy();
    });
    it("rejects control checkpoint endpoint without valid control token", async () => {
        const config = buildConfig(baseUrl);
        const hooks = createCollabHooks({
            config,
            apiClient: createDjangoApiClient(config),
        });
        const request = createJsonRequest("/internal/checkpoint", "POST", {
            document_id: DOC_ID,
            expected_revision: 1,
            reason: "manual_save",
            actor_user_id: 1,
        }, { "x-collab-control-token": "wrong-token" });
        const response = createMockResponse();
        await expect(hooks.onRequest({
            request,
            response,
            instance: { documents: new Map() },
        })).rejects.toBeNull();
        expect(response.statusCode).toBe(403);
    });
    it("disconnects matching active sessions via access invalidation control endpoint", async () => {
        const config = buildConfig(baseUrl);
        const hooks = createCollabHooks({
            config,
            apiClient: createDjangoApiClient(config),
        });
        const token = await signToken(DOC_ID, "1");
        await hooks.onAuthenticate({
            token,
            documentName: DOC_ID,
            socketId: "socket-revoked",
        });
        const revokedConnection = {
            id: "conn-revoked",
            readOnly: false,
            close: vi.fn(),
        };
        await hooks.connected({
            socketId: "socket-revoked",
            documentName: DOC_ID,
            connection: revokedConnection,
        });
        const request = createJsonRequest("/internal/access/invalidate", "POST", {
            document_id: DOC_ID,
            user_id: 1,
            action: "disconnect",
        }, { "x-collab-control-token": CONTROL_TOKEN });
        const response = createMockResponse();
        await expect(hooks.onRequest({
            request,
            response,
            instance: { documents: new Map() },
        })).rejects.toBeNull();
        expect(response.statusCode).toBe(200);
        const payload = JSON.parse(response.body);
        expect(payload.matched_sessions).toBe(1);
        expect(payload.disconnected_sessions).toBe(1);
        expect(revokedConnection.close).toHaveBeenCalledTimes(1);
        await expect(hooks.beforeHandleMessage({
            socketId: "socket-revoked",
            documentName: DOC_ID,
            connection: revokedConnection,
            context: {},
        })).rejects.toThrow(/missing authenticated session/i);
    });
    it("disconnects all active document sessions via document-wide invalidation", async () => {
        const config = buildConfig(baseUrl);
        const hooks = createCollabHooks({
            config,
            apiClient: createDjangoApiClient(config),
        });
        await hooks.onAuthenticate({
            token: await signToken(DOC_ID, "1"),
            documentName: DOC_ID,
            socketId: "socket-docwide-1",
        });
        await hooks.onAuthenticate({
            token: await signToken(DOC_ID, "2"),
            documentName: DOC_ID,
            socketId: "socket-docwide-2",
        });
        const connectionOne = {
            id: "conn-docwide-1",
            readOnly: false,
            close: vi.fn(),
        };
        const connectionTwo = {
            id: "conn-docwide-2",
            readOnly: false,
            close: vi.fn(),
        };
        await hooks.connected({
            socketId: "socket-docwide-1",
            documentName: DOC_ID,
            connection: connectionOne,
        });
        await hooks.connected({
            socketId: "socket-docwide-2",
            documentName: DOC_ID,
            connection: connectionTwo,
        });
        const request = createJsonRequest("/internal/access/invalidate", "POST", {
            document_id: DOC_ID,
            action: "disconnect_document",
        }, { "x-collab-control-token": CONTROL_TOKEN });
        const response = createMockResponse();
        await expect(hooks.onRequest({
            request,
            response,
            instance: { documents: new Map() },
        })).rejects.toBeNull();
        expect(response.statusCode).toBe(200);
        const payload = JSON.parse(response.body);
        expect(payload.matched_sessions).toBe(2);
        expect(payload.disconnected_sessions).toBe(2);
        expect(connectionOne.close).toHaveBeenCalledTimes(1);
        expect(connectionTwo.close).toHaveBeenCalledTimes(1);
    });
    it("forces reconnect when refresh invalidation drops active privileges", async () => {
        const config = buildConfig(baseUrl);
        const hooks = createCollabHooks({
            config,
            apiClient: createDjangoApiClient(config),
        });
        const token = await signToken(DOC_ID, "1");
        await hooks.onAuthenticate({
            token,
            documentName: DOC_ID,
            socketId: "socket-refresh",
        });
        const connection = {
            id: "conn-refresh",
            readOnly: false,
            close: vi.fn(),
        };
        await hooks.connected({
            socketId: "socket-refresh",
            documentName: DOC_ID,
            connection,
        });
        accessReadOnly = true;
        accessCanComment = false;
        const request = createJsonRequest("/internal/access/invalidate", "POST", {
            document_id: DOC_ID,
            user_id: 1,
            action: "refresh",
        }, { "x-collab-control-token": CONTROL_TOKEN });
        const response = createMockResponse();
        await expect(hooks.onRequest({
            request,
            response,
            instance: { documents: new Map() },
        })).rejects.toBeNull();
        expect(response.statusCode).toBe(200);
        const payload = JSON.parse(response.body);
        expect(payload.disconnected_sessions).toBe(1);
        expect(payload.downgraded_sessions).toBe(1);
        expect(connection.close).toHaveBeenCalledTimes(1);
        expect(connection.close).toHaveBeenCalledWith({ code: 4403, reason: "Access updated" });
        const broadcastStateless = vi.fn();
        await hooks.onStateless({
            documentName: DOC_ID,
            socketId: "socket-refresh",
            connection,
            document: {
                broadcastStateless,
            },
            payload: JSON.stringify({
                type: "comments.invalidate",
                documentId: DOC_ID,
                eventId: "post-refresh-stateless",
            }),
        });
        expect(broadcastStateless).not.toHaveBeenCalled();
        await expect(hooks.beforeHandleMessage({
            socketId: "socket-refresh",
            documentName: DOC_ID,
            connection,
            context: {},
        })).rejects.toThrow(/missing authenticated session/i);
    });
    it("revoked sessions stop receiving stateless broadcasts after invalidation", async () => {
        const config = buildConfig(baseUrl);
        const hooks = createCollabHooks({
            config,
            apiClient: createDjangoApiClient(config),
        });
        const revokedToken = await signToken(DOC_ID, "1");
        const senderToken = await signToken(DOC_ID, "2");
        const receiverToken = await signToken(DOC_ID, "3");
        await hooks.onAuthenticate({
            token: revokedToken,
            documentName: DOC_ID,
            socketId: "socket-revoked-user",
        });
        await hooks.onAuthenticate({
            token: senderToken,
            documentName: DOC_ID,
            socketId: "socket-sender-user",
        });
        await hooks.onAuthenticate({
            token: receiverToken,
            documentName: DOC_ID,
            socketId: "socket-receiver-user",
        });
        const activeConnections = [];
        const createTrackedConnection = (id) => {
            const connection = {
                id,
                readOnly: false,
                close: vi.fn(() => {
                    const index = activeConnections.indexOf(connection);
                    if (index >= 0) {
                        activeConnections.splice(index, 1);
                    }
                }),
            };
            activeConnections.push(connection);
            return connection;
        };
        const revokedConnection = createTrackedConnection("revoked-conn");
        const senderConnection = createTrackedConnection("sender-conn");
        const receiverConnection = createTrackedConnection("receiver-conn");
        await hooks.connected({
            socketId: "socket-revoked-user",
            documentName: DOC_ID,
            connection: revokedConnection,
        });
        await hooks.connected({
            socketId: "socket-sender-user",
            documentName: DOC_ID,
            connection: senderConnection,
        });
        await hooks.connected({
            socketId: "socket-receiver-user",
            documentName: DOC_ID,
            connection: receiverConnection,
        });
        const invalidateRequest = createJsonRequest("/internal/access/invalidate", "POST", {
            document_id: DOC_ID,
            user_id: 1,
            action: "disconnect",
        }, { "x-collab-control-token": CONTROL_TOKEN });
        const invalidateResponse = createMockResponse();
        await expect(hooks.onRequest({
            request: invalidateRequest,
            response: invalidateResponse,
            instance: { documents: new Map() },
        })).rejects.toBeNull();
        expect(invalidateResponse.statusCode).toBe(200);
        expect(revokedConnection.close).toHaveBeenCalledTimes(1);
        const deliveredTo = [];
        await hooks.onStateless({
            documentName: DOC_ID,
            socketId: "socket-sender-user",
            connection: senderConnection,
            document: {
                broadcastStateless: (_payload, filter) => {
                    activeConnections.forEach((candidateConnection) => {
                        if (!filter || filter(candidateConnection)) {
                            deliveredTo.push(candidateConnection.id);
                        }
                    });
                },
            },
            payload: JSON.stringify({
                type: "comments.invalidate",
                documentId: DOC_ID,
                eventId: "post-revoke-event",
            }),
        });
        expect(deliveredTo).toContain("receiver-conn");
        expect(deliveredTo).not.toContain("revoked-conn");
    });
    it("applies global per-document stateless throttling across events", async () => {
        const config = {
            ...buildConfig(baseUrl),
            documentStatelessMaxEvents: 2,
            documentStatelessWindowMs: 60_000,
        };
        const hooks = createCollabHooks({
            config,
            apiClient: createDjangoApiClient(config),
        });
        const token = await signToken(DOC_ID);
        await hooks.onAuthenticate({
            token,
            documentName: DOC_ID,
            socketId: "socket-doc-throttle",
        });
        const broadcastStateless = vi.fn();
        for (let i = 0; i < 5; i += 1) {
            await hooks.onStateless({
                documentName: DOC_ID,
                socketId: "socket-doc-throttle",
                connection: { id: "sender-1" },
                document: {
                    broadcastStateless,
                },
                payload: JSON.stringify({
                    type: "comments.invalidate",
                    documentId: DOC_ID,
                    eventId: `doc-rate-${i}`,
                }),
            });
        }
        expect(broadcastStateless.mock.calls.length).toBe(2);
    });
    it("revalidates idle sessions on interval and disconnects revoked access", async () => {
        const config = {
            ...buildConfig(baseUrl),
            accessCheckIntervalMs: 20,
        };
        const hooks = createCollabHooks({
            config,
            apiClient: createDjangoApiClient(config),
        });
        await hooks.onAuthenticate({
            token: await signToken(DOC_ID, "1"),
            documentName: DOC_ID,
            socketId: "socket-periodic-revalidation",
        });
        const connection = {
            id: "conn-periodic-revalidation",
            readOnly: false,
            close: vi.fn(),
        };
        await hooks.connected({
            socketId: "socket-periodic-revalidation",
            documentName: DOC_ID,
            connection,
        });
        accessCanRead = false;
        await new Promise((resolve) => setTimeout(resolve, 80));
        expect(connection.close).toHaveBeenCalledTimes(1);
        await expect(hooks.beforeHandleMessage({
            socketId: "socket-periodic-revalidation",
            documentName: DOC_ID,
            connection,
            context: {},
        })).rejects.toThrow(/missing authenticated session/i);
    });
    it("refreshes all sessions for document-wide refresh invalidation without forced disconnect", async () => {
        const config = buildConfig(baseUrl);
        const hooks = createCollabHooks({
            config,
            apiClient: createDjangoApiClient(config),
        });
        await hooks.onAuthenticate({
            token: await signToken(DOC_ID, "1"),
            documentName: DOC_ID,
            socketId: "socket-doc-refresh-1",
        });
        await hooks.onAuthenticate({
            token: await signToken(DOC_ID, "2"),
            documentName: DOC_ID,
            socketId: "socket-doc-refresh-2",
        });
        const connectionOne = { id: "conn-doc-refresh-1", readOnly: false, close: vi.fn() };
        const connectionTwo = { id: "conn-doc-refresh-2", readOnly: false, close: vi.fn() };
        await hooks.connected({
            socketId: "socket-doc-refresh-1",
            documentName: DOC_ID,
            connection: connectionOne,
        });
        await hooks.connected({
            socketId: "socket-doc-refresh-2",
            documentName: DOC_ID,
            connection: connectionTwo,
        });
        accessReadOnly = true;
        accessCanComment = false;
        const request = createJsonRequest("/internal/access/invalidate", "POST", {
            document_id: DOC_ID,
            action: "refresh_document",
        }, { "x-collab-control-token": CONTROL_TOKEN });
        const response = createMockResponse();
        await expect(hooks.onRequest({
            request,
            response,
            instance: { documents: new Map() },
        })).rejects.toBeNull();
        expect(response.statusCode).toBe(200);
        const payload = JSON.parse(response.body);
        expect(payload.action).toBe("refresh_document");
        expect(payload.matched_sessions).toBe(2);
        expect(payload.disconnected_sessions).toBe(0);
        expect(connectionOne.readOnly).toBe(true);
        expect(connectionTwo.readOnly).toBe(false);
        expect(connectionOne.close).not.toHaveBeenCalled();
        expect(connectionTwo.close).not.toHaveBeenCalled();
    });
    it("ignores immutable store-state conflicts without crashing the server hook", async () => {
        const config = buildConfig(baseUrl);
        const hooks = createCollabHooks({
            config,
            apiClient: createDjangoApiClient(config),
        });
        const doc = new Y.Doc();
        const text = doc.getText("content");
        text.insert(0, "immutable");
        forceImmutableStore = true;
        await expect(hooks.onStoreDocument({
            documentName: DOC_ID,
            document: doc,
        })).resolves.toBeUndefined();
        doc.destroy();
    });
});
