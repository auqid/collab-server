import * as Y from "yjs";
import { timingSafeEqual } from "node:crypto";
import { AccessDeniedError, CheckpointRequestError, ImmutableDocumentError, StaleStateError, } from "./djangoApi.js";
import { verifyCollabToken } from "./auth.js";
import { bootstrapDocFromCanonicalJson, materializeCanonicalJsonFromDoc, sha256Hex, stateVectorSha256, validateYjsUpdate, } from "./yjsCanonical.js";
const COMMENT_INVALIDATION_TYPE = "comments.invalidate";
const LIFECYCLE_INVALIDATION_TYPE = "lifecycle.invalidate";
const CONTROL_CHECKPOINT_PATHS = new Set(["/internal/checkpoint", "/internal/checkpoint/"]);
const CONTROL_ACCESS_INVALIDATE_PATHS = new Set([
    "/internal/access/invalidate",
    "/internal/access/invalidate/",
]);
const MAX_STATELESS_PAYLOAD_BYTES = 8 * 1024;
const MAX_CONTROL_REQUEST_BYTES = 64 * 1024;
const USER_ID_RE = /^[1-9]\d*$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const EVENT_ID_RE = /^[A-Za-z0-9:_-]{1,128}$/;
const LIFECYCLE_STATUS_VALUES = new Set([
    "draft",
    "in_review",
    "approved",
    "sent_for_signature",
    "signed",
    "archived",
]);
const MAX_TRACKED_SESSIONS = 10_000;
const SESSION_PRUNE_BATCH = 500;
const SESSION_STATELESS_WINDOW_MS = 10_000;
const SESSION_STATELESS_MAX_EVENTS = 60;
const MAX_TRACKED_STATELESS_EVENT_IDS = 128;
function tokensMatchConstantTime(expected, provided) {
    const expectedBuffer = Buffer.from(expected, "utf8");
    const providedBuffer = Buffer.from(provided, "utf8");
    if (expectedBuffer.length !== providedBuffer.length) {
        return false;
    }
    return timingSafeEqual(expectedBuffer, providedBuffer);
}
function normalizePermissions(permissions) {
    return {
        read: Boolean(permissions?.read),
        edit: Boolean(permissions?.edit),
        comment: Boolean(permissions?.comment),
    };
}
function parseUserId(raw) {
    const value = String(raw || "").trim();
    if (!USER_ID_RE.test(value)) {
        throw new Error("Token sub is not a valid user id");
    }
    return value;
}
function normalizeIdentifier(raw) {
    const value = String(raw || "").trim();
    return value || null;
}
function resolveSocketIdentifier(socketId, connection) {
    return (normalizeIdentifier(socketId)
        || normalizeIdentifier(connection?.socketId)
        || normalizeIdentifier(connection?.id));
}
function makeSessionKey(socketId, documentName) {
    return `${socketId}::${documentName}`;
}
function setSessionLru(activeSessions, key, session) {
    if (activeSessions.has(key)) {
        activeSessions.delete(key);
    }
    activeSessions.set(key, session);
}
function parseCommentInvalidation(payload, documentName) {
    if (!payload || Buffer.byteLength(payload, "utf8") > MAX_STATELESS_PAYLOAD_BYTES) {
        return null;
    }
    let parsed;
    try {
        parsed = JSON.parse(payload);
    }
    catch {
        return null;
    }
    if (!parsed || parsed.type !== COMMENT_INVALIDATION_TYPE) {
        return null;
    }
    const incomingDocumentId = typeof parsed.documentId === "string" && parsed.documentId.trim()
        ? parsed.documentId.trim()
        : documentName;
    if (incomingDocumentId !== documentName || !UUID_RE.test(incomingDocumentId)) {
        return null;
    }
    const rawThreadId = typeof parsed.threadId === "string" && parsed.threadId.trim() ? parsed.threadId.trim() : null;
    if (rawThreadId && !UUID_RE.test(rawThreadId)) {
        return null;
    }
    const eventId = typeof parsed.eventId === "string" ? parsed.eventId.trim() : "";
    if (!EVENT_ID_RE.test(eventId)) {
        return null;
    }
    const at = Number.isFinite(parsed.at) ? Number(parsed.at) : Date.now();
    return {
        type: COMMENT_INVALIDATION_TYPE,
        documentId: incomingDocumentId,
        threadId: rawThreadId,
        eventId,
        at,
    };
}
function parseLifecycleInvalidation(payload, documentName) {
    if (!payload || Buffer.byteLength(payload, "utf8") > MAX_STATELESS_PAYLOAD_BYTES) {
        return null;
    }
    let parsed;
    try {
        parsed = JSON.parse(payload);
    }
    catch {
        return null;
    }
    if (!parsed || parsed.type !== LIFECYCLE_INVALIDATION_TYPE) {
        return null;
    }
    const incomingDocumentId = typeof parsed.documentId === "string" && parsed.documentId.trim()
        ? parsed.documentId.trim()
        : documentName;
    if (incomingDocumentId !== documentName || !UUID_RE.test(incomingDocumentId)) {
        return null;
    }
    const eventId = typeof parsed.eventId === "string" ? parsed.eventId.trim() : "";
    if (!EVENT_ID_RE.test(eventId)) {
        return null;
    }
    const status = typeof parsed.status === "string" ? parsed.status.trim() : "";
    const normalizedStatus = status && LIFECYCLE_STATUS_VALUES.has(status) ? status : null;
    const revision = Number.isInteger(parsed.revision) && Number(parsed.revision) > 0
        ? Number(parsed.revision)
        : null;
    const at = Number.isFinite(parsed.at) ? Number(parsed.at) : Date.now();
    return {
        type: LIFECYCLE_INVALIDATION_TYPE,
        documentId: incomingDocumentId,
        status: normalizedStatus,
        revision,
        eventId,
        at,
    };
}
function parseStatelessInvalidation(payload, documentName) {
    return (parseCommentInvalidation(payload, documentName)
        || parseLifecycleInvalidation(payload, documentName));
}
function canSendStatelessInvalidation(session, payload) {
    if (payload.type === COMMENT_INVALIDATION_TYPE) {
        return Boolean(session.permissions.read && session.permissions.comment);
    }
    if (payload.type === LIFECYCLE_INVALIDATION_TYPE) {
        return Boolean(session.permissions.read);
    }
    return false;
}
function isSessionStatelessRateLimited(session, nowMs) {
    if (nowMs - session.statelessWindowStartedAt >= SESSION_STATELESS_WINDOW_MS) {
        session.statelessWindowStartedAt = nowMs;
        session.statelessWindowCount = 0;
    }
    session.statelessWindowCount += 1;
    return session.statelessWindowCount > SESSION_STATELESS_MAX_EVENTS;
}
function isDocumentStatelessRateLimited(windows, documentName, nowMs, config) {
    const windowMs = Math.max(1, config.documentStatelessWindowMs);
    const maxEvents = Math.max(1, config.documentStatelessMaxEvents);
    const current = windows.get(documentName);
    if (!current || nowMs - current.startedAt >= windowMs) {
        windows.set(documentName, {
            startedAt: nowMs,
            count: 1,
        });
        return false;
    }
    current.count += 1;
    return current.count > maxEvents;
}
function rememberStatelessEventId(session, eventId) {
    if (session.recentStatelessEventIds.includes(eventId)) {
        return false;
    }
    session.recentStatelessEventIds.push(eventId);
    if (session.recentStatelessEventIds.length > MAX_TRACKED_STATELESS_EVENT_IDS) {
        session.recentStatelessEventIds.shift();
    }
    return true;
}
function parseCheckpointReason(raw) {
    const value = String(raw || "").trim();
    if (value === "interval"
        || value === "manual_save"
        || value === "manual_version"
        || value === "lifecycle_transition") {
        return value;
    }
    return null;
}
function parseAccessInvalidationAction(raw) {
    const value = String(raw || "").trim().toLowerCase();
    if (value === "refresh") {
        return "refresh";
    }
    if (value === "refresh_document") {
        return "refresh_document";
    }
    if (value === "disconnect_document") {
        return "disconnect_document";
    }
    return "disconnect";
}
function makePrincipalSessionKey(documentId, userId) {
    return `${documentId}::${userId}`;
}
function indexSessionByPrincipal(principalSessions, sessionKey, session) {
    const principalKey = makePrincipalSessionKey(session.documentId, session.userId);
    const keys = principalSessions.get(principalKey) || new Set();
    keys.add(sessionKey);
    principalSessions.set(principalKey, keys);
}
function unindexSessionByPrincipal(principalSessions, sessionKey, session) {
    const principalKey = makePrincipalSessionKey(session.documentId, session.userId);
    const keys = principalSessions.get(principalKey);
    if (!keys) {
        return;
    }
    keys.delete(sessionKey);
    if (keys.size === 0) {
        principalSessions.delete(principalKey);
    }
}
function applySessionReadOnly(session, readOnly) {
    session.readOnly = Boolean(readOnly);
    if (session.connection) {
        session.connection.readOnly = Boolean(readOnly);
        if (session.connection.context && typeof session.connection.context === "object") {
            session.connection.context.readOnly = Boolean(readOnly);
            session.connection.context.permissions = session.permissions;
        }
    }
}
async function readJsonBody(request, maxBytes) {
    const chunks = [];
    let totalBytes = 0;
    return await new Promise((resolve, reject) => {
        request.on("data", (chunk) => {
            const normalized = Buffer.from(chunk);
            totalBytes += normalized.length;
            if (totalBytes > maxBytes) {
                reject(new Error("Request body too large."));
                request.destroy();
                return;
            }
            chunks.push(normalized);
        });
        request.on("end", () => {
            try {
                const raw = Buffer.concat(chunks).toString("utf8");
                const parsed = raw ? JSON.parse(raw) : {};
                if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
                    reject(new Error("Invalid JSON body."));
                    return;
                }
                resolve(parsed);
            }
            catch {
                reject(new Error("Invalid JSON body."));
            }
        });
        request.on("error", (error) => reject(error));
    });
}
function closeConnection(connection, reason) {
    try {
        if (connection && typeof connection.close === "function") {
            connection.close({
                code: 4403,
                reason,
            });
        }
    }
    catch {
        // Ignore close failures.
    }
}
export function createCollabHooks({ config, apiClient }) {
    const documentStateVersion = new Map();
    const sessionAccess = new Map();
    const principalSessions = new Map();
    const documentStatelessWindows = new Map();
    function removeSession(sessionKey) {
        const existing = sessionAccess.get(sessionKey) || null;
        if (!existing) {
            return null;
        }
        sessionAccess.delete(sessionKey);
        unindexSessionByPrincipal(principalSessions, sessionKey, existing);
        return existing;
    }
    function setTrackedSession(sessionKey, session) {
        const existing = sessionAccess.get(sessionKey);
        if (existing) {
            unindexSessionByPrincipal(principalSessions, sessionKey, existing);
        }
        setSessionLru(sessionAccess, sessionKey, session);
        indexSessionByPrincipal(principalSessions, sessionKey, session);
    }
    function pruneTrackedSessions() {
        if (sessionAccess.size <= MAX_TRACKED_SESSIONS) {
            return;
        }
        let removed = 0;
        for (const key of sessionAccess.keys()) {
            removeSession(key);
            removed += 1;
            if (removed >= SESSION_PRUNE_BATCH) {
                break;
            }
        }
    }
    // maxAgeMs: how stale a cached access check may be before Django is asked
    // again. 0 forces a fresh check (used by explicit control-plane
    // invalidations so revocations are always immediate).
    async function refreshAccess(sessionKey, maxAgeMs) {
        const currentSession = sessionAccess.get(sessionKey);
        if (!currentSession) {
            throw new Error("Missing authenticated session");
        }
        setSessionLru(sessionAccess, sessionKey, currentSession);
        const now = Date.now();
        if (maxAgeMs > 0 && now - currentSession.lastCheckedAt < maxAgeMs) {
            return currentSession;
        }
        if (currentSession.inFlightCheck) {
            await currentSession.inFlightCheck;
            const latestSession = sessionAccess.get(sessionKey);
            if (!latestSession) {
                throw new Error("Session was removed during access check");
            }
            return latestSession;
        }
        currentSession.inFlightCheck = (async () => {
            const access = await apiClient.fetchAccess(currentSession.documentId, currentSession.userId);
            const permissions = normalizePermissions(access.permissions || {});
            if (!permissions.read) {
                throw new AccessDeniedError(403, "User no longer has access to document");
            }
            currentSession.permissions = permissions;
            applySessionReadOnly(currentSession, Boolean(access.readOnly) || !permissions.edit);
            currentSession.lastCheckedAt = Date.now();
        })();
        try {
            await currentSession.inFlightCheck;
        }
        finally {
            currentSession.inFlightCheck = null;
        }
        return currentSession;
    }
    async function loadStateOrBootstrap(documentName) {
        const loaded = await apiClient.loadState(documentName);
        if (loaded.state.byteLength > 0) {
            validateYjsUpdate(loaded.state);
            return loaded;
        }
        const canonical = await apiClient.loadCanonicalSource(documentName);
        const seedDoc = bootstrapDocFromCanonicalJson(canonical.contentJson, "content");
        const seedState = Y.encodeStateAsUpdate(seedDoc);
        seedDoc.destroy();
        validateYjsUpdate(seedState);
        try {
            const stored = await apiClient.storeState(documentName, seedState, {
                baseUpdatedAt: loaded.updatedAt,
            });
            return {
                state: seedState,
                updatedAt: stored.updatedAt,
            };
        }
        catch (error) {
            if (!(error instanceof StaleStateError)) {
                throw error;
            }
            const reloaded = await apiClient.loadState(documentName);
            if (reloaded.state.byteLength > 0) {
                validateYjsUpdate(reloaded.state);
            }
            return reloaded;
        }
    }
    async function storeStateWithRetry(documentName, update, baseUpdatedAt) {
        let mergedState = update;
        let base = baseUpdatedAt;
        validateYjsUpdate(mergedState);
        for (let attempt = 0; attempt < 3; attempt += 1) {
            try {
                const result = await apiClient.storeState(documentName, mergedState, {
                    baseUpdatedAt: base,
                });
                return {
                    mergedState,
                    updatedAt: result.updatedAt,
                    stateSha256: result.stateSha256,
                };
            }
            catch (error) {
                if (!(error instanceof StaleStateError) || attempt === 2) {
                    throw error;
                }
                const latest = await apiClient.loadState(documentName);
                if (latest.state.byteLength > 0) {
                    validateYjsUpdate(latest.state);
                    mergedState = Y.mergeUpdates([latest.state, mergedState]);
                    validateYjsUpdate(mergedState);
                }
                base = latest.updatedAt;
            }
        }
        throw new Error("Failed to store state after retries.");
    }
    async function persistDocumentState(documentName, document) {
        const currentState = Y.encodeStateAsUpdate(document);
        validateYjsUpdate(currentState);
        const base = documentStateVersion.get(documentName) ?? null;
        const stored = await storeStateWithRetry(documentName, currentState, base);
        documentStateVersion.set(documentName, stored.updatedAt);
        return {
            updatedAt: stored.updatedAt,
            stateSha256: stored.stateSha256,
        };
    }
    async function materializeAuthoritativeCheckpoint(documentName, expectedRevision, reason, actorUserId, instance) {
        const liveDocument = instance?.documents?.get(documentName);
        let ephemeralDoc = null;
        try {
            let docForMaterialization;
            let stateUpdatedAt = null;
            let stateSha = "";
            if (liveDocument) {
                docForMaterialization = liveDocument;
                const persisted = await persistDocumentState(documentName, liveDocument);
                stateUpdatedAt = persisted.updatedAt;
                stateSha = persisted.stateSha256;
            }
            else {
                const loaded = await loadStateOrBootstrap(documentName);
                stateUpdatedAt = loaded.updatedAt;
                stateSha = sha256Hex(loaded.state);
                ephemeralDoc = new Y.Doc();
                if (loaded.state.byteLength > 0) {
                    validateYjsUpdate(loaded.state);
                    Y.applyUpdate(ephemeralDoc, loaded.state);
                }
                docForMaterialization = ephemeralDoc;
            }
            if (!stateUpdatedAt) {
                throw new Error("Checkpoint state timestamp is unavailable.");
            }
            const canonicalJson = materializeCanonicalJsonFromDoc(docForMaterialization, "content");
            const vectorSha = stateVectorSha256(docForMaterialization);
            const checkpointResult = await apiClient.checkpoint(documentName, {
                expectedRevision,
                reason,
                contentJson: canonicalJson,
                actorUserId,
                stateSha256: stateSha,
                stateUpdatedAt,
                stateVectorSha256: vectorSha,
            });
            return checkpointResult;
        }
        finally {
            if (ephemeralDoc) {
                ephemeralDoc.destroy();
            }
        }
    }
    async function invalidateAccessSessions(documentId, userId, action) {
        const principalKey = makePrincipalSessionKey(documentId, userId);
        const targetedSessionKeys = Array.from(principalSessions.get(principalKey) || []);
        let disconnected = 0;
        let downgraded = 0;
        for (const sessionKey of targetedSessionKeys) {
            const session = sessionAccess.get(sessionKey);
            if (!session) {
                continue;
            }
            if (action === "disconnect") {
                session.permissions = {
                    read: false,
                    edit: false,
                    comment: false,
                };
                applySessionReadOnly(session, true);
                if (session.connection) {
                    closeConnection(session.connection, "Access revoked");
                }
                removeSession(sessionKey);
                disconnected += 1;
                continue;
            }
            try {
                const priorPermissions = { ...session.permissions };
                const priorReadOnly = Boolean(session.readOnly);
                const refreshedSession = await refreshAccess(sessionKey, 0);
                const changedReadOnly = priorReadOnly !== Boolean(refreshedSession.readOnly);
                const changedEdit = Boolean(priorPermissions.edit) !== Boolean(refreshedSession.permissions.edit);
                const changedComment = Boolean(priorPermissions.comment) !== Boolean(refreshedSession.permissions.comment);
                if (changedReadOnly || changedEdit || changedComment) {
                    downgraded += 1;
                    const removedSession = removeSession(sessionKey);
                    if (removedSession?.connection) {
                        closeConnection(removedSession.connection, "Access updated");
                    }
                    disconnected += 1;
                }
            }
            catch {
                const removedSession = removeSession(sessionKey);
                if (removedSession?.connection) {
                    closeConnection(removedSession.connection, "Access revoked");
                }
                disconnected += 1;
            }
        }
        return {
            matched: targetedSessionKeys.length,
            disconnected,
            downgraded,
        };
    }
    async function invalidateDocumentSessions(documentId) {
        const targetedSessionKeys = [];
        for (const [sessionKey, session] of sessionAccess.entries()) {
            if (session.documentId === documentId) {
                targetedSessionKeys.push(sessionKey);
            }
        }
        let disconnected = 0;
        for (const sessionKey of targetedSessionKeys) {
            const session = removeSession(sessionKey);
            if (!session) {
                continue;
            }
            session.permissions = {
                read: false,
                edit: false,
                comment: false,
            };
            applySessionReadOnly(session, true);
            if (session.connection) {
                closeConnection(session.connection, "Document access changed");
            }
            disconnected += 1;
        }
        return {
            matched: targetedSessionKeys.length,
            disconnected,
            downgraded: 0,
        };
    }
    async function refreshDocumentSessions(documentId) {
        const targetedSessionKeys = [];
        for (const [sessionKey, session] of sessionAccess.entries()) {
            if (session.documentId === documentId) {
                targetedSessionKeys.push(sessionKey);
            }
        }
        let disconnected = 0;
        let downgraded = 0;
        for (const sessionKey of targetedSessionKeys) {
            const session = sessionAccess.get(sessionKey);
            if (!session) {
                continue;
            }
            const priorReadOnly = Boolean(session.readOnly);
            const priorPermissions = { ...session.permissions };
            try {
                const refreshed = await refreshAccess(sessionKey, 0);
                const changedReadOnly = priorReadOnly !== Boolean(refreshed.readOnly);
                const changedEdit = Boolean(priorPermissions.edit) !== Boolean(refreshed.permissions.edit);
                const changedComment = Boolean(priorPermissions.comment) !== Boolean(refreshed.permissions.comment);
                if (changedReadOnly || changedEdit || changedComment) {
                    downgraded += 1;
                }
            }
            catch {
                const removed = removeSession(sessionKey);
                if (removed?.connection) {
                    closeConnection(removed.connection, "Access revoked");
                }
                disconnected += 1;
            }
        }
        return {
            matched: targetedSessionKeys.length,
            disconnected,
            downgraded,
        };
    }
    async function runPeriodicAccessRevalidation() {
        if (config.accessCheckIntervalMs <= 0) {
            return;
        }
        const keys = Array.from(sessionAccess.keys());
        for (const sessionKey of keys) {
            try {
                await refreshAccess(sessionKey, config.accessCheckIntervalMs);
            }
            catch {
                const removed = removeSession(sessionKey);
                if (removed?.connection) {
                    closeConnection(removed.connection, "Access revoked");
                }
            }
        }
    }
    if (config.accessCheckIntervalMs > 0) {
        const periodicTimer = setInterval(() => {
            void runPeriodicAccessRevalidation();
        }, config.accessCheckIntervalMs);
        periodicTimer.unref?.();
    }
    return {
        async onAuthenticate({ token, documentName, socketId }) {
            const claims = await verifyCollabToken(token, config.jwtSecret, config.jwtAlgorithm, config.jwtIssuer);
            if (claims.document_id !== documentName) {
                throw new Error("Token does not match requested document");
            }
            const socketIdentifier = resolveSocketIdentifier(socketId);
            if (!socketIdentifier) {
                throw new Error("Missing socket identifier");
            }
            const parsedUserId = parseUserId(claims.sub);
            const access = await apiClient.fetchAccess(claims.document_id, parsedUserId);
            const permissions = normalizePermissions(access.permissions || {});
            if (!permissions.read) {
                throw new Error("User no longer has access to document");
            }
            const now = Date.now();
            const sessionKey = makeSessionKey(socketIdentifier, String(documentName));
            setTrackedSession(sessionKey, {
                documentId: claims.document_id,
                userId: parsedUserId,
                readOnly: Boolean(access.readOnly) || !permissions.edit,
                permissions,
                connection: null,
                lastCheckedAt: now,
                inFlightCheck: null,
                statelessWindowStartedAt: now,
                statelessWindowCount: 0,
                recentStatelessEventIds: [],
            });
            pruneTrackedSessions();
            return {
                userId: parsedUserId,
                readOnly: Boolean(access.readOnly) || !permissions.edit,
                permissions,
                documentId: claims.document_id,
            };
        },
        async connected({ socketId, documentName, connection }) {
            const socketIdentifier = resolveSocketIdentifier(socketId, connection);
            if (!socketIdentifier) {
                return;
            }
            const sessionKey = makeSessionKey(socketIdentifier, String(documentName));
            const session = sessionAccess.get(sessionKey);
            if (!session) {
                return;
            }
            session.connection = connection || null;
            applySessionReadOnly(session, session.readOnly);
        },
        async onLoadDocument({ documentName, document }) {
            const loaded = await loadStateOrBootstrap(documentName);
            documentStateVersion.set(documentName, loaded.updatedAt);
            if (loaded.state.byteLength > 0) {
                validateYjsUpdate(loaded.state);
                Y.applyUpdate(document, loaded.state);
            }
            return document;
        },
        async onStoreDocument({ documentName, document }) {
            try {
                await persistDocumentState(documentName, document);
            }
            catch (error) {
                if (error instanceof ImmutableDocumentError) {
                    return;
                }
                throw error;
            }
        },
        async beforeHandleMessage({ socketId, documentName, connection, context }) {
            const socketIdentifier = resolveSocketIdentifier(socketId, connection);
            if (!socketIdentifier) {
                throw new Error("Missing socket identifier");
            }
            const sessionKey = makeSessionKey(socketIdentifier, String(documentName));
            if (!sessionAccess.has(sessionKey)) {
                throw new Error("Missing authenticated session");
            }
            try {
                const session = await refreshAccess(sessionKey, config.messageAccessCheckIntervalMs);
                connection.readOnly = Boolean(session.readOnly);
                if (context && typeof context === "object") {
                    context.readOnly = Boolean(session.readOnly);
                    context.permissions = session.permissions;
                }
            }
            catch (error) {
                removeSession(sessionKey);
                closeConnection(connection, "Access revoked");
                throw error;
            }
        },
        async onStateless({ documentName, document, connection, payload, socketId }) {
            const socketIdentifier = resolveSocketIdentifier(socketId, connection);
            if (!socketIdentifier) {
                return;
            }
            const sessionKey = makeSessionKey(socketIdentifier, String(documentName));
            if (!sessionAccess.has(sessionKey)) {
                return;
            }
            let session;
            try {
                session = await refreshAccess(sessionKey, config.messageAccessCheckIntervalMs);
            }
            catch {
                removeSession(sessionKey);
                closeConnection(connection, "Access revoked");
                return;
            }
            const parsedPayload = parseStatelessInvalidation(payload, String(documentName));
            if (!parsedPayload) {
                return;
            }
            if (!canSendStatelessInvalidation(session, parsedPayload)) {
                return;
            }
            if (!rememberStatelessEventId(session, parsedPayload.eventId)) {
                return;
            }
            const now = Date.now();
            if (isSessionStatelessRateLimited(session, now)) {
                return;
            }
            if (isDocumentStatelessRateLimited(documentStatelessWindows, String(documentName), now, config)) {
                return;
            }
            const broadcastPayload = JSON.stringify(parsedPayload);
            try {
                document.broadcastStateless(broadcastPayload, (candidateConnection) => candidateConnection !== connection);
            }
            catch {
                return;
            }
        },
        async onRequest({ request, response, instance }) {
            const rawUrl = typeof request.url === "string" ? request.url : "";
            const path = rawUrl.split("?")[0];
            if (path === "/healthz" || path === "/healthz/") {
                response.writeHead(200, { "Content-Type": "application/json" });
                response.end(JSON.stringify({ status: "ok" }));
                throw null;
            }
            const isCheckpointPath = CONTROL_CHECKPOINT_PATHS.has(path);
            const isAccessInvalidatePath = CONTROL_ACCESS_INVALIDATE_PATHS.has(path);
            if (!isCheckpointPath && !isAccessInvalidatePath) {
                return;
            }
            if (request.method !== "POST") {
                response.writeHead(405, { "Content-Type": "application/json" });
                response.end(JSON.stringify({ error: "Method not allowed." }));
                throw null;
            }
            const providedControlToken = String(request.headers["x-collab-control-token"] || "").trim();
            if (!providedControlToken
                || !tokensMatchConstantTime(config.collabControlToken, providedControlToken)) {
                response.writeHead(403, { "Content-Type": "application/json" });
                response.end(JSON.stringify({ error: "Forbidden" }));
                throw null;
            }
            try {
                const body = await readJsonBody(request, MAX_CONTROL_REQUEST_BYTES);
                const documentId = typeof body.document_id === "string" ? body.document_id.trim() : "";
                if (!UUID_RE.test(documentId)) {
                    response.writeHead(400, { "Content-Type": "application/json" });
                    response.end(JSON.stringify({ error: "document_id must be a valid UUID." }));
                    throw null;
                }
                if (isAccessInvalidatePath) {
                    const action = parseAccessInvalidationAction(body.action);
                    if (action === "disconnect_document") {
                        const invalidationResult = await invalidateDocumentSessions(documentId);
                        response.writeHead(200, { "Content-Type": "application/json" });
                        response.end(JSON.stringify({
                            success: true,
                            document_id: documentId,
                            action,
                            matched_sessions: invalidationResult.matched,
                            disconnected_sessions: invalidationResult.disconnected,
                            downgraded_sessions: invalidationResult.downgraded,
                        }));
                        throw null;
                    }
                    if (action === "refresh_document") {
                        const invalidationResult = await refreshDocumentSessions(documentId);
                        response.writeHead(200, { "Content-Type": "application/json" });
                        response.end(JSON.stringify({
                            success: true,
                            document_id: documentId,
                            action,
                            matched_sessions: invalidationResult.matched,
                            disconnected_sessions: invalidationResult.disconnected,
                            downgraded_sessions: invalidationResult.downgraded,
                        }));
                        throw null;
                    }
                    let userId = "";
                    try {
                        userId = parseUserId(body.user_id);
                    }
                    catch {
                        response.writeHead(400, { "Content-Type": "application/json" });
                        response.end(JSON.stringify({ error: "user_id must be a positive integer." }));
                        throw null;
                    }
                    const invalidationResult = await invalidateAccessSessions(documentId, userId, action);
                    response.writeHead(200, { "Content-Type": "application/json" });
                    response.end(JSON.stringify({
                        success: true,
                        document_id: documentId,
                        user_id: userId,
                        action,
                        matched_sessions: invalidationResult.matched,
                        disconnected_sessions: invalidationResult.disconnected,
                        downgraded_sessions: invalidationResult.downgraded,
                    }));
                    throw null;
                }
                const expectedRevision = Number.parseInt(String(body.expected_revision || ""), 10);
                if (!Number.isFinite(expectedRevision) || expectedRevision < 1) {
                    response.writeHead(400, { "Content-Type": "application/json" });
                    response.end(JSON.stringify({ error: "expected_revision must be a positive integer." }));
                    throw null;
                }
                const reason = parseCheckpointReason(body.reason);
                if (!reason) {
                    response.writeHead(400, { "Content-Type": "application/json" });
                    response.end(JSON.stringify({ error: "Unsupported checkpoint reason." }));
                    throw null;
                }
                const actorUserId = Number.parseInt(String(body.actor_user_id || ""), 10);
                if (!Number.isFinite(actorUserId) || actorUserId < 1) {
                    response.writeHead(400, { "Content-Type": "application/json" });
                    response.end(JSON.stringify({ error: "actor_user_id must be a positive integer." }));
                    throw null;
                }
                const checkpointResult = await materializeAuthoritativeCheckpoint(documentId, expectedRevision, reason, actorUserId, instance);
                response.writeHead(200, { "Content-Type": "application/json" });
                response.end(JSON.stringify({
                    success: true,
                    revision: checkpointResult.revision,
                    checkpointed_at: checkpointResult.checkpointedAt,
                }));
                throw null;
            }
            catch (error) {
                if (error === null) {
                    throw null;
                }
                if (error instanceof CheckpointRequestError) {
                    const payload = {
                        success: false,
                        error: error.message,
                    };
                    if (error.currentRevision !== null) {
                        payload.current_revision = error.currentRevision;
                    }
                    if (error.statusValue !== null) {
                        payload.status = error.statusValue;
                    }
                    response.writeHead(error.responseStatus, { "Content-Type": "application/json" });
                    response.end(JSON.stringify(payload));
                    throw null;
                }
                if (error instanceof Error && error.message === "Invalid JSON body.") {
                    response.writeHead(400, { "Content-Type": "application/json" });
                    response.end(JSON.stringify({
                        success: false,
                        error: error.message,
                    }));
                    throw null;
                }
                if (error instanceof Error && error.message === "Request body too large.") {
                    response.writeHead(413, { "Content-Type": "application/json" });
                    response.end(JSON.stringify({
                        success: false,
                        error: error.message,
                    }));
                    throw null;
                }
                const message = error instanceof Error && error.message
                    ? error.message
                    : isAccessInvalidatePath
                        ? "Access invalidation request failed."
                        : "Checkpoint request failed.";
                response.writeHead(503, { "Content-Type": "application/json" });
                response.end(JSON.stringify({
                    success: false,
                    error: message,
                }));
                throw null;
            }
        },
        async onDisconnect({ socketId, documentName }) {
            const socketIdentifier = resolveSocketIdentifier(socketId);
            if (!socketIdentifier) {
                return;
            }
            if (documentName) {
                removeSession(makeSessionKey(socketIdentifier, String(documentName)));
            }
            const keyPrefix = `${socketIdentifier}::`;
            for (const key of Array.from(sessionAccess.keys())) {
                if (key.startsWith(keyPrefix)) {
                    removeSession(key);
                }
            }
        },
        async afterUnloadDocument({ documentName }) {
            documentStateVersion.delete(documentName);
            documentStatelessWindows.delete(String(documentName));
            for (const key of Array.from(sessionAccess.keys())) {
                if (key.endsWith(`::${documentName}`)) {
                    removeSession(key);
                }
            }
        },
    };
}
