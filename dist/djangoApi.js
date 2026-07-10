import { createHash } from "node:crypto";
const DEFAULT_HTTP_TIMEOUT_MS = 10_000;
export class StaleStateError extends Error {
    currentUpdatedAt;
    constructor(currentUpdatedAt) {
        super("State version conflict");
        this.name = "StaleStateError";
        this.currentUpdatedAt = currentUpdatedAt;
    }
}
export class ImmutableDocumentError extends Error {
    statusValue;
    responseStatus;
    constructor(message, statusValue = null, responseStatus = 409) {
        super(message || "Document cannot be modified");
        this.name = "ImmutableDocumentError";
        this.statusValue = statusValue;
        this.responseStatus = responseStatus;
    }
}
export class AccessEndpointUnavailableError extends Error {
    responseStatus;
    constructor(responseStatus) {
        super(`Access endpoint unavailable (${responseStatus})`);
        this.name = "AccessEndpointUnavailableError";
        this.responseStatus = responseStatus;
    }
}
export class AccessDeniedError extends Error {
    responseStatus;
    constructor(responseStatus, message) {
        super(message || `Access denied (${responseStatus})`);
        this.name = "AccessDeniedError";
        this.responseStatus = responseStatus;
    }
}
export class CheckpointRequestError extends Error {
    responseStatus;
    currentRevision;
    statusValue;
    constructor(responseStatus, message, currentRevision = null, statusValue = null) {
        super(message || `Checkpoint request failed (${responseStatus})`);
        this.name = "CheckpointRequestError";
        this.responseStatus = responseStatus;
        this.currentRevision = currentRevision;
        this.statusValue = statusValue;
    }
}
function buildUrl(baseUrl, documentId, suffix) {
    const safeId = encodeURIComponent(documentId);
    return `${baseUrl}/editor/internal/collab/documents/${safeId}/${suffix}/`;
}
function buildAccessUrl(baseUrl, documentId, userId) {
    const safeDocumentId = encodeURIComponent(documentId);
    const safeUserId = encodeURIComponent(userId);
    return `${baseUrl}/editor/internal/collab/documents/${safeDocumentId}/users/${safeUserId}/access/`;
}
function internalHeaders(config) {
    return {
        "X-Collab-Service-Token": config.djangoServiceToken,
        // Mark internal service-to-service requests as secure so Django
        // (SECURE_SSL_REDIRECT + SECURE_PROXY_SSL_HEADER) doesn't redirect.
        "X-Forwarded-Proto": "https",
    };
}
function sha256Hex(value) {
    return createHash("sha256").update(Buffer.from(value)).digest("hex");
}
async function parseJsonBody(response) {
    try {
        const payload = (await response.json());
        if (!payload || typeof payload !== "object") {
            return null;
        }
        return payload;
    }
    catch {
        return null;
    }
}
async function fetchWithTimeout(url, options) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), DEFAULT_HTTP_TIMEOUT_MS);
    try {
        return await fetch(url, {
            ...options,
            signal: controller.signal,
        });
    }
    finally {
        clearTimeout(timeout);
    }
}
export function createDjangoApiClient(config) {
    return {
        async loadState(documentId) {
            const response = await fetchWithTimeout(buildUrl(config.djangoBaseUrl, documentId, "state"), {
                method: "GET",
                headers: internalHeaders(config),
            });
            if (!response.ok) {
                throw new Error(`Failed loading state (${response.status})`);
            }
            const buffer = await response.arrayBuffer();
            return {
                state: new Uint8Array(buffer),
                updatedAt: response.headers.get("X-Editor-Yjs-Updated-At"),
            };
        },
        async loadCanonicalSource(documentId) {
            const response = await fetchWithTimeout(buildUrl(config.djangoBaseUrl, documentId, "canonical"), {
                method: "GET",
                headers: internalHeaders(config),
            });
            if (!response.ok) {
                throw new Error(`Failed loading canonical source (${response.status})`);
            }
            const payload = (await response.json());
            if (!payload || typeof payload !== "object" || typeof payload.revision !== "number") {
                throw new Error("Invalid canonical source response");
            }
            if (!payload.content_json || typeof payload.content_json !== "object") {
                throw new Error("Missing canonical content_json source");
            }
            return {
                contentJson: payload.content_json,
                revision: payload.revision,
            };
        },
        async storeState(documentId, state, options) {
            const stateSha256 = sha256Hex(state);
            const headers = {
                ...internalHeaders(config),
                "Content-Type": "application/octet-stream",
                "X-Editor-Yjs-State-Sha256": stateSha256,
            };
            if (options?.baseUpdatedAt) {
                headers["X-Editor-Yjs-Base-Updated-At"] = options.baseUpdatedAt;
            }
            const response = await fetchWithTimeout(buildUrl(config.djangoBaseUrl, documentId, "state"), {
                method: "PUT",
                headers,
                body: Buffer.from(state),
            });
            if (response.status === 409) {
                const payload = await parseJsonBody(response);
                if (payload && Object.prototype.hasOwnProperty.call(payload, "current_updated_at")) {
                    const currentUpdatedAt = typeof payload.current_updated_at === "string" ? payload.current_updated_at : null;
                    throw new StaleStateError(currentUpdatedAt);
                }
                const statusValue = payload && typeof payload.status === "string" ? payload.status : null;
                const errorMessage = payload && typeof payload.error === "string" && payload.error.trim()
                    ? payload.error
                    : "Document cannot be modified";
                throw new ImmutableDocumentError(errorMessage, statusValue, response.status);
            }
            if (!response.ok) {
                const payload = await parseJsonBody(response);
                const errorMessage = payload && typeof payload.error === "string" && payload.error.trim()
                    ? payload.error
                    : `Failed storing state (${response.status})`;
                throw new Error(errorMessage);
            }
            try {
                const payload = (await response.json());
                if (typeof payload.updated_at === "string") {
                    return {
                        updatedAt: payload.updated_at,
                        stateSha256,
                    };
                }
            }
            catch {
                // Fall through to response header.
            }
            return {
                updatedAt: response.headers.get("X-Editor-Yjs-Updated-At"),
                stateSha256,
            };
        },
        async checkpoint(documentId, payload) {
            const response = await fetchWithTimeout(buildUrl(config.djangoBaseUrl, documentId, "checkpoint"), {
                method: "POST",
                headers: {
                    ...internalHeaders(config),
                    "Content-Type": "application/json",
                },
                body: JSON.stringify({
                    expected_revision: payload.expectedRevision,
                    reason: payload.reason,
                    content_json: payload.contentJson,
                    actor_user_id: payload.actorUserId,
                    state_sha256: payload.stateSha256,
                    state_updated_at: payload.stateUpdatedAt,
                    state_vector_sha256: payload.stateVectorSha256,
                }),
            });
            if (!response.ok) {
                const responsePayload = await parseJsonBody(response);
                const errorMessage = responsePayload && typeof responsePayload.error === "string" && responsePayload.error.trim()
                    ? responsePayload.error
                    : `Failed checkpoint (${response.status})`;
                throw new CheckpointRequestError(response.status, errorMessage, responsePayload && typeof responsePayload.current_revision === "number"
                    ? responsePayload.current_revision
                    : null, responsePayload && typeof responsePayload.status === "string"
                    ? responsePayload.status
                    : null);
            }
            const responsePayload = (await response.json());
            if (typeof responsePayload.revision !== "number"
                || typeof responsePayload.checkpointed_at !== "string") {
                throw new Error("Invalid checkpoint response payload");
            }
            return {
                revision: responsePayload.revision,
                checkpointedAt: responsePayload.checkpointed_at,
            };
        },
        async fetchAccess(documentId, userId) {
            const response = await fetchWithTimeout(buildAccessUrl(config.djangoBaseUrl, documentId, userId), {
                method: "GET",
                headers: internalHeaders(config),
            });
            const contentType = response.headers.get("content-type") || "";
            if (response.status === 405) {
                throw new AccessEndpointUnavailableError(response.status);
            }
            if (response.status === 404 && !contentType.toLowerCase().includes("application/json")) {
                throw new AccessEndpointUnavailableError(response.status);
            }
            if (response.status === 403 || response.status === 404) {
                const payload = await parseJsonBody(response);
                const errorMessage = payload && typeof payload.error === "string" && payload.error.trim()
                    ? payload.error
                    : `Access denied (${response.status})`;
                throw new AccessDeniedError(response.status, errorMessage);
            }
            if (response.status === 409) {
                const payload = await parseJsonBody(response);
                const statusValue = payload && typeof payload.status === "string" ? payload.status : null;
                const errorMessage = payload && typeof payload.error === "string" && payload.error.trim()
                    ? payload.error
                    : "Document cannot be modified";
                throw new ImmutableDocumentError(errorMessage, statusValue, response.status);
            }
            if (!response.ok) {
                throw new Error(`Failed access check (${response.status})`);
            }
            const payload = (await response.json());
            return {
                readOnly: Boolean(payload.read_only),
                status: typeof payload.status === "string" ? payload.status : "",
                permissions: {
                    read: Boolean(payload.permissions?.read),
                    edit: Boolean(payload.permissions?.edit),
                    comment: Boolean(payload.permissions?.comment),
                },
            };
        },
    };
}
