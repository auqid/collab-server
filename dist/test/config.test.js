import { describe, expect, it } from "vitest";
import { loadConfig } from "../config.js";
describe("collab config loader", () => {
    it("enforces non-zero periodic access revalidation interval", () => {
        const config = loadConfig({
            EDITOR_COLLAB_JWT_SECRET: "secret",
            EDITOR_COLLAB_JWT_ALGORITHM: "HS256",
            EDITOR_COLLAB_JWT_ISSUER: "lawtechai.editor.collab",
            EDITOR_COLLAB_INTERNAL_SERVICE_TOKEN: "service-token",
            COLLAB_CONTROL_TOKEN: "control-token",
            COLLAB_ACCESS_CHECK_INTERVAL_MS: "0",
            COLLAB_ACCESS_CHECK_FAILURE_GRACE_MS: "0",
        });
        expect(config.accessCheckIntervalMs).toBe(30_000);
        expect(config.accessCheckFailureGraceMs).toBe(0);
    });
    it("rejects clustered startup without redis coordination", () => {
        expect(() => loadConfig({
            EDITOR_COLLAB_JWT_SECRET: "secret",
            EDITOR_COLLAB_JWT_ALGORITHM: "HS256",
            EDITOR_COLLAB_JWT_ISSUER: "lawtechai.editor.collab",
            EDITOR_COLLAB_INTERNAL_SERVICE_TOKEN: "service-token",
            COLLAB_CONTROL_TOKEN: "control-token",
            COLLAB_INSTANCE_COUNT: "2",
            COLLAB_REDIS_ENABLED: "false",
        })).toThrow(/COLLAB_INSTANCE_COUNT>1 requires COLLAB_REDIS_ENABLED=true/i);
    });
    it("rejects clustered production startup even when redis is enabled", () => {
        expect(() => loadConfig({
            NODE_ENV: "production",
            EDITOR_COLLAB_JWT_SECRET: "secret",
            EDITOR_COLLAB_JWT_ALGORITHM: "HS256",
            EDITOR_COLLAB_JWT_ISSUER: "lawtechai.editor.collab",
            EDITOR_COLLAB_INTERNAL_SERVICE_TOKEN: "service-token",
            COLLAB_CONTROL_TOKEN: "control-token",
            COLLAB_INSTANCE_COUNT: "2",
            COLLAB_REDIS_ENABLED: "true",
            COLLAB_REDIS_HOST: "127.0.0.1",
        })).toThrow(/clustered deployment is disabled/i);
    });
    it("requires control token", () => {
        expect(() => loadConfig({
            EDITOR_COLLAB_JWT_SECRET: "secret",
            EDITOR_COLLAB_JWT_ALGORITHM: "HS256",
            EDITOR_COLLAB_JWT_ISSUER: "lawtechai.editor.collab",
            EDITOR_COLLAB_INTERNAL_SERVICE_TOKEN: "service-token",
        })).toThrow(/COLLAB_CONTROL_TOKEN/i);
    });
});
