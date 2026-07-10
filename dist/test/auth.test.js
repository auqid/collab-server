import { SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import { verifyCollabToken } from "../auth.js";
const SECRET = "test-secret";
const ISSUER = "lawtechai.editor.collab";
async function signToken(payload, options) {
    const algorithm = options?.algorithm || "HS256";
    return new SignJWT(payload)
        .setProtectedHeader({ alg: algorithm })
        .setIssuer(ISSUER)
        .setIssuedAt()
        .setExpirationTime("5m")
        .sign(new TextEncoder().encode(SECRET));
}
describe("verifyCollabToken", () => {
    it("accepts a valid token", async () => {
        const token = await signToken({
            sub: "user-1",
            document_id: "11111111-1111-4111-8111-111111111111",
            read_only: true,
        });
        const claims = await verifyCollabToken(token, SECRET, "HS256", ISSUER);
        expect(claims.sub).toBe("user-1");
        expect(claims.document_id).toBe("11111111-1111-4111-8111-111111111111");
    });
    it("rejects token with invalid document_id", async () => {
        const token = await signToken({
            sub: "user-1",
            document_id: "not-a-uuid",
        });
        await expect(verifyCollabToken(token, SECRET, "HS256", ISSUER)).rejects.toThrow(/document_id/i);
    });
    it("rejects expired token", async () => {
        const token = await new SignJWT({
            sub: "user-1",
            document_id: "11111111-1111-4111-8111-111111111111",
        })
            .setProtectedHeader({ alg: "HS256" })
            .setIssuer(ISSUER)
            .setIssuedAt(Math.floor(Date.now() / 1000) - 120)
            .setExpirationTime(Math.floor(Date.now() / 1000) - 60)
            .sign(new TextEncoder().encode(SECRET));
        await expect(verifyCollabToken(token, SECRET, "HS256", ISSUER)).rejects.toThrow();
    });
    it("accepts configured algorithm other than HS256", async () => {
        const token = await signToken({
            sub: "user-1",
            document_id: "11111111-1111-4111-8111-111111111111",
        }, { algorithm: "HS512" });
        const claims = await verifyCollabToken(token, SECRET, "HS512", ISSUER);
        expect(claims.sub).toBe("user-1");
    });
    it("rejects unsupported verifier algorithm", async () => {
        const token = await signToken({
            sub: "user-1",
            document_id: "11111111-1111-4111-8111-111111111111",
        });
        await expect(verifyCollabToken(token, SECRET, "RS256", ISSUER)).rejects.toThrow(/unsupported/i);
    });
    it("rejects token with unexpected issuer", async () => {
        const token = await signToken({
            sub: "1",
            document_id: "11111111-1111-4111-8111-111111111111",
        });
        await expect(verifyCollabToken(token, SECRET, "HS256", "different.issuer")).rejects.toThrow();
    });
});
