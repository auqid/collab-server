import { jwtVerify } from "jose";

export type CollabTokenClaims = {
  sub: string;
  document_id: string;
  workspace_id?: string;
  user_email?: string;
  read_only?: boolean;
  permissions?: {
    read?: boolean;
    edit?: boolean;
    comment?: boolean;
  };
  iat?: number;
  exp?: number;
  iss?: string;
};

export type CollabJwtAlgorithm = "HS256" | "HS384" | "HS512";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SUPPORTED_ALGORITHMS: ReadonlySet<string> = new Set(["HS256", "HS384", "HS512"]);

function normalizeAlgorithm(algorithm: string | undefined): CollabJwtAlgorithm {
  const normalized = (algorithm || "HS256").trim().toUpperCase();
  if (!SUPPORTED_ALGORITHMS.has(normalized)) {
    throw new Error(`Unsupported JWT algorithm '${normalized}'`);
  }
  return normalized as CollabJwtAlgorithm;
}

export async function verifyCollabToken(
  token: string,
  secret: string,
  algorithm: string = "HS256",
  issuer: string = "lawtechai.editor.collab",
): Promise<CollabTokenClaims> {
  if (!token || typeof token !== "string") {
    throw new Error("Missing token");
  }
  if (!secret) {
    throw new Error("Missing JWT secret");
  }
  if (!issuer || typeof issuer !== "string") {
    throw new Error("Missing JWT issuer");
  }

  const key = new TextEncoder().encode(secret);
  const normalizedAlgorithm = normalizeAlgorithm(algorithm);
  const { payload } = await jwtVerify(token, key, {
    algorithms: [normalizedAlgorithm],
    issuer: issuer.trim(),
  });

  const claims = payload as CollabTokenClaims;
  if (!claims.sub) {
    throw new Error("Token missing sub");
  }
  if (!claims.document_id || !UUID_RE.test(claims.document_id)) {
    throw new Error("Token missing valid document_id");
  }

  return claims;
}
