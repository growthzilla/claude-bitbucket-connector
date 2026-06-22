import * as jose from "jose";
import type { Env } from "../config.js";
import { refreshBitbucketToken } from "./bitbucket.js";
import type { BitbucketTokens } from "./bitbucket.js";

const JWT_ALG = "HS256";
const ACCESS_TOKEN_TTL = "1h";
const REFRESH_TOKEN_TTL = "24h";
const PENDING_TTL_S = 300; // 5 minutes

function getSecret(env: Env): Uint8Array {
  return new TextEncoder().encode(env.JWT_SECRET);
}

// --- Pending Bitbucket authorization (before BB callback) ---

interface PendingBitbucketAuth {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  state?: string;
}

export async function storePendingAuth(
  nonce: string,
  data: PendingBitbucketAuth,
  env: Env,
): Promise<void> {
  await env.KV.put(`pending_auth:${nonce}`, JSON.stringify(data), {
    expirationTtl: PENDING_TTL_S,
  });
}

export async function consumePendingAuth(
  nonce: string,
  env: Env,
): Promise<PendingBitbucketAuth | null> {
  const key = `pending_auth:${nonce}`;
  const raw = await env.KV.get(key);
  if (!raw) return null;
  await env.KV.delete(key);
  return JSON.parse(raw) as PendingBitbucketAuth;
}

// --- Authorization codes (after BB callback, before /token) ---

interface PendingCodeExchange {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  bitbucketTokens: BitbucketTokens;
}

export async function storeAuthorizationCode(
  code: string,
  data: PendingCodeExchange,
  env: Env,
): Promise<void> {
  await env.KV.put(`auth_code:${code}`, JSON.stringify(data), {
    expirationTtl: PENDING_TTL_S,
  });
}

export async function getPendingCodeChallenge(
  code: string,
  env: Env,
): Promise<string | null> {
  const raw = await env.KV.get(`auth_code:${code}`);
  if (!raw) return null;
  return (JSON.parse(raw) as PendingCodeExchange).codeChallenge;
}

export async function consumeAuthorizationCode(
  code: string,
  env: Env,
): Promise<PendingCodeExchange | null> {
  const key = `auth_code:${code}`;
  const raw = await env.KV.get(key);
  if (!raw) return null;
  await env.KV.delete(key);
  return JSON.parse(raw) as PendingCodeExchange;
}

// --- Sessions (Bitbucket tokens keyed by session ID) ---

interface BitbucketSession {
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
}

export async function createSession(
  bbTokens: BitbucketTokens,
  env: Env,
): Promise<string> {
  const sessionId = crypto.randomUUID();
  const session: BitbucketSession = {
    accessToken: bbTokens.access_token,
    refreshToken: bbTokens.refresh_token,
    expiresAt: Date.now() + bbTokens.expires_in * 1000,
  };
  await env.KV.put(`session:${sessionId}`, JSON.stringify(session), {
    expirationTtl: 86400, // 24 hours
  });
  return sessionId;
}

export async function deleteSession(
  sessionId: string,
  env: Env,
): Promise<void> {
  await env.KV.delete(`session:${sessionId}`);
}

export async function getBitbucketToken(
  sessionId: string,
  env: Env,
): Promise<string> {
  const key = `session:${sessionId}`;
  const raw = await env.KV.get(key);
  if (!raw) throw new Error("Session not found");

  const session = JSON.parse(raw) as BitbucketSession;

  if (session.expiresAt - Date.now() < 60_000) {
    const fresh = await refreshBitbucketToken(session.refreshToken, env);
    session.accessToken = fresh.access_token;
    session.refreshToken = fresh.refresh_token;
    session.expiresAt = Date.now() + fresh.expires_in * 1000;
    await env.KV.put(key, JSON.stringify(session), { expirationTtl: 86400 });
  }

  return session.accessToken;
}

// --- JWT minting / verification ---

export async function mintAccessToken(
  sessionId: string,
  clientId: string,
  scopes: string[],
  resource: URL | undefined,
  env: Env,
): Promise<string> {
  return new jose.SignJWT({
    sub: sessionId,
    client_id: clientId,
    scope: scopes.join(" "),
    ...(resource && { aud: resource.toString() }),
  })
    .setProtectedHeader({ alg: JWT_ALG })
    .setIssuedAt()
    .setIssuer(env.SERVER_URL)
    .setExpirationTime(ACCESS_TOKEN_TTL)
    .sign(getSecret(env));
}

export async function mintRefreshToken(
  sessionId: string,
  clientId: string,
  scopes: string[],
  resource: URL | undefined,
  env: Env,
): Promise<string> {
  return new jose.SignJWT({
    sub: sessionId,
    client_id: clientId,
    scope: scopes.join(" "),
    type: "refresh",
    ...(resource && { aud: resource.toString() }),
  })
    .setProtectedHeader({ alg: JWT_ALG })
    .setIssuedAt()
    .setIssuer(env.SERVER_URL)
    .setExpirationTime(REFRESH_TOKEN_TTL)
    .sign(getSecret(env));
}

export interface VerifiedToken {
  sessionId: string;
  clientId: string;
  scopes: string[];
  expiresAt?: number;
  resource?: string;
}

export async function verifyToken(
  token: string,
  env: Env,
): Promise<VerifiedToken> {
  const { payload } = await jose.jwtVerify(token, getSecret(env), {
    issuer: env.SERVER_URL,
  });
  return {
    sessionId: payload.sub!,
    clientId: payload.client_id as string,
    scopes: ((payload.scope as string) || "").split(" ").filter(Boolean),
    expiresAt: payload.exp,
    resource: payload.aud as string | undefined,
  };
}
