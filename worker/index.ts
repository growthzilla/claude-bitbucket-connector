import { Hono } from "hono";
import { cors } from "hono/cors";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { LATEST_PROTOCOL_VERSION } from "@modelcontextprotocol/sdk/types.js";
import type { Env } from "./config.js";
import {
  getClient,
  registerClient,
} from "./auth/clients.js";
import {
  storePendingAuth,
  consumePendingAuth,
  storeAuthorizationCode,
  getPendingCodeChallenge,
  consumeAuthorizationCode,
  createSession,
  deleteSession,
  mintAccessToken,
  mintRefreshToken,
  verifyToken,
} from "./auth/tokens.js";
import {
  buildAuthorizationUrl,
  exchangeCode,
} from "./auth/bitbucket.js";
import { OneShotTransport } from "./transport.js";
import { registerTools } from "./tools/bitbucket-api.js";

const app = new Hono<{ Bindings: Env; Variables: { sessionId: string } }>();

app.use("*", cors());

// ── OAuth Authorization Server Metadata ──────────────────────────────────────

app.get("/.well-known/oauth-authorization-server", (c) => {
  const base = c.env.SERVER_URL;
  return c.json({
    issuer: base,
    authorization_endpoint: `${base}/authorize`,
    token_endpoint: `${base}/token`,
    registration_endpoint: `${base}/register`,
    revocation_endpoint: `${base}/revoke`,
    response_types_supported: ["code"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
  });
});

// ── OAuth Protected Resource Metadata ────────────────────────────────────────

app.get("/.well-known/oauth-protected-resource", (c) => {
  const base = c.env.SERVER_URL;
  return c.json({
    resource: base,
    authorization_servers: [base],
  });
});

// ── Dynamic Client Registration ───────────────────────────────────────────────

app.post("/register", async (c) => {
  const body = await c.req.json();
  const client = await registerClient(body, c.env);
  return c.json(client, 201);
});

// ── Authorization Endpoint ────────────────────────────────────────────────────

app.get("/authorize", async (c) => {
  const q = c.req.query();
  const { client_id, redirect_uri, response_type, code_challenge, code_challenge_method, state } = q;

  if (response_type !== "code") {
    return c.json({ error: "unsupported_response_type" }, 400);
  }
  if (!client_id || !redirect_uri || !code_challenge) {
    return c.json(
      { error: "invalid_request", error_description: "Missing required parameters" },
      400,
    );
  }
  if (code_challenge_method && code_challenge_method !== "S256") {
    return c.json(
      { error: "invalid_request", error_description: "Only S256 supported" },
      400,
    );
  }

  const client = await getClient(client_id, c.env);
  if (!client) {
    return c.json({ error: "invalid_client" }, 401);
  }

  const nonce = crypto.randomUUID();
  await storePendingAuth(
    nonce,
    { clientId: client_id, redirectUri: redirect_uri, codeChallenge: code_challenge, state },
    c.env,
  );

  return c.redirect(
    buildAuthorizationUrl(`${c.env.SERVER_URL}/oauth/bb/callback`, nonce, c.env),
  );
});

// ── Bitbucket OAuth Callback ──────────────────────────────────────────────────

app.get("/oauth/bb/callback", async (c) => {
  const bbCode = c.req.query("code");
  const nonce = c.req.query("state");

  if (!bbCode || !nonce) {
    return c.text("Missing code or state from Bitbucket", 400);
  }

  try {
    const pending = await consumePendingAuth(nonce, c.env);
    if (!pending) {
      return c.text("Unknown or expired authorization state", 400);
    }

    const bbTokens = await exchangeCode(bbCode, c.env);
    const ourCode = crypto.randomUUID();
    await storeAuthorizationCode(
      ourCode,
      {
        clientId: pending.clientId,
        redirectUri: pending.redirectUri,
        codeChallenge: pending.codeChallenge,
        bitbucketTokens: bbTokens,
      },
      c.env,
    );

    const redirectUrl = new URL(pending.redirectUri);
    redirectUrl.searchParams.set("code", ourCode);
    if (pending.state) redirectUrl.searchParams.set("state", pending.state);
    return c.redirect(redirectUrl.toString());
  } catch (err) {
    console.error("Bitbucket callback error:", err);
    return c.text("Internal error during Bitbucket OAuth callback", 500);
  }
});

// ── Token Endpoint ────────────────────────────────────────────────────────────

app.post("/token", async (c) => {
  const body = await c.req.parseBody();
  const grant_type = body["grant_type"] as string;
  const client_id = body["client_id"] as string;

  if (grant_type === "authorization_code") {
    const code = body["code"] as string;
    const code_verifier = body["code_verifier"] as string | undefined;
    const resource = body["resource"]
      ? new URL(body["resource"] as string)
      : undefined;

    if (!code || !client_id) {
      return c.json({ error: "invalid_request" }, 400);
    }

    try {
      const challenge = await getPendingCodeChallenge(code, c.env);
      if (!challenge) {
        return c.json({ error: "invalid_grant", error_description: "Unknown code" }, 400);
      }

      // Verify PKCE (S256)
      if (code_verifier) {
        const hash = await crypto.subtle.digest(
          "SHA-256",
          new TextEncoder().encode(code_verifier),
        );
        const computed = btoa(String.fromCharCode(...new Uint8Array(hash)))
          .replace(/\+/g, "-")
          .replace(/\//g, "_")
          .replace(/=/g, "");
        if (computed !== challenge) {
          return c.json({ error: "invalid_grant", error_description: "PKCE failed" }, 400);
        }
      }

      const pending = await consumeAuthorizationCode(code, c.env);
      if (!pending) {
        return c.json({ error: "invalid_grant" }, 400);
      }

      const sessionId = await createSession(pending.bitbucketTokens, c.env);
      const scopes = ["bitbucket"];
      const accessToken = await mintAccessToken(sessionId, client_id, scopes, resource, c.env);
      const refreshToken = await mintRefreshToken(sessionId, client_id, scopes, resource, c.env);

      return c.json({
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: 3600,
        refresh_token: refreshToken,
      });
    } catch (err) {
      return c.json({ error: "invalid_grant", error_description: (err as Error).message }, 400);
    }
  }

  if (grant_type === "refresh_token") {
    const refresh_token = body["refresh_token"] as string;
    const scope = body["scope"] as string | undefined;
    const resource = body["resource"]
      ? new URL(body["resource"] as string)
      : undefined;

    if (!refresh_token) {
      return c.json({ error: "invalid_request" }, 400);
    }

    try {
      const verified = await verifyToken(refresh_token, c.env);
      const scopes = scope ? scope.split(" ") : verified.scopes;
      const accessToken = await mintAccessToken(verified.sessionId, verified.clientId, scopes, resource, c.env);
      const newRefreshToken = await mintRefreshToken(verified.sessionId, verified.clientId, scopes, resource, c.env);
      return c.json({
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: 3600,
        refresh_token: newRefreshToken,
      });
    } catch {
      return c.json({ error: "invalid_grant" }, 400);
    }
  }

  return c.json({ error: "unsupported_grant_type" }, 400);
});

// ── Token Revocation ──────────────────────────────────────────────────────────

app.post("/revoke", async (c) => {
  const body = await c.req.parseBody();
  const token = body["token"] as string | undefined;
  if (token) {
    try {
      const verified = await verifyToken(token, c.env);
      await deleteSession(verified.sessionId, c.env);
    } catch {
      // Token already invalid — nothing to do.
    }
  }
  return new Response(null, { status: 200 });
});

// ── Bearer-auth middleware for /mcp ───────────────────────────────────────────

app.use("/mcp", async (c, next) => {
  const auth = c.req.header("Authorization");
  if (!auth?.startsWith("Bearer ")) {
    return c.json(
      { error: "unauthorized" },
      401,
      {
        "WWW-Authenticate":
          `Bearer realm="${c.env.SERVER_URL}/.well-known/oauth-protected-resource"`,
      },
    );
  }
  try {
    const info = await verifyToken(auth.slice(7), c.env);
    c.set("sessionId", info.sessionId);
    await next();
  } catch {
    return c.json({ error: "invalid_token" }, 401);
  }
});

// ── MCP Endpoint ──────────────────────────────────────────────────────────────

app.post("/mcp", async (c) => {
  const sessionId = c.get("sessionId");
  const body = await c.req.json();
  const mcpSessionId = c.req.header("mcp-session-id");

  const transport = new OneShotTransport();
  const server = new McpServer({
    name: "bitbucket-connector",
    version: "1.0.0",
  });
  registerTools(server, c.env, sessionId);
  await server.connect(transport);

  // For non-initialize requests arriving with a session ID, pre-initialize
  // the server so it accepts tool calls without a prior handshake.
  const isInit =
    !Array.isArray(body) &&
    (body as { method?: string }).method === "initialize";

  if (!isInit && mcpSessionId) {
    await transport.processRequest({
      jsonrpc: "2.0",
      method: "initialize",
      params: {
        protocolVersion: LATEST_PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: { name: "worker-proxy", version: "1.0.0" },
      },
      id: "__preinit__",
    });
  }

  const response = await transport.processRequest(body);

  if (response === null) {
    return new Response(null, { status: 202 });
  }

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };

  // On initialize, hand back a session ID so the client can use it in
  // subsequent requests.
  if (isInit) {
    headers["Mcp-Session-Id"] = mcpSessionId ?? crypto.randomUUID();
  }

  return new Response(JSON.stringify(response), { status: 200, headers });
});

app.delete("/mcp", async (c) => {
  // Stateless Worker — nothing to tear down server-side.
  return new Response(null, { status: 200 });
});

export default app;
