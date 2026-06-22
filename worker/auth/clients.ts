import type { OAuthClientInformationFull } from "@modelcontextprotocol/sdk/shared/auth.js";
import type { Env } from "../config.js";

export async function getClient(
  clientId: string,
  env: Env,
): Promise<OAuthClientInformationFull | null> {
  const raw = await env.KV.get(`client:${clientId}`);
  if (!raw) return null;
  return JSON.parse(raw) as OAuthClientInformationFull;
}

export async function registerClient(
  client: Omit<
    OAuthClientInformationFull,
    "client_id" | "client_id_issued_at"
  >,
  env: Env,
): Promise<OAuthClientInformationFull> {
  const full: OAuthClientInformationFull = {
    ...client,
    client_id: crypto.randomUUID(),
    client_id_issued_at: Math.floor(Date.now() / 1000),
  } as OAuthClientInformationFull;
  await env.KV.put(`client:${full.client_id}`, JSON.stringify(full));
  return full;
}
