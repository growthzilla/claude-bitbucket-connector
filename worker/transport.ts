import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import type { JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";

/**
 * One-shot transport for Cloudflare Workers: processes a single JSON-RPC
 * request (or batch) and resolves each response by its ID.
 */
export class OneShotTransport implements Transport {
  onmessage?: (msg: JSONRPCMessage) => void;
  onerror?: (e: Error) => void;
  onclose?: () => void;

  private waiters = new Map<
    string | number,
    (msg: JSONRPCMessage) => void
  >();

  async start(): Promise<void> {}
  async close(): Promise<void> {
    this.onclose?.();
  }

  async send(msg: JSONRPCMessage): Promise<void> {
    const id = (msg as { id?: string | number }).id;
    if (id != null) {
      const resolve = this.waiters.get(id);
      if (resolve) {
        this.waiters.delete(id);
        resolve(msg);
        return;
      }
    }
    // Notifications (no id) are silently dropped — Workers don't support SSE push.
  }

  async processRequest(body: unknown): Promise<unknown> {
    if (Array.isArray(body)) {
      const results = await Promise.all(body.map((r) => this.processOne(r)));
      return results.filter((r) => r !== null);
    }
    return this.processOne(body);
  }

  private processOne(req: unknown): Promise<unknown> {
    const r = req as JSONRPCMessage & { id?: string | number };
    if (!("id" in r) || r.id == null) {
      // Notification — fire and forget
      this.onmessage?.(r);
      return Promise.resolve(null);
    }
    return new Promise((resolve) => {
      this.waiters.set(r.id!, resolve);
      this.onmessage?.(r);
    });
  }
}
