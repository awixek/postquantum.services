// Shared rate limiting (Supabase RPC) with a process-local fallback.
// Server-only. Client IPs are HMAC-hashed before leaving this process.
import { createHmac } from "node:crypto";
import type { NextRequest } from "next/server";

const local = new Map<string, number[]>();

function clientId(request: NextRequest): string {
  const ip = request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown";
  const secret = process.env.RATE_LIMIT_SECRET ?? "dev-only-secret";
  return createHmac("sha256", secret).update(ip).digest("hex").slice(0, 32);
}

function localLimited(key: string, limit: number, windowMs: number): boolean {
  const now = Date.now();
  const times = (local.get(key) ?? []).filter((t) => now - t < windowMs);
  const blocked = times.length >= limit;
  if (!blocked) times.push(now);
  local.set(key, times);
  if (local.size > 2_000) {
    for (const [k, v] of local) if (v.every((t) => now - t >= windowMs)) local.delete(k);
  }
  return blocked;
}

/** Returns true when the request should be rejected. */
export async function isRateLimited(
  request: NextRequest,
  bucket: string,
  limit: number,
  windowSeconds: number,
): Promise<boolean> {
  const key = `${bucket}:${clientId(request)}`;
  const url = process.env.SUPABASE_URL;
  const svc = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (url && svc && process.env.RATE_LIMIT_SECRET) {
    try {
      const res = await fetch(`${url.replace(/\/$/, "")}/rest/v1/rpc/check_rate_limit`, {
        method: "POST",
        headers: { "Content-Type": "application/json", apikey: svc, Authorization: `Bearer ${svc}` },
        body: JSON.stringify({ p_key: key, p_limit: limit, p_window_seconds: windowSeconds }),
        signal: AbortSignal.timeout(3_000),
        cache: "no-store",
      });
      if (res.ok) return (await res.json()) === false;
    } catch {
      // fall through to the local limiter
    }
  }
  return localLimited(key, limit, windowSeconds * 1000);
}
