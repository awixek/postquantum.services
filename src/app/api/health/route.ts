export const dynamic = "force-dynamic";

// Lightweight liveness endpoint for uptime monitors and keep-alive pings.
export function GET() {
  return Response.json({ status: "ok" }, { headers: { "Cache-Control": "no-store" } });
}
