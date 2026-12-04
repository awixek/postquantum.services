import { NextRequest, NextResponse } from "next/server";
import { LeadStoreError, storeLead, validateLead } from "@/lib/leads";
import { isRateLimited } from "@/lib/rate-limit";
import { notifyNewLead } from "@/lib/notify";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const MAX_BODY_BYTES = 8_192;
const WINDOW_SECONDS = 600;
const MAX_PER_WINDOW = 3;

function sameOrigin(request: NextRequest): boolean {
  const origin = request.headers.get("origin");
  if (!origin) return false;
  try {
    return new URL(origin).host === request.headers.get("host");
  } catch {
    return false;
  }
}

const headers = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };

export async function POST(request: NextRequest) {
  if (!sameOrigin(request)) {
    return NextResponse.json({ error: "Request rejected." }, { status: 403, headers });
  }

  const len = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(len) && len > MAX_BODY_BYTES) {
    return NextResponse.json({ error: "Request body is too large." }, { status: 413, headers });
  }

  if (await isRateLimited(request, "consultation", MAX_PER_WINDOW, WINDOW_SECONDS)) {
    return NextResponse.json(
      { error: "Too many submissions. Please try again later." },
      { status: 429, headers: { ...headers, "Retry-After": "600" } },
    );
  }

  let body: unknown;
  try {
    const text = await request.text();
    if (text.length > MAX_BODY_BYTES) {
      return NextResponse.json({ error: "Request body is too large." }, { status: 413, headers });
    }
    body = JSON.parse(text);
  } catch {
    return NextResponse.json({ error: "A valid JSON body is required." }, { status: 400, headers });
  }

  const result = validateLead(body);
  if (result.ok === "spam") {
    // Look successful to bots; store nothing.
    return NextResponse.json({ ok: true }, { headers });
  }
  if (!result.ok) {
    return NextResponse.json({ error: "Please correct the highlighted fields.", fields: result.errors }, { status: 422, headers });
  }

  try {
    await storeLead(result.lead);
    await notifyNewLead(result.lead);
    return NextResponse.json({ ok: true }, { headers });
  } catch (e) {
    const notConfigured = e instanceof LeadStoreError && e.code === "NOT_CONFIGURED";
    return NextResponse.json(
      { error: "We could not record your request right now. Please try again later." },
      { status: notConfigured ? 503 : 502, headers },
    );
  }
}
