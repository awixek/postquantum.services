import { NextRequest, NextResponse } from "next/server";
import { ScanError, scanPublicDomain } from "@/lib/scanner";
import { isRateLimited } from "@/lib/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const MAX_BODY_BYTES = 2_048;

const WINDOW_SECONDS = 60;
const MAX_REQUESTS_PER_WINDOW = 5;

export async function POST(request: NextRequest) {
  const contentLength = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
    return NextResponse.json({ error: "Request body is too large." }, { status: 413 });
  }

  if (await isRateLimited(request, "scan", MAX_REQUESTS_PER_WINDOW, WINDOW_SECONDS)) {
    return NextResponse.json(
      { error: "Too many scan requests. Please wait a minute and try again." },
      { status: 429, headers: { "Retry-After": "60" } },
    );
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "A valid JSON request body is required." }, { status: 400 });
  }

  if (!body || typeof body !== "object" || !("domain" in body)) {
    return NextResponse.json({ error: "The domain field is required." }, { status: 400 });
  }

  try {
    const result = await scanPublicDomain((body as { domain: unknown }).domain);
    return NextResponse.json(result, {
      headers: {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    });
  } catch (error) {
    if (error instanceof ScanError) {
      return NextResponse.json(
        { error: error.message, code: error.code },
        { status: error.status, headers: { "Cache-Control": "no-store" } },
      );
    }

    return NextResponse.json(
      { error: "The scan could not be completed.", code: "INTERNAL_ERROR" },
      { status: 500 },
    );
  }
}
