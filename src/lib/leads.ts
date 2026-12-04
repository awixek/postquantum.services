// Consultation lead validation and storage.
// Server-only: never import this file from a client component.

import { INTERESTS, TIMELINES } from "./lead-options";

export type LeadInput = {
  name: string;
  email: string;
  organization: string;
  role: string;
  domain: string;
  interest: (typeof INTERESTS)[number];
  timeline: (typeof TIMELINES)[number];
  message: string;
};

export type LeadValidation =
  | { ok: true; lead: LeadInput }
  | { ok: false; errors: Record<string, string> }
  | { ok: "spam" };

const EMAIL_RE = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

// Removes control characters and collapses runaway whitespace.
function clean(value: unknown, max: number, multiline = false): string {
  if (typeof value !== "string") return "";
  let v = value.normalize("NFC").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "");
  if (!multiline) v = v.replace(/[\r\n\t]+/g, " ");
  return v.trim().slice(0, max);
}

export function validateLead(body: unknown): LeadValidation {
  if (!body || typeof body !== "object") return { ok: false, errors: { form: "Invalid submission." } };
  const b = body as Record<string, unknown>;

  // Honeypot: real users never fill this hidden field.
  if (typeof b.website === "string" && b.website.trim() !== "") return { ok: "spam" };

  const errors: Record<string, string> = {};
  const name = clean(b.name, 100);
  const email = clean(b.email, 254).toLowerCase();
  const organization = clean(b.organization, 150);
  const role = clean(b.role, 100);
  const message = clean(b.message, 2000, true);
  let domain = clean(b.domain, 253).toLowerCase();

  if (name.length < 2) errors.name = "Enter your name.";
  if (!EMAIL_RE.test(email)) errors.email = "Enter a valid email address.";
  if (organization.length < 2) errors.organization = "Enter your organization.";

  if (domain) {
    domain = domain.replace(/^https?:\/\//, "").replace(/\/.*$/, "");
    if (!DOMAIN_RE.test(domain)) errors.domain = "Enter a hostname such as example.com, or leave blank.";
  }

  const interest = INTERESTS.find((i) => i === b.interest);
  if (!interest) errors.interest = "Choose a topic.";
  const timeline = TIMELINES.find((t) => t === b.timeline);
  if (!timeline) errors.timeline = "Choose a timeline.";
  if (b.consent !== true) errors.consent = "Please confirm consent to be contacted.";

  if (Object.keys(errors).length || !interest || !timeline) return { ok: false, errors };
  return { ok: true, lead: { name, email, organization, role, domain, interest, timeline, message } };
}

export class LeadStoreError extends Error {
  constructor(public code: "NOT_CONFIGURED" | "STORE_FAILED") {
    super(code);
  }
}

// Stores a lead via the Supabase REST API (service-role key, server-side only).
// Table definition: supabase/consultation_leads.sql
export async function storeLead(lead: LeadInput): Promise<void> {
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!url || !key) {
    // Never pretend to save in production.
    if (process.env.NODE_ENV !== "production") {
      console.warn("[consultation] Supabase not configured; dev mode, lead not persisted.");
      return;
    }
    throw new LeadStoreError("NOT_CONFIGURED");
  }

  try {
    const res = await fetch(`${url.replace(/\/$/, "")}/rest/v1/consultation_leads`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        apikey: key,
        Authorization: `Bearer ${key}`,
        Prefer: "return=minimal",
      },
      body: JSON.stringify({ ...lead, source: "web" }),
      signal: AbortSignal.timeout(8_000),
      cache: "no-store",
    });
    if (!res.ok) throw new LeadStoreError("STORE_FAILED");
  } catch (e) {
    if (e instanceof LeadStoreError) throw e;
    throw new LeadStoreError("STORE_FAILED");
  }
}
