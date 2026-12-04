// Best-effort lead notification email via Resend. Server-only.
// A failure here must never fail the visitor's submission.
import type { LeadInput } from "./leads";

export async function notifyNewLead(lead: LeadInput): Promise<void> {
  const key = process.env.RESEND_API_KEY;
  const to = process.env.LEAD_NOTIFY_EMAIL;
  const from = process.env.LEAD_FROM_EMAIL;
  if (!key || !to || !from) return;

  // Plain text only, so submitted content is never interpreted as HTML.
  const oneLine = (s: string) => s.replace(/[\r\n]+/g, " ");
  const text = [
    `Name: ${oneLine(lead.name)}`,
    `Email: ${oneLine(lead.email)}`,
    `Organization: ${oneLine(lead.organization)}`,
    `Role: ${oneLine(lead.role) || "-"}`,
    `Domain: ${lead.domain || "-"}`,
    `Topic: ${lead.interest}`,
    `Timeline: ${lead.timeline}`,
    "",
    lead.message || "(no message)",
  ].join("\n");

  try {
    await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        from,
        to: [to],
        reply_to: lead.email,
        subject: `New consultation request: ${oneLine(lead.organization).slice(0, 80)}`,
        text,
      }),
      signal: AbortSignal.timeout(5_000),
    });
  } catch {
    console.warn("[notify] lead notification failed");
  }
}
