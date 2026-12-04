"use client";

import Link from "next/link";
import { useState } from "react";
import { CheckCircle2, Loader2, Send } from "lucide-react";
import { INTERESTS, TIMELINES } from "@/lib/lead-options";

const field =
  "mt-2 w-full rounded-xl border border-white/10 bg-[#070b14] px-4 py-3 text-sm text-slate-100 outline-none transition placeholder:text-slate-600 focus:border-emerald-400/50";

export function ConsultationForm() {
  const [status, setStatus] = useState<"idle" | "sending" | "done">("idle");
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [formError, setFormError] = useState("");

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (status === "sending") return;
    const fd = new FormData(e.currentTarget);
    const payload = {
      name: fd.get("name"),
      email: fd.get("email"),
      organization: fd.get("organization"),
      role: fd.get("role"),
      domain: fd.get("domain"),
      interest: fd.get("interest"),
      timeline: fd.get("timeline"),
      message: fd.get("message"),
      website: fd.get("website"),
      consent: fd.get("consent") === "on",
    };
    setStatus("sending");
    setErrors({});
    setFormError("");
    try {
      const res = await fetch("/api/consultation", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        setStatus("done");
        return;
      }
      setErrors(data.fields ?? {});
      setFormError(data.error ?? "Something went wrong. Please try again.");
      setStatus("idle");
    } catch {
      setFormError("Network error. Please try again.");
      setStatus("idle");
    }
  }

  if (status === "done") {
    return (
      <div className="panel p-8 text-center" role="status">
        <CheckCircle2 className="mx-auto text-emerald-400" size={36} />
        <h2 className="mt-4 text-2xl font-semibold">Request received</h2>
        <p className="mt-3 text-sm leading-7 text-slate-300">
          Thanks. We will review your request and reply by email. This is not a commitment to a specific
          response time or engagement.
        </p>
      </div>
    );
  }

  const err = (k: string) => (errors[k] ? <p className="mt-1.5 text-xs text-rose-300">{errors[k]}</p> : null);

  return (
    <form onSubmit={onSubmit} noValidate className="panel space-y-5 p-6 md:p-8">
      <div className="grid gap-5 sm:grid-cols-2">
        <label className="block text-sm font-medium text-slate-200">Name
          <input name="name" required maxLength={100} autoComplete="name" className={field} />{err("name")}
        </label>
        <label className="block text-sm font-medium text-slate-200">Work email
          <input name="email" type="email" required maxLength={254} autoComplete="email" className={field} />{err("email")}
        </label>
        <label className="block text-sm font-medium text-slate-200">Organization
          <input name="organization" required maxLength={150} autoComplete="organization" className={field} />{err("organization")}
        </label>
        <label className="block text-sm font-medium text-slate-200">Role <span className="text-slate-500">(optional)</span>
          <input name="role" maxLength={100} autoComplete="organization-title" className={field} />
        </label>
        <label className="block text-sm font-medium text-slate-200 sm:col-span-2">Primary domain <span className="text-slate-500">(optional)</span>
          <input name="domain" maxLength={253} placeholder="example.com" inputMode="url" className={field} />{err("domain")}
        </label>
        <label className="block text-sm font-medium text-slate-200">Topic
          <select name="interest" required defaultValue="" className={field}>
            <option value="" disabled>Select…</option>
            {INTERESTS.map((i) => <option key={i} value={i}>{i}</option>)}
          </select>{err("interest")}
        </label>
        <label className="block text-sm font-medium text-slate-200">Timeline
          <select name="timeline" required defaultValue="" className={field}>
            <option value="" disabled>Select…</option>
            {TIMELINES.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>{err("timeline")}
        </label>
      </div>

      <label className="block text-sm font-medium text-slate-200">What would you like help with? <span className="text-slate-500">(optional)</span>
        <textarea name="message" rows={5} maxLength={2000} className={field} />
      </label>
      <p className="text-xs text-slate-500">Do not include secrets, keys, credentials or sensitive personal data.</p>

      {/* Honeypot: hidden from people and assistive tech. */}
      <div aria-hidden="true" className="absolute -left-[9999px] h-0 w-0 overflow-hidden">
        <label>Website<input name="website" tabIndex={-1} autoComplete="off" /></label>
      </div>

      <div>
        <label className="flex items-start gap-3 text-sm leading-6 text-slate-300">
          <input type="checkbox" name="consent" className="mt-1.5 h-4 w-4 accent-emerald-500" />
          <span>I agree to be contacted by email about this request. My details will be used only to respond to it. See the <Link href="/privacy" target="_blank" className="text-emerald-300 underline hover:text-emerald-200">privacy policy</Link>.</span>
        </label>
        {err("consent")}
      </div>

      {formError && <p className="rounded-lg border border-rose-400/25 bg-rose-400/10 px-4 py-3 text-sm text-rose-200" role="alert">{formError}</p>}

      <button type="submit" disabled={status === "sending"}
        className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-6 py-3.5 text-sm font-semibold text-[#04110d] transition hover:bg-emerald-400 disabled:opacity-60">
        {status === "sending" ? <Loader2 size={16} className="animate-spin" /> : <Send size={16} />}
        {status === "sending" ? "Sending…" : "Request a consultation"}
      </button>
    </form>
  );
}
