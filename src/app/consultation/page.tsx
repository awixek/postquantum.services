import type { Metadata } from "next";
import { MessageSquareText } from "lucide-react";
import { ConsultationForm } from "@/components/consultation-form";

export const metadata: Metadata = {
  alternates: { canonical: "/consultation" },
  title: "Request a Consultation | postquantum.services",
  description: "Ask about PQC readiness assessment, cryptographic inventory, migration planning or vendor selection.",
};

export default function ConsultationPage() {
  return (
    <div className="site-container py-14 md:py-20">
      <section className="max-w-3xl">
        <div className="eyebrow mb-4 flex items-center gap-2"><MessageSquareText size={15} /> Consultation</div>
        <h1 className="text-4xl font-semibold tracking-tight md:text-6xl">Talk through your <span className="text-emerald-400">PQC plan.</span></h1>
        <p className="mt-6 text-lg leading-8 text-slate-300">
          Tell us about your environment and goals. We will follow up by email to discuss scope. Submitting this form
          does not create an engagement, and nothing here is legal, compliance or certification advice.
        </p>
      </section>
      <section className="mt-10 grid gap-8 lg:grid-cols-[1fr_320px]">
        <ConsultationForm />
        <aside className="panel h-fit space-y-3 p-6 text-sm leading-7 text-slate-300">
          <h2 className="font-semibold text-slate-100">Before you submit</h2>
          <p>Scan results are limited external observations, not a full cryptographic inventory.</p>
          <p>Please do not send secrets, private keys, credentials or sensitive personal data.</p>
          <p>Your details are used only to respond to this request.</p>
        </aside>
      </section>
    </div>
  );
}
