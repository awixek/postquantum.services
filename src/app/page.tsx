import Link from "next/link";
import { ScannerPanel } from "@/components/scanner-panel";
import {
  ArrowRight,
  ArrowUpRight,
  BadgeCheck,
  BookOpen,
  CheckCircle2,
  ChevronDown,
  CircleHelp,
  Cloud,
  FileCheck2,
  Fingerprint,
  Globe2,
  LockKeyhole,
  Network,
  Radar,
  Shield,
  ShieldCheck,
  Sparkles,
  Workflow,
} from "lucide-react";

const capabilities = [
  {
    icon: Radar,
    title: "External TLS assessment",
    description:
      "Inspect the cryptographic behavior visible from a public network connection, including negotiated protocol and key-exchange details.",
  },
  {
    icon: FileCheck2,
    title: "Evidence-led reporting",
    description:
      "See which signals were observed, what could not be verified, and why each finding matters to your migration plan.",
  },
  {
    icon: Workflow,
    title: "Migration guidance",
    description:
      "Move from discovery to prioritization, testing and rollout with a practical, standards-aware checklist.",
  },
];

const steps = [
  ["01", "Enter a domain", "Start with a public hostname that your organization controls or is authorized to assess."],
  ["02", "Review observable signals", "The scanner will inspect public TLS behavior and explain the limits of the test."],
  ["03", "Plan the migration", "Use the findings alongside internal inventories, vendor documentation and risk assessment."],
];

const standards = [
  {
    code: "FIPS 203",
    name: "ML-KEM",
    detail: "A key-encapsulation mechanism designed to establish shared secrets.",
  },
  {
    code: "FIPS 204",
    name: "ML-DSA",
    detail: "A module-lattice-based digital signature standard.",
  },
  {
    code: "FIPS 205",
    name: "SLH-DSA",
    detail: "A stateless hash-based digital signature standard.",
  },
];

const faqs = [
  {
    q: "Does TLS 1.3 mean a website is post-quantum ready?",
    a: "No. TLS 1.3 is a transport protocol version, not proof of post-quantum key exchange. A separate check is needed for the negotiated key-exchange group and other cryptographic components.",
  },
  {
    q: "Can a public scan certify our whole company?",
    a: "No. A public endpoint scan only observes a limited external connection. It cannot inventory internal services, source code, stored data, certificates across the estate or third-party dependencies. Treat it as an initial signal, not a compliance certification.",
  },
  {
    q: "What does the December 2026 timeline mean?",
    a: "There is no single universal December 2026 deadline that applies to every organization. Requirements vary by regulator, sector, geography and vendor. Verify the specific requirement and its issuing authority before making a compliance claim.",
  },
  {
    q: "Which standards should our team know?",
    a: "NIST published FIPS 203 for ML-KEM, FIPS 204 for ML-DSA and FIPS 205 for SLH-DSA. Teams should review the standards and their own platform and regulator guidance when planning migration.",
  },
];

export default function Home() {
  return (
    <div>
      <div className="border-b border-emerald-400/15 bg-emerald-400/[0.055]">
        <div className="site-container flex min-h-10 items-center justify-center gap-2 py-2 text-center text-xs leading-5 text-emerald-200/90 sm:text-sm">
          <Sparkles size={14} className="shrink-0 text-emerald-300" />
          <span>
            The post-quantum transition is underway. Build a migration plan based on verified requirements, not deadline hype.
          </span>
        </div>
      </div>

      <section className="site-container relative flex min-h-[560px] flex-col items-center justify-center overflow-hidden py-24 text-center">
        <div className="pointer-events-none absolute left-1/2 top-1/2 -z-10 h-[460px] w-[700px] -translate-x-1/2 -translate-y-1/2 rounded-full bg-emerald-500/[0.07] blur-[100px]" />
        <div className="mb-8 inline-flex items-center gap-2 rounded-full border border-emerald-400/20 bg-emerald-400/[0.07] px-4 py-2 text-xs font-medium text-emerald-300">
          <span className="h-2 w-2 rounded-full bg-emerald-400 shadow-[0_0_12px_rgba(16,185,129,.8)]" />
          A practical starting point for quantum-safe migration
        </div>

        <p className="eyebrow mb-5">Discover · Assess · Migrate</p>
        <h1 className="max-w-4xl text-4xl font-semibold leading-[1.1] tracking-tight sm:text-6xl lg:text-7xl">
          Prepare your infrastructure for the{" "}
          <span className="bg-gradient-to-r from-emerald-300 to-teal-500 bg-clip-text text-transparent">
            post-quantum era.
          </span>
        </h1>
        <p className="mt-7 max-w-2xl text-base leading-8 text-slate-400 sm:text-lg">
          Understand your public-facing cryptographic posture, explore trusted
          migration resources, and take the next step toward post-quantum
          cryptography.
        </p>
        <div className="mt-9 flex flex-wrap justify-center gap-5 text-xs text-slate-500">
          <span>Standards-aware</span>
          <span>Evidence-based checks</span>
          <span>Clear limitations</span>
        </div>
      </section>

      <ScannerPanel />

      <section className="site-container pb-24">
        <div className="mb-9 flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
          <div className="max-w-2xl">
            <p className="eyebrow mb-3">The platform</p>
            <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">
              From cryptographic visibility to a practical plan
            </h2>
          </div>
          <p className="max-w-sm text-sm leading-7 text-slate-400">
            A public scan is only one piece of readiness. We make that distinction clear at every step.
          </p>
        </div>
        <div className="grid gap-4 md:grid-cols-3">
          {capabilities.map((item) => {
            const Icon = item.icon;
            return (
              <article key={item.title} className="panel group p-6 transition hover:-translate-y-1 hover:border-emerald-400/25">
                <div className="mb-5 flex h-11 w-11 items-center justify-center rounded-xl border border-emerald-400/15 bg-emerald-400/10 text-emerald-300">
                  <Icon size={21} />
                </div>
                <h3 className="mb-2 text-base font-semibold">{item.title}</h3>
                <p className="text-sm leading-7 text-slate-400">{item.description}</p>
              </article>
            );
          })}
        </div>
      </section>

      <section className="border-y border-white/[0.07] bg-white/[0.018] py-24">
        <div className="site-container">
          <div className="mx-auto mb-12 max-w-2xl text-center">
            <p className="eyebrow mb-3">How it works</p>
            <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">
              A clear path through the transition
            </h2>
            <p className="mt-4 text-sm leading-7 text-slate-400">
              Start with what can be observed, then combine it with your internal inventory and risk context.
            </p>
          </div>
          <div className="grid gap-4 md:grid-cols-3">
            {steps.map(([number, title, description]) => (
              <article key={number} className="relative rounded-2xl border border-white/10 bg-[#0b1220] p-6">
                <span className="font-mono text-sm text-emerald-400">{number}</span>
                <h3 className="mt-5 text-lg font-semibold">{title}</h3>
                <p className="mt-3 text-sm leading-7 text-slate-400">{description}</p>
              </article>
            ))}
          </div>
        </div>
      </section>

      <section className="site-container py-24">
        <div className="mb-10 max-w-2xl">
          <p className="eyebrow mb-3">NIST post-quantum standards</p>
          <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">
            Know the standards shaping the change
          </h2>
          <p className="mt-4 text-sm leading-7 text-slate-400">
            Three foundational NIST standards cover key establishment and digital signatures.
          </p>
        </div>
        <div className="grid gap-4 md:grid-cols-3">
          {standards.map((standard) => (
            <article key={standard.code} className="panel p-6">
              <p className="font-mono text-xs font-semibold tracking-wider text-emerald-400">{standard.code}</p>
              <h3 className="mt-3 text-2xl font-semibold">{standard.name}</h3>
              <p className="mt-3 text-sm leading-7 text-slate-400">{standard.detail}</p>
            </article>
          ))}
        </div>
        <div className="mt-6 flex flex-col items-start justify-between gap-4 rounded-2xl border border-emerald-400/15 bg-emerald-400/[0.045] p-6 sm:flex-row sm:items-center">
          <div className="flex items-start gap-3">
            <BookOpen size={20} className="mt-1 shrink-0 text-emerald-300" />
            <div>
              <h3 className="font-semibold">Understand the migration steps</h3>
              <p className="mt-1 text-sm text-slate-400">Explore inventory, prioritization, hybrid deployment and testing.</p>
            </div>
          </div>
          <Link href="/guide" className="inline-flex shrink-0 items-center gap-2 text-sm font-semibold text-emerald-300 hover:text-emerald-200">
            Read the guide <ArrowRight size={16} />
          </Link>
        </div>
      </section>

      <section className="border-y border-white/[0.07] bg-white/[0.018] py-24">
        <div className="site-container">
          <div className="mx-auto mb-10 max-w-2xl text-center">
            <p className="eyebrow mb-3">Common questions</p>
            <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">
              Understand what readiness really means
            </h2>
          </div>
          <div className="mx-auto max-w-3xl space-y-3">
            {faqs.map((faq) => (
              <details key={faq.q} className="group rounded-xl border border-white/10 bg-[#0b1220] p-5">
                <summary className="flex cursor-pointer list-none items-center justify-between gap-4 text-sm font-semibold marker:hidden">
                  {faq.q}
                  <ChevronDown size={17} className="shrink-0 text-emerald-400 transition group-open:rotate-180" />
                </summary>
                <p className="pt-4 text-sm leading-7 text-slate-400">{faq.a}</p>
              </details>
            ))}
          </div>
        </div>
      </section>

      <section className="site-container py-24">
        <div className="relative overflow-hidden rounded-3xl border border-emerald-400/20 bg-gradient-to-br from-emerald-500/[0.13] via-[#0c1823] to-[#0b1220] p-8 sm:p-12">
          <div className="pointer-events-none absolute -right-12 -top-20 h-64 w-64 rounded-full bg-emerald-400/10 blur-3xl" />
          <div className="relative max-w-2xl">
            <p className="eyebrow mb-3">Start with the fundamentals</p>
            <h2 className="text-3xl font-semibold tracking-tight sm:text-4xl">
              Make your PQC migration a planned project, not a last-minute scramble.
            </h2>
            <p className="mt-5 text-sm leading-7 text-slate-300">
              Learn the terminology, map the cryptography you depend on, and identify the questions to ask your infrastructure providers.
            </p>
            <Link href="/guide" className="mt-8 inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-5 py-3.5 text-sm font-semibold text-[#04110d] transition hover:bg-emerald-400">
              Explore migration guide <ArrowRight size={16} />
            </Link>
          </div>
        </div>
      </section>
    </div>
  );
}
