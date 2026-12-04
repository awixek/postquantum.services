import Link from "next/link";
import type { Metadata } from "next";

export const metadata: Metadata = {
  alternates: { canonical: "/guide" },
  title: "PQC Migration Guide | postquantum.services",
  description: "Understand NIST FIPS 203, 204 and 205, plan a post-quantum migration, and start a cryptographic inventory.",
};
import { ArrowRight, BookOpen, CheckCircle2, ClipboardList, LockKeyhole, ShieldAlert } from "lucide-react";

const standards = [
  {
    id: "FIPS 203",
    name: "ML-KEM",
    role: "Key establishment",
    description: "Module-Lattice-Based Key-Encapsulation Mechanism. Used by two parties to establish a shared secret over a public channel; it is not a general-purpose data-encryption algorithm.",
    note: "NIST's standardized KEM, based on CRYSTALS-Kyber.",
  },
  {
    id: "FIPS 204",
    name: "ML-DSA",
    role: "Digital signatures",
    description: "Module-Lattice-Based Digital Signature Algorithm. Used to sign and verify data, software, certificates and other signed objects.",
    note: "NIST's standardized lattice-based signature scheme, based on CRYSTALS-Dilithium.",
  },
  {
    id: "FIPS 205",
    name: "SLH-DSA",
    role: "Digital signatures",
    description: "Stateless Hash-Based Digital Signature Algorithm. A hash-based signature option with a different security and performance profile from ML-DSA.",
    note: "Based on SPHINCS+; useful to evaluate as algorithm diversity.",
  },
];

const stages = [
  ["1. Discover", "Inventory applications, data flows, cryptographic libraries, protocols, certificates, keys, HSMs and third-party dependencies."],
  ["2. Prioritize", "Rank systems by data lifetime, confidentiality impact, exposure, replacement lead time and regulatory or contractual obligations."],
  ["3. Design", "Define target algorithms, hybrid strategy where appropriate, crypto-agility interfaces, interoperability requirements and rollback plans."],
  ["4. Pilot", "Test in a non-production environment. Measure handshake size, latency, CPU, memory, certificate-chain compatibility and client coverage."],
  ["5. Migrate", "Roll out in controlled stages, maintain observability, document exceptions and verify the negotiated cryptographic behavior."],
  ["6. Retire & review", "Remove obsolete cryptography only after dependencies are confirmed; keep inventories and policies current."],
];

const inventory = [
  "Public-facing TLS endpoints, VPNs, SSH and service-to-service connections",
  "Certificate authorities, certificate profiles, signatures and trust stores",
  "Key exchange, key wrapping, encryption and digital-signature use cases",
  "Code-signing, firmware signing, document signing and identity systems",
  "HSMs, KMS platforms, cryptographic libraries and hardware dependencies",
  "Backups, archives, databases and sensitive data with long confidentiality lifetimes",
  "Third-party SaaS, suppliers, embedded devices and long-lived operational technology",
];

export default function GuidePage() {
  return (
    <div className="site-container py-14 md:py-20">
      <section className="max-w-3xl">
        <div className="eyebrow mb-4 flex items-center gap-2"><BookOpen size={15} /> PQC migration guide</div>
        <h1 className="text-4xl font-semibold tracking-tight md:text-6xl">Move from awareness to a <span className="text-emerald-400">migration plan.</span></h1>
        <p className="mt-6 text-lg leading-8 text-slate-300">A practical starting point for discovering where public-key cryptography is used, understanding NIST&apos;s first finalized post-quantum standards, and planning a controlled transition.</p>
        <div className="mt-7 flex flex-wrap gap-3">
          <Link href="/#scanner" className="inline-flex items-center gap-2 rounded-lg bg-emerald-400 px-5 py-3 font-semibold text-slate-950 hover:bg-emerald-300">Scan a domain <ArrowRight size={17} /></Link>
          <a href="#inventory" className="rounded-lg border border-white/15 px-5 py-3 font-semibold text-slate-200 hover:border-emerald-400/50">Open inventory checklist</a>
        </div>
      </section>

      <section className="mt-16">
        <div className="mb-6"><div className="eyebrow">NIST standards</div><h2 className="mt-2 text-2xl font-semibold md:text-3xl">Know what each algorithm is for</h2></div>
        <div className="grid gap-4 md:grid-cols-3">
          {standards.map((item) => <article key={item.id} className="panel p-6">
            <div className="text-sm font-semibold text-emerald-300">{item.id}</div>
            <h3 className="mt-2 text-2xl font-semibold">{item.name}</h3>
            <div className="mt-2 inline-flex rounded-full border border-white/10 bg-white/5 px-3 py-1 text-xs text-slate-300">{item.role}</div>
            <p className="mt-5 text-sm leading-7 text-slate-300">{item.description}</p>
            <p className="mt-4 border-t border-white/10 pt-4 text-xs leading-6 text-slate-400">{item.note}</p>
          </article>)}
        </div>
        <p className="mt-4 text-sm text-slate-400">These standards do not by themselves make an application quantum-safe. Implementations, protocol negotiation, certificates, key management, dependencies and deployment coverage all matter.</p>
      </section>

      <section className="mt-16 grid gap-6 md:grid-cols-[0.8fr_1.2fr]">
        <div className="panel p-7">
          <div className="eyebrow flex items-center gap-2"><ShieldAlert size={15} /> Risk to assess</div>
          <h2 className="mt-3 text-2xl font-semibold">Harvest Now, Decrypt Later</h2>
          <p className="mt-4 text-sm leading-7 text-slate-300">An attacker may collect encrypted traffic or data today and retain it in the hope of decrypting it later if a sufficiently capable quantum computer becomes available. This is most relevant when information must remain confidential for many years.</p>
          <p className="mt-4 text-sm leading-7 text-slate-300">Prioritize long-lived sensitive data and systems where captured ciphertext could still be valuable in the future. Do not assume every dataset has the same urgency.</p>
        </div>
        <div className="panel p-7">
          <div className="eyebrow">Migration sequence</div>
          <h2 className="mt-3 text-2xl font-semibold">A repeatable six-stage approach</h2>
          <ol className="mt-6 space-y-5">
            {stages.map(([title, body]) => <li key={title} className="flex gap-4">
              <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-emerald-400/30 bg-emerald-400/10 text-emerald-300"><CheckCircle2 size={16} /></span>
              <div><h3 className="font-semibold">{title}</h3><p className="mt-1 text-sm leading-6 text-slate-400">{body}</p></div>
            </li>)}
          </ol>
        </div>
      </section>

      <section id="inventory" className="mt-16 scroll-mt-24">
        <div className="mb-6 flex items-center gap-3"><ClipboardList className="text-emerald-300" /><div><div className="eyebrow">Starter checklist</div><h2 className="mt-1 text-2xl font-semibold md:text-3xl">Build your cryptographic inventory</h2></div></div>
        <div className="panel p-6 md:p-8">
          <p className="mb-5 text-sm leading-6 text-slate-400">Use this list to structure discovery workshops. It is a starting checklist, not an exhaustive audit or an automated compliance assessment.</p>
          <ul className="grid gap-4 md:grid-cols-2">
            {inventory.map((item) => <li key={item} className="flex gap-3 text-sm leading-6 text-slate-200"><span className="mt-1 text-emerald-300"><CheckCircle2 size={17} /></span>{item}</li>)}
          </ul>
        </div>
      </section>

      <section className="mt-16 panel p-7 md:p-9">
        <div className="flex items-start gap-4"><LockKeyhole className="mt-1 shrink-0 text-emerald-300" /><div>
          <div className="eyebrow">Implementation principles</div>
          <h2 className="mt-2 text-2xl font-semibold">Validate the real deployment, not just the label.</h2>
          <ul className="mt-4 list-disc space-y-2 pl-5 text-sm leading-7 text-slate-300">
            <li>Prefer standards-based, maintained implementations and follow the relevant vendor security guidance.</li>
            <li>Evaluate hybrid key establishment where required for interoperability or transition risk management; define exactly what is negotiated.</li>
            <li>Test certificate sizes, handshake fragmentation, middleboxes, older clients and performance before broad rollout.</li>
            <li>Keep classical and post-quantum algorithm use explicit in policy, logs and asset inventory.</li>
            <li>Do not deploy experimental cryptography in production without a documented risk decision.</li>
          </ul>
        </div></div>
      </section>

      <section className="mt-12 text-sm leading-7 text-slate-400">
        <h2 className="font-semibold text-slate-200">Important scope note</h2>
        <p className="mt-2">This guide is educational and does not constitute legal, compliance or security certification advice. Migration deadlines and mandatory requirements depend on the applicable country, regulator, sector, procurement contract and system classification. Verify current requirements with the issuing authority and your security team.</p>
        <p className="mt-3">Primary references: <a className="text-emerald-300 underline" href="https://csrc.nist.gov/pubs/fips/203/final" target="_blank" rel="noreferrer">NIST FIPS 203</a>, <a className="text-emerald-300 underline" href="https://csrc.nist.gov/pubs/fips/204/final" target="_blank" rel="noreferrer">NIST FIPS 204</a>, and <a className="text-emerald-300 underline" href="https://csrc.nist.gov/pubs/fips/205/final" target="_blank" rel="noreferrer">NIST FIPS 205</a>.</p>
      </section>
    </div>
  );
}
