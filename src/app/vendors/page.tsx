"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import {
  ArrowUpRight, Search, SlidersHorizontal, Cloud, Network, Cpu,
  Database, Fingerprint, Blocks, ShieldCheck
} from "lucide-react";

type Category =
  | "All"
  | "Cloud KMS"
  | "TLS / Network"
  | "HSM"
  | "CBOM / Audit"
  | "PKI / Certificates"
  | "PQC Software";

type Vendor = {
  name: string;
  product: string;
  categories: Exclude<Category, "All">[];
  description: string;
  capabilities: string[];
  website: string;
  evidenceNote: string;
};

const categories: { label: Category; Icon: typeof Cloud }[] = [
  { label: "All", Icon: SlidersHorizontal },
  { label: "Cloud KMS", Icon: Cloud },
  { label: "TLS / Network", Icon: Network },
  { label: "HSM", Icon: Cpu },
  { label: "CBOM / Audit", Icon: Database },
  { label: "PKI / Certificates", Icon: Fingerprint },
  { label: "PQC Software", Icon: Blocks },
];

// Initial discovery list. Product support is version/configuration dependent;
// inclusion is not an endorsement or an independent technical verification.
const vendors: Vendor[] = [
  {
    name: "Amazon Web Services",
    product: "AWS KMS and selected AWS network services",
    categories: ["Cloud KMS", "TLS / Network", "PKI / Certificates"],
    description: "AWS publishes post-quantum migration guidance and documents PQC capabilities across selected services. Confirm regional availability and the exact service integration.",
    capabilities: ["ML-KEM", "Hybrid key exchange (selected services)", "PQC migration guidance"],
    website: "https://aws.amazon.com/security/post-quantum-cryptography/",
    evidenceNote: "AWS post-quantum cryptography documentation",
  },
  {
    name: "Google Cloud",
    product: "Cloud KMS and cloud infrastructure",
    categories: ["Cloud KMS", "PQC Software"],
    description: "Google Cloud publishes a PQC roadmap and documents standardized post-quantum algorithm support in selected key-management workflows.",
    capabilities: ["ML-KEM", "ML-DSA", "SLH-DSA"],
    website: "https://cloud.google.com/",
    evidenceNote: "Google Cloud PQC roadmap; verify product scope",
  },
  {
    name: "Cloudflare",
    product: "Cloudflare network and edge platform",
    categories: ["TLS / Network", "PQC Software"],
    description: "Cloudflare has published work on post-quantum protection for internet connections and cryptographic software. Confirm current availability for the chosen plan and hostname.",
    capabilities: ["Post-quantum TLS work", "Cryptographic libraries"],
    website: "https://www.cloudflare.com/",
    evidenceNote: "Cloudflare technical publications; plan-specific support must be checked",
  },
  {
    name: "Fastly",
    product: "Fastly edge cloud platform",
    categories: ["TLS / Network"],
    description: "An edge delivery and security provider to evaluate for TLS termination, certificate operations and PQC roadmap fit.",
    capabilities: ["Edge TLS", "CDN / application delivery"],
    website: "https://www.fastly.com/",
    evidenceNote: "Provider discovery entry; request current PQC feature documentation",
  },
  {
    name: "Thales",
    product: "Luna HSM portfolio",
    categories: ["HSM", "Cloud KMS"],
    description: "Thales provides hardware security modules and key-management products. Validate PQC algorithm availability against the exact model, firmware and certification scope.",
    capabilities: ["HSM", "Key management", "PQC roadmap"],
    website: "https://cpl.thalesgroup.com/",
    evidenceNote: "Vendor product portfolio; confirm exact PQC support",
  },
  {
    name: "Entrust",
    product: "nShield HSM and digital trust products",
    categories: ["HSM", "PKI / Certificates", "CBOM / Audit"],
    description: "Entrust offers HSM and PKI products relevant to cryptographic modernization and migration planning.",
    capabilities: ["HSM", "PKI", "Certificate lifecycle"],
    website: "https://www.entrust.com/",
    evidenceNote: "Vendor product portfolio; confirm supported algorithms and versions",
  },
  {
    name: "Utimaco",
    product: "u.trust General Purpose HSM",
    categories: ["HSM"],
    description: "Utimaco offers general-purpose HSM products and a PQC-focused application package for supported platforms.",
    capabilities: ["HSM", "PQC application package"],
    website: "https://utimaco.com/",
    evidenceNote: "Vendor product information; verify model and firmware requirements",
  },
  {
    name: "Crypto4A",
    product: "QxHSM and QxEDGE",
    categories: ["HSM"],
    description: "Crypto4A develops hardware security platforms positioned around crypto-agility and post-quantum transition needs.",
    capabilities: ["HSM / HSP", "Crypto-agility"],
    website: "https://crypto4a.com/",
    evidenceNote: "Vendor product information; confirm validation status",
  },
  {
    name: "DigiCert",
    product: "Digital trust and certificate lifecycle solutions",
    categories: ["PKI / Certificates"],
    description: "DigiCert provides certificate and digital-trust infrastructure relevant to PKI modernization. Public-Web PKI migration timelines and private PKI use cases differ.",
    capabilities: ["PKI", "Certificate lifecycle", "Digital trust"],
    website: "https://www.digicert.com/",
    evidenceNote: "Vendor product portfolio; ask for current PQC deployment scope",
  },
  {
    name: "CryptoNext Security",
    product: "PQC software and crypto-agility tools",
    categories: ["PQC Software", "CBOM / Audit"],
    description: "CryptoNext focuses on post-quantum cryptographic software and tools intended to support discovery and migration programs.",
    capabilities: ["PQC software library", "Cryptographic discovery", "Crypto-agility"],
    website: "https://www.cryptonext-security.com/",
    evidenceNote: "Vendor product information; verify algorithm and platform coverage",
  },
  {
    name: "PQShield",
    product: "Post-quantum software and hardware IP",
    categories: ["PQC Software", "HSM"],
    description: "PQShield develops post-quantum cryptography software and hardware IP for integration into products and embedded systems.",
    capabilities: ["PQC software", "Hardware IP"],
    website: "https://pqshield.com/",
    evidenceNote: "Vendor product information; verify supported standards and licensing",
  },
  {
    name: "SandboxAQ",
    product: "AQtive Guard and quantum-safe security solutions",
    categories: ["CBOM / Audit", "PQC Software"],
    description: "SandboxAQ offers cryptographic management and quantum-safe security solutions intended to help organizations understand and manage cryptographic exposure.",
    capabilities: ["Cryptographic inventory", "Risk analysis", "Migration planning"],
    website: "https://www.sandboxaq.com/",
    evidenceNote: "Vendor product information; confirm current product packaging",
  },
];

const categoryDescriptions: Record<Exclude<Category, "All">, string> = {
  "Cloud KMS": "Managed key generation, storage and cryptographic operations in cloud environments.",
  "TLS / Network": "Edge, CDN and network services where TLS negotiation and migration matter.",
  "HSM": "Hardware-backed key protection and cryptographic modules.",
  "CBOM / Audit": "Cryptographic discovery, inventory, risk assessment and migration visibility.",
  "PKI / Certificates": "Certificate authorities, PKI infrastructure and certificate lifecycle management.",
  "PQC Software": "Libraries, SDKs and integration components implementing post-quantum algorithms.",
};

export default function VendorsPage() {
  const [category, setCategory] = useState<Category>("All");
  const [query, setQuery] = useState("");

  const filteredVendors = useMemo(() => {
    const term = query.trim().toLowerCase();
    return vendors.filter((vendor) => {
      const matchesCategory = category === "All" || vendor.categories.includes(category);
      const searchable = [
        vendor.name, vendor.product, vendor.description,
        ...vendor.categories, ...vendor.capabilities
      ].join(" ").toLowerCase();
      return matchesCategory && (!term || searchable.includes(term));
    });
  }, [category, query]);

  return (
    <div className="min-h-screen">
      <section className="border-b border-white/[0.07] bg-white/[0.02]">
        <div className="site-container py-16 sm:py-20">
          <p className="eyebrow mb-4">PQC ecosystem directory</p>
          <h1 className="max-w-3xl text-4xl font-semibold tracking-tight sm:text-5xl">
            Find building blocks for your <span className="text-emerald-300">PQC migration.</span>
          </h1>
          <p className="mt-5 max-w-2xl text-base leading-8 text-slate-400">
            Explore providers across cloud key management, TLS and network security,
            HSMs, cryptographic inventory, PKI and post-quantum software.
          </p>
          <div className="mt-8 flex flex-wrap gap-3 text-xs text-slate-400">
            <span className="rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2">{vendors.length} initial listings</span>
            <span className="rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2">6 categories</span>
            <span className="rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2">Official provider links</span>
          </div>
        </div>
      </section>

      <section className="site-container py-12">
        <div className="mb-6 flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
          <div>
            <p className="eyebrow mb-2">Explore providers</p>
            <h2 className="text-2xl font-semibold">Vendor directory</h2>
            <p className="mt-2 text-sm text-slate-400">Search by provider, product or capability.</p>
          </div>
          <label className="relative block w-full lg:max-w-sm">
            <span className="sr-only">Search vendors</span>
            <Search size={17} className="pointer-events-none absolute left-4 top-1/2 -translate-y-1/2 text-slate-500" />
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search vendors or capabilities..."
              className="w-full rounded-xl border border-white/10 bg-[#0b1220] py-3.5 pl-11 pr-4 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-emerald-400/50"
            />
          </label>
        </div>

        <div className="mb-7 flex gap-2 overflow-x-auto pb-2">
          {categories.map(({ label, Icon }) => {
            const selected = category === label;
            return (
              <button key={label} type="button" onClick={() => setCategory(label)}
                aria-pressed={selected}
                className={`inline-flex shrink-0 items-center gap-2 rounded-xl border px-4 py-2.5 text-xs font-semibold transition ${
                  selected ? "border-emerald-400/40 bg-emerald-400/10 text-emerald-300" :
                  "border-white/10 bg-white/[0.025] text-slate-400 hover:text-slate-200"
                }`}>
                <Icon size={15} />{label}
              </button>
            );
          })}
        </div>

        {category !== "All" && (
          <p className="mb-6 text-sm text-slate-500">{categoryDescriptions[category]}</p>
        )}

        <div className="mb-5 flex items-center justify-between text-xs text-slate-500">
          <span>{filteredVendors.length} matching {filteredVendors.length === 1 ? "provider" : "providers"}</span>
          {(query || category !== "All") && (
            <button onClick={() => { setQuery(""); setCategory("All"); }}
              className="font-semibold text-emerald-300 hover:text-emerald-200">Clear filters</button>
          )}
        </div>

        {filteredVendors.length ? (
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {filteredVendors.map((vendor) => (
              <article key={vendor.name} className="panel flex h-full flex-col p-6 transition hover:border-emerald-400/25">
                <div className="mb-5 flex items-start justify-between gap-3">
                  <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-emerald-400/15 bg-emerald-400/10 text-emerald-300">
                    <ShieldCheck size={21} />
                  </div>
                  <span className="rounded-full border border-white/10 px-2.5 py-1 text-[10px] text-slate-500">Directory listing</span>
                </div>
                <h3 className="text-lg font-semibold">{vendor.name}</h3>
                <p className="mt-1 text-xs font-medium leading-5 text-emerald-300">{vendor.product}</p>
                <p className="mt-4 flex-1 text-sm leading-7 text-slate-400">{vendor.description}</p>
                <div className="mt-5 flex flex-wrap gap-2">
                  {vendor.capabilities.map((capability) => (
                    <span key={capability} className="rounded-lg border border-white/[0.08] bg-white/[0.025] px-2.5 py-1.5 text-[10px] text-slate-300">{capability}</span>
                  ))}
                </div>
                <div className="mt-5 border-t border-white/[0.08] pt-4">
                  <p className="mb-3 text-[10px] leading-5 text-slate-600">Reference: {vendor.evidenceNote}</p>
                  <a href={vendor.website} target="_blank" rel="noopener noreferrer"
                    className="inline-flex items-center gap-2 text-sm font-semibold text-emerald-300 hover:text-emerald-200">
                    Official website <ArrowUpRight size={15} />
                  </a>
                </div>
              </article>
            ))}
          </div>
        ) : (
          <div className="panel px-6 py-16 text-center">
            <Search className="mx-auto mb-4 text-slate-600" size={26} />
            <h3 className="font-semibold">No matching providers</h3>
            <p className="mt-2 text-sm text-slate-500">Try another term or clear the filters.</p>
          </div>
        )}
      </section>

      <section className="site-container pb-12">
        <div className="rounded-2xl border border-amber-300/15 bg-amber-300/[0.035] p-6 sm:p-8">
          <h2 className="font-semibold text-slate-200">Important: verify before procurement</h2>
          <p className="mt-3 text-sm leading-7 text-slate-400">
            Directory inclusion is not an endorsement, certification or independent verification.
            Algorithm support can vary by product, release, region, firmware and configuration.
            Confirm current documentation, interoperability, security validation and lifecycle
            commitments directly with each provider. This is an initial discovery list, not a
            complete market map.
          </p>
        </div>
      </section>

      <section id="get-featured" className="site-container pb-24">
        <div className="rounded-3xl border border-emerald-400/20 bg-gradient-to-br from-emerald-500/[0.12] via-[#0c1823] to-[#0b1220] p-8 sm:p-10">
          <p className="eyebrow mb-3">For PQC solution providers</p>
          <h2 className="text-2xl font-semibold sm:text-3xl">Want your product considered?</h2>
          <p className="mt-4 max-w-2xl text-sm leading-7 text-slate-400">
            To suggest a provider for the directory, contact us through the consultation form.
            Listings are reviewed manually. Any sponsored placement will be labeled and will not imply technical verification.
          </p>
          <Link href="/consultation" className="mt-6 inline-flex items-center gap-2 rounded-xl border border-emerald-400/30 bg-emerald-400/10 px-4 py-3 text-sm font-semibold text-emerald-300 transition hover:bg-emerald-400/20">
            Suggest a provider <ArrowUpRight size={15} />
          </Link>
        </div>
      </section>
    </div>
  );
}
