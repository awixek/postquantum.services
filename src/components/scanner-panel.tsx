"use client";

import { FormEvent, useState } from "react";
import { buildCbom } from "@/lib/cbom";
import type { ProbeObservation } from "@/lib/probe-client";
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  CircleHelp,
  Globe2,
  LoaderCircle,
  LockKeyhole,
  Network,
  Radar,
  ShieldCheck,
} from "lucide-react";

type ScanResponse = {
  domain: string;
  scannedAt: string;
  dns: { addresses: string[]; cname: string[] };
  tls: {
    connected: boolean;
    protocol: string | null;
    cipher: { name: string; version: string; standardName?: string } | null;
    authorized: boolean | null;
    authorizationError: string | null;
    ephemeralKey: { type: string; name?: string; size?: number } | null;
    serverCertificate: {
      subject: string;
      issuer: string;
      validFrom: string;
      validTo: string;
      fingerprint256?: string;
    } | null;
  };
  pqc: {
    hybridKeyExchangeConfirmed: boolean;
    status: "hybrid_pqc_confirmed" | "classical_key_exchange_observed" | "not_verified";
    explanation: string;
  };
  probe: ProbeObservation | null;
  certificateAnalysis: {
    leafDaysRemaining: number | null;
    findings: { id: string; severity: "high" | "medium" | "low" | "info"; title: string; detail: string }[];
  } | null;
  recommendations: { id: string; priority: "high" | "medium" | "low"; title: string; detail: string }[];
  readiness: {
    score: number;
    scoreLabel: string;
    confidence: "low" | "medium" | "high";
    coverage: string;
    classification: string;
    evidence: {
      id: string;
      label: string;
      status: "verified" | "not_observed" | "unsupported" | "inconclusive";
      pointsAwarded: number;
      pointsAvailable: number;
      detail: string;
    }[];
    unknownCount: number;
    methodology: string;
    disclaimer: string;
  };
  limitations: string[];
};

type ScanState = "idle" | "invalid" | "scanning" | "success" | "error";

function normalizeDomain(value: string): string | null {
  const trimmed = value.trim().toLowerCase().replace(/\.$/, "");
  if (!trimmed || /\s/.test(trimmed) || /[/?#@:\\%]/.test(trimmed) || trimmed.includes("://")) return null;
  const labels = trimmed.split(".");
  if (
    labels.length < 2 ||
    labels.some((label) =>
      label.length < 1 ||
      label.length > 63 ||
      !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
    ) ||
    !/^[a-z]{2,63}$/.test(labels[labels.length - 1])
  ) return null;
  return trimmed;
}

function InfoCard({
  icon: Icon,
  label,
  detail,
  value,
}: {
  icon: typeof LockKeyhole;
  label: string;
  detail: string;
  value: string;
}) {
  return (
    <article className="rounded-xl border border-white/[0.08] bg-[#0b1220]/80 p-4">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-emerald-400/[0.08] text-emerald-300">
            <Icon size={17} />
          </span>
          <div>
            <h3 className="text-sm font-semibold">{label}</h3>
            <p className="mt-1 text-[11px] text-slate-500">{detail}</p>
          </div>
        </div>
        <span className="max-w-[48%] break-words text-right text-xs text-slate-300">{value}</span>
      </div>
    </article>
  );
}

export function ScannerPanel() {
  const [domain, setDomain] = useState("");
  const [state, setState] = useState<ScanState>("idle");
  const [result, setResult] = useState<ScanResponse | null>(null);
  const [errorMessage, setErrorMessage] = useState("");

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const valid = normalizeDomain(domain);
    setResult(null);
    setErrorMessage("");

    if (!valid) {
      setState("invalid");
      return;
    }

    setState("scanning");
    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain: valid }),
      });
      const data = await response.json();

      if (!response.ok) {
        throw new Error(typeof data.error === "string" ? data.error : "The scan could not be completed.");
      }

      setResult(data as ScanResponse);
      setState("success");
    } catch (error) {
      setErrorMessage(error instanceof Error ? error.message : "The scan could not be completed.");
      setState("error");
    }
  }

  function handleChange(value: string) {
    setDomain(value);
    if (state !== "idle") setState("idle");
    setResult(null);
    setErrorMessage("");
  }

  function downloadReport() {
    if (!result) return;
    const report = {
      reportTitle: "Post-Quantum Cryptography Endpoint Observation Report",
      reportVersion: "1.0",
      generatedAt: new Date().toISOString(),
      scope: "Single public hostname; external DNS and TLS observation only",
      ...result,
    };
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `pqc-scan-${result.domain}-${result.scannedAt.slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  function downloadCbom() {
    if (!result) return;
    const blob = new Blob([JSON.stringify(buildCbom(result), null, 2)], { type: "application/vnd.cyclonedx+json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `cbom-${result.domain}-${result.scannedAt.slice(0, 10)}.cdx.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  function printReport() {
    if (result) window.print();
  }

  const tlsValue = result?.tls.protocol ?? "Not observed";
  const cipherValue = result?.tls.cipher?.name ?? "Not observed";
  const keyValue = result?.tls.ephemeralKey
    ? `${result.tls.ephemeralKey.type}${result.tls.ephemeralKey.name ? ` · ${result.tls.ephemeralKey.name}` : ""}`
    : "Not exposed by probe";
  const pqcValue = !result
    ? "Not verified"
    : result.pqc.status === "hybrid_pqc_confirmed"
      ? `Hybrid PQC confirmed${result.probe ? ` · ${result.probe.negotiatedGroup}` : ""}`
      : result.pqc.status === "classical_key_exchange_observed"
        ? `Classical only${result.probe ? ` · ${result.probe.negotiatedGroup}` : ""}`
        : "Not verified";
  const edgeValue = result?.dns.cname.length ? result.dns.cname[0] : "Not identified";

  return (
    <section id="scanner" className="site-container scroll-mt-28 pb-24">
      <div className="mx-auto max-w-3xl">
        <div className="mb-8 text-center">
          <p className="eyebrow mb-3">PQC readiness scanner</p>
          <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">
            Check the cryptographic signals your website exposes
          </h2>
          <p className="mx-auto mt-4 max-w-xl text-sm leading-7 text-slate-400">
            Run a limited external DNS and TLS inspection against a public hostname.
          </p>
        </div>

        <div className="panel p-4 shadow-2xl shadow-emerald-950/20 sm:p-6">
          <form onSubmit={handleSubmit} noValidate>
            <label htmlFor="scan-domain" className="mb-2 block text-xs font-semibold tracking-wide text-slate-300">
              PUBLIC DOMAIN
            </label>
            <div className="flex flex-col gap-3 sm:flex-row">
              <div className="relative min-w-0 flex-1">
                <Globe2 size={17} className="pointer-events-none absolute left-4 top-1/2 -translate-y-1/2 text-slate-500" />
                <input
                  id="scan-domain"
                  name="domain"
                  type="text"
                  inputMode="url"
                  autoComplete="url"
                  spellCheck={false}
                  value={domain}
                  onChange={(event) => handleChange(event.target.value)}
                  placeholder="example.com"
                  aria-invalid={state === "invalid"}
                  aria-describedby="domain-help domain-error"
                  className="w-full rounded-xl border border-white/10 bg-[#070b14] py-4 pl-11 pr-4 text-sm text-white outline-none transition placeholder:text-slate-600 focus:border-emerald-400/60 focus:ring-2 focus:ring-emerald-400/10"
                />
              </div>
              <button
                type="submit"
                disabled={state === "scanning"}
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-emerald-500 px-6 py-4 text-sm font-semibold text-[#04110d] transition hover:bg-emerald-400 disabled:cursor-wait disabled:opacity-70"
              >
                {state === "scanning" ? <><LoaderCircle size={16} className="animate-spin" /> Scanning</> : <>Scan domain <ArrowRight size={16} /></>}
              </button>
            </div>
            <p id="domain-help" className="mt-3 text-xs text-slate-500">
              Enter a hostname only, such as example.com. Only scan domains you own or are authorized to assess.
            </p>
            {state === "invalid" && (
              <p id="domain-error" role="alert" className="mt-3 flex items-center gap-2 text-xs text-rose-300">
                <AlertCircle size={14} /> Enter a valid hostname, for example example.com.
              </p>
            )}
          </form>

          {state === "scanning" && (
            <div role="status" className="mt-5 flex items-center gap-3 rounded-xl border border-emerald-300/20 bg-emerald-300/[0.05] p-4 text-sm text-emerald-100">
              <LoaderCircle size={18} className="animate-spin text-emerald-300" />
              Resolving public DNS and negotiating a TLS connection…
            </div>
          )}

          {state === "error" && (
            <div role="alert" className="mt-5 flex items-start gap-3 rounded-xl border border-rose-300/20 bg-rose-300/[0.05] p-4">
              <AlertCircle size={18} className="mt-0.5 shrink-0 text-rose-300" />
              <div>
                <p className="text-sm font-semibold text-rose-100">Scan could not be completed</p>
                <p className="mt-1 text-xs leading-6 text-slate-400">{errorMessage}</p>
              </div>
            </div>
          )}

          {state === "success" && result && (
            <div role="status" className="mt-5 rounded-xl border border-emerald-300/20 bg-emerald-300/[0.05] p-4">
              <div className="flex items-center gap-2 text-sm font-semibold text-emerald-100">
                <CheckCircle2 size={17} /> TLS connection observed for {result.domain}
              </div>
              <p className="mt-1 text-xs leading-6 text-slate-400">
                Completed {new Date(result.scannedAt).toLocaleString()} · {result.dns.addresses.length} DNS address(es) checked
              </p>
            </div>
          )}
        </div>

        <div className="mt-5 grid gap-3 sm:grid-cols-2">
          <InfoCard icon={LockKeyhole} label="TLS protocol" detail="Negotiated protocol" value={tlsValue} />
          <InfoCard icon={Network} label="Cipher suite" detail="Negotiated cipher" value={cipherValue} />
          <InfoCard icon={ShieldCheck} label="PQC key exchange" detail="Hybrid group verification" value={pqcValue} />
          <InfoCard icon={Globe2} label="DNS / edge signal" detail="CNAME observation" value={edgeValue} />
        </div>

        {result && (
          <div className="mt-5 space-y-4" id="scan-report">
            <div className="flex flex-wrap items-center justify-between gap-3 print:hidden">
              <div>
                <p className="text-sm font-semibold text-white">Your scan report is ready</p>
                <p className="mt-1 text-xs text-slate-500">Export the raw evidence as JSON or use your browser&apos;s print dialog to save a PDF.</p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button type="button" onClick={downloadReport} className="rounded-lg border border-emerald-300/30 px-4 py-2.5 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-300/10">
                  Download JSON
                </button>
                <button type="button" onClick={downloadCbom} className="rounded-lg border border-sky-300/30 px-4 py-2.5 text-xs font-semibold text-sky-200 transition hover:bg-sky-300/10">
                  Download CBOM
                </button>
                <button type="button" onClick={printReport} className="rounded-lg border border-white/15 px-4 py-2.5 text-xs font-semibold text-slate-200 transition hover:bg-white/5">
                  Print / Save PDF
                </button>
              </div>
            </div>
            <div className="hidden print:block">
              <h1 className="text-xl font-bold text-black">PQC Endpoint Observation Report</h1>
              <p className="mt-1 text-sm text-black">Domain: {result.domain} · Scanned: {new Date(result.scannedAt).toLocaleString()}</p>
              <p className="mt-2 text-xs text-black">Scope: One public hostname, observed from the scanner&apos;s network location. This is not an organization-wide audit or compliance certification.</p>
            </div>
            <div className="rounded-xl border border-white/[0.08] bg-[#0b1220]/80 p-5">
              <h3 className="flex items-center gap-2 text-sm font-semibold">
                <Radar size={16} className="text-emerald-300" /> Technical observations
              </h3>
              <dl className="mt-4 grid gap-3 text-xs sm:grid-cols-2">
                <div><dt className="text-slate-500">Resolved addresses</dt><dd className="mt-1 break-all text-slate-200">{result.dns.addresses.join(", ")}</dd></div>
                <div><dt className="text-slate-500">Certificate authorized</dt><dd className="mt-1 text-slate-200">{result.tls.authorized === null ? "Unknown" : result.tls.authorized ? "Yes" : "No"}</dd></div>
                <div><dt className="text-slate-500">Ephemeral key info</dt><dd className="mt-1 text-slate-200">{keyValue}</dd></div>
                <div><dt className="text-slate-500">Certificate subject</dt><dd className="mt-1 break-words text-slate-200">{result.tls.serverCertificate?.subject ?? "Not available"}</dd></div>
              </dl>
              {result.tls.authorizationError && (
                <p className="mt-4 text-xs text-amber-200">Certificate validation note: {result.tls.authorizationError}</p>
              )}
            </div>
            <div className="rounded-xl border border-emerald-300/15 bg-[#0b1220]/90 p-5">
              <div className="flex flex-wrap items-end justify-between gap-3">
                <div>
                  <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">Provisional endpoint signal score</p>
                  <p className="mt-2 text-4xl font-semibold tracking-tight text-white">{result.readiness.score}<span className="text-lg text-slate-500">/100</span></p>
                </div>
                <div className="text-right text-xs text-slate-400">
                  <p>Confidence: <span className="font-semibold capitalize text-amber-200">{result.readiness.confidence}</span></p>
                  <p className="mt-1">Unknown checks: {result.readiness.unknownCount}</p>
                </div>
              </div>
              <div className="mt-4 h-2 overflow-hidden rounded-full bg-white/10">
                <div className="h-full rounded-full bg-emerald-400" style={{ width: `${result.readiness.score}%` }} />
              </div>
              <p className="mt-3 text-xs leading-6 text-slate-400">{result.readiness.disclaimer}</p>
              <h3 className="mt-5 text-sm font-semibold text-slate-100">Evidence breakdown</h3>
              <ul className="mt-3 space-y-3">
                {result.readiness.evidence.map((item) => (
                  <li key={item.id} className="rounded-lg border border-white/[0.07] bg-white/[0.02] p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-medium text-slate-200">{item.label}</span>
                      <span className={`text-[11px] font-semibold uppercase tracking-wide ${
                        item.status === "verified" ? "text-emerald-300" :
                        item.status === "not_observed" ? "text-amber-200" : "text-slate-400"
                      }`}>{item.status.replaceAll("_", " ")} · {item.pointsAwarded}/{item.pointsAvailable}</span>
                    </div>
                    <p className="mt-2 text-xs leading-5 text-slate-400">{item.detail}</p>
                  </li>
                ))}
              </ul>
              <p className="mt-4 text-[11px] leading-5 text-slate-500">{result.readiness.methodology}</p>
            </div>
            <div className="rounded-xl border border-amber-300/20 bg-amber-300/[0.045] p-5">
              <h3 className="text-sm font-semibold text-amber-100">Post-quantum status: {result.pqc.status.replaceAll("_", " ")}</h3>
              <p className="mt-2 text-xs leading-6 text-slate-300">{result.pqc.explanation}</p>
            </div>
            {result.probe && result.probe.chain.length > 0 && (
              <div className="rounded-xl border border-white/[0.08] bg-[#0b1220]/80 p-5">
                <h3 className="text-sm font-semibold">Certificate chain</h3>
                <p className="mt-1 text-[11px] text-slate-500">
                  {result.probe.verification.trusted ? "Chain verified against system roots." : `Chain did not verify${result.probe.verification.error ? `: ${result.probe.verification.error}` : "."}`}
                </p>
                <ul className="mt-3 space-y-2">
                  {result.probe.chain.map((cert, index) => (
                    <li key={`${cert.subject}-${index}`} className="rounded-lg border border-white/[0.07] bg-white/[0.02] p-3 text-xs leading-5 text-slate-400">
                      <span className="font-medium text-slate-200">{cert.subject}</span>
                      <br />
                      {cert.signatureAlgorithm} · {cert.publicKeyDetail ?? cert.publicKeyAlgorithm} · issued by {cert.issuer}
                      {cert.quantumVulnerable ? " · classical (quantum-vulnerable)" : ""}
                    </li>
                  ))}
                </ul>
                {result.certificateAnalysis && result.certificateAnalysis.findings.length > 0 && (
                  <ul className="mt-3 space-y-2">
                    {result.certificateAnalysis.leafDaysRemaining !== null && (
                      <li className="text-[11px] text-slate-500">Leaf certificate expires in {result.certificateAnalysis.leafDaysRemaining} day(s).</li>
                    )}
                    {result.certificateAnalysis.findings.map((finding) => (
                      <li key={finding.id} className="rounded-lg border border-white/[0.07] p-3 text-xs leading-5 text-slate-400">
                        <span className="mr-2 rounded bg-white/10 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-slate-200">{finding.severity}</span>
                        <span className="font-medium text-slate-200">{finding.title}</span>
                        <br />
                        {finding.detail}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
            {result.recommendations.length > 0 && (
              <div className="rounded-xl border border-white/[0.08] bg-[#0b1220]/80 p-5">
                <h3 className="text-sm font-semibold">Recommended next steps</h3>
                <ol className="mt-3 space-y-2">
                  {result.recommendations.map((item) => (
                    <li key={item.id} className="rounded-lg border border-white/[0.07] bg-white/[0.02] p-3 text-xs leading-5 text-slate-400">
                      <span className="mr-2 rounded bg-white/10 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-slate-200">{item.priority}</span>
                      <span className="font-medium text-slate-200">{item.title}</span>
                      <br />
                      {item.detail}
                    </li>
                  ))}
                </ol>
              </div>
            )}
            <div className="rounded-xl border border-white/[0.08] bg-[#0b1220]/80 p-5">
              <h3 className="text-sm font-semibold">Scan limitations</h3>
              <ul className="mt-3 list-disc space-y-2 pl-5 text-xs leading-6 text-slate-400">
                {result.limitations.map((limitation) => <li key={limitation}>{limitation}</li>)}
              </ul>
            </div>
          </div>
        )}

        <div className="mt-5 flex items-start gap-2 rounded-xl border border-white/[0.07] bg-white/[0.02] p-4 text-xs leading-6 text-slate-500">
          <CircleHelp size={15} className="mt-0.5 shrink-0" />
          A public TLS probe can only report what it observes from the scan server&apos;s network location. It cannot certify internal systems,
          stored data, every hostname, or organization-wide compliance.
        </div>
      </div>
    </section>
  );
}
