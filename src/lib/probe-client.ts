/**
 * Client for the dedicated TLS probe service (see /probe in this repository).
 *
 * The probe is optional: when PQ_PROBE_URL / PQ_PROBE_TOKEN are not configured, or the
 * probe is slow, unreachable or returns something unexpected, this resolves to null and
 * the scanner falls back to "not_verified". It never throws.
 */

export type ProbeChainCertificate = {
  subject: string;
  issuer: string;
  signatureAlgorithm: string;
  publicKeyAlgorithm: string;
  publicKeyDetail?: string;
  notBefore: string;
  notAfter: string;
  quantumVulnerable: boolean;
};

export type ProbeObservation = {
  address: string;
  probedAt: string;
  durationMs: number;
  tlsVersion: string;
  negotiatedGroup: string;
  groupId: string;
  hybrid: boolean;
  classification: "hybrid_pqc_confirmed" | "classical_key_exchange_observed" | "not_verified";
  hybridOnlyHandshake: { attempted: boolean; succeeded: boolean; error?: string };
  verification: { trusted: boolean; error?: string };
  chain: ProbeChainCertificate[];
  notes: string[];
};

const CLASSIFICATIONS = new Set(["hybrid_pqc_confirmed", "classical_key_exchange_observed", "not_verified"]);

function str(value: unknown, max = 200): string | null {
  return typeof value === "string" ? value.slice(0, max) : null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Strictly validates and bounds the probe response. Exported for tests. */
export function parseProbeResponse(data: unknown): ProbeObservation | null {
  if (!isRecord(data)) return null;

  const negotiatedGroup = str(data.negotiatedGroup, 64);
  const classification = str(data.classification, 64);
  const tlsVersion = str(data.tlsVersion, 32);
  const address = str(data.address, 64);
  const groupId = str(data.groupId, 16);
  if (!negotiatedGroup || !classification || !tlsVersion || !address || !groupId) return null;
  if (!CLASSIFICATIONS.has(classification)) return null;
  if (typeof data.hybrid !== "boolean") return null;

  const hybridOnly = isRecord(data.hybridOnlyHandshake) ? data.hybridOnlyHandshake : {};
  const verification = isRecord(data.verification) ? data.verification : {};

  const chain: ProbeChainCertificate[] = [];
  if (Array.isArray(data.chain)) {
    for (const entry of data.chain.slice(0, 6)) {
      if (!isRecord(entry)) continue;
      const subject = str(entry.subject);
      const issuer = str(entry.issuer);
      const signatureAlgorithm = str(entry.signatureAlgorithm, 64);
      const publicKeyAlgorithm = str(entry.publicKeyAlgorithm, 64);
      if (!subject || !issuer || !signatureAlgorithm || !publicKeyAlgorithm) continue;
      const publicKeyDetail = str(entry.publicKeyDetail, 64);
      chain.push({
        subject,
        issuer,
        signatureAlgorithm,
        publicKeyAlgorithm,
        ...(publicKeyDetail ? { publicKeyDetail } : {}),
        notBefore: str(entry.notBefore, 40) ?? "",
        notAfter: str(entry.notAfter, 40) ?? "",
        quantumVulnerable: entry.quantumVulnerable === true,
      });
    }
  }

  const notes = Array.isArray(data.notes)
    ? data.notes.filter((n): n is string => typeof n === "string").slice(0, 6).map((n) => n.slice(0, 300))
    : [];

  const hybridOnlyError = str(hybridOnly.error, 140);
  const verificationError = str(verification.error, 180);

  return {
    address,
    probedAt: str(data.probedAt, 40) ?? "",
    durationMs: typeof data.durationMs === "number" && Number.isFinite(data.durationMs) ? data.durationMs : 0,
    tlsVersion,
    negotiatedGroup,
    groupId,
    hybrid: data.hybrid,
    classification: classification as ProbeObservation["classification"],
    hybridOnlyHandshake: {
      attempted: hybridOnly.attempted === true,
      succeeded: hybridOnly.succeeded === true,
      ...(hybridOnlyError ? { error: hybridOnlyError } : {}),
    },
    verification: {
      trusted: verification.trusted === true,
      ...(verificationError ? { error: verificationError } : {}),
    },
    chain,
    notes,
  };
}

function probeEndpoint(): { url: string; token: string } | null {
  const base = process.env.PQ_PROBE_URL?.trim();
  const token = process.env.PQ_PROBE_TOKEN?.trim();
  if (!base || !token) return null;
  try {
    const url = new URL("/probe", base);
    const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";
    if (url.protocol !== "https:" && !(local && url.protocol === "http:")) return null;
    return { url: url.toString(), token };
  } catch {
    return null;
  }
}

export async function runTlsProbe(host: string, timeoutMs = 7_500): Promise<ProbeObservation | null> {
  const endpoint = probeEndpoint();
  if (!endpoint) return null;

  try {
    const response = await fetch(endpoint.url, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${endpoint.token}` },
      body: JSON.stringify({ host }),
      signal: AbortSignal.timeout(timeoutMs),
      cache: "no-store",
    });
    if (!response.ok) return null;
    return parseProbeResponse(await response.json());
  } catch {
    return null;
  }
}
