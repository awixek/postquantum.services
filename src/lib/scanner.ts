import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";
import { assessReadiness, type ReadinessAssessment } from "./readiness";
import { runTlsProbe, type ProbeObservation } from "./probe-client";
import { analyzeCertificateChain, type CertificateAnalysis } from "./cert-analysis";
import { buildRecommendations, type Recommendation } from "./recommendations";

export type ScanErrorCode =
  | "INVALID_DOMAIN"
  | "DNS_NOT_FOUND"
  | "UNSAFE_DESTINATION"
  | "TLS_CONNECTION_FAILED"
  | "SCAN_TIMEOUT";

export class ScanError extends Error {
  constructor(
    public readonly code: ScanErrorCode,
    message: string,
    public readonly status: number,
  ) {
    super(message);
    this.name = "ScanError";
  }
}

export type ScanResult = {
  domain: string;
  scannedAt: string;
  dns: {
    addresses: string[];
    cname: string[];
  };
  tls: {
    connected: boolean;
    protocol: string | null;
    cipher: {
      name: string;
      version: string;
      standardName?: string;
    } | null;
    authorized: boolean | null;
    authorizationError: string | null;
    ephemeralKey: {
      type: string;
      name?: string;
      size?: number;
    } | null;
    serverCertificate: {
      subject: string;
      issuer: string;
      validFrom: string;
      validTo: string;
      subjectAltName?: string;
      fingerprint256?: string;
    } | null;
  };
  pqc: {
    hybridKeyExchangeConfirmed: boolean;
    status: "hybrid_pqc_confirmed" | "classical_key_exchange_observed" | "not_verified";
    explanation: string;
  };
  /** Observation from the dedicated TLS probe, or null when the probe is not configured or unavailable. */
  probe: ProbeObservation | null;
  /** Hygiene and quantum-exposure findings for the probe-observed certificate chain (not scored). */
  certificateAnalysis: CertificateAnalysis | null;
  recommendations: Recommendation[];
  readiness: ReadinessAssessment;
  limitations: string[];
};

const MAX_ADDRESSES = 8;
const CONNECT_TIMEOUT_MS = 6_000;
const TOTAL_TIMEOUT_MS = 9_000;
const HTTPS_PORT = 443;

export function normalizeHostname(input: unknown): string {
  if (typeof input !== "string") {
    throw new ScanError("INVALID_DOMAIN", "A domain name is required.", 400);
  }

  const host = input.trim().toLowerCase().replace(/\.$/, "");
  if (
    host.length < 3 ||
    host.length > 253 ||
    host.includes("://") ||
    /[\s/?#@:\\%]/.test(host) ||
    net.isIP(host) !== 0
  ) {
    throw new ScanError("INVALID_DOMAIN", "Enter a valid hostname, such as example.com.", 400);
  }

  const labels = host.split(".");
  if (
    labels.length < 2 ||
    labels.some((label) =>
      label.length < 1 ||
      label.length > 63 ||
      !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
    ) ||
    !/^[a-z]{2,63}$/.test(labels[labels.length - 1])
  ) {
    throw new ScanError("INVALID_DOMAIN", "Enter a valid public hostname, such as example.com.", 400);
  }

  return host;
}

const blocked = new net.BlockList();

// IPv4 special-use, private, loopback, link-local, documentation, multicast and reserved ranges.
for (const [subnet, prefix] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.168.0.0", 16],
  ["192.88.99.0", 24], // deprecated 6to4 relay anycast
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
] as const) {
  blocked.addSubnet(subnet, prefix, "ipv4");
}

// IPv6 special-use, loopback, unique-local, link-local, multicast and documentation ranges.
for (const [subnet, prefix] of [
  ["::", 96], // unspecified, loopback and deprecated IPv4-compatible addresses
  ["64:ff9b::", 96], // NAT64: can embed any IPv4 address, including private ones
  ["64:ff9b:1::", 48],
  ["100::", 64],
  ["2001::", 23], // IETF protocol assignments, includes Teredo (2001::/32)
  ["2001:db8::", 32],
  ["2002::", 16], // 6to4: embeds an IPv4 address
  ["3fff::", 20], // documentation (RFC 9637)
  ["fc00::", 7],
  ["fe80::", 10],
  ["ff00::", 8],
] as const) {
  blocked.addSubnet(subnet, prefix, "ipv6");
}

/** Exported for tests. Fails closed: anything that is not a valid public IP returns false. */
export function isPublicAddress(address: string): boolean {
  const family = net.isIP(address);
  if (family === 4) return !blocked.check(address, "ipv4");
  if (family === 6) {
    // Reject IPv4-mapped IPv6 so it cannot bypass IPv4 range checks.
    if (address.toLowerCase().startsWith("::ffff:")) return false;
    return !blocked.check(address, "ipv6");
  }
  return false;
}

async function resolvePublicAddresses(host: string): Promise<{ addresses: string[]; cname: string[] }> {
  let records: Array<{ address: string; family: number }>;
  try {
    records = await dns.lookup(host, { all: true, verbatim: true });
  } catch {
    throw new ScanError("DNS_NOT_FOUND", "The hostname could not be resolved.", 422);
  }

  const unique = [...new Set(records.map((record) => record.address))].slice(0, MAX_ADDRESSES);
  if (unique.length === 0) {
    throw new ScanError("DNS_NOT_FOUND", "The hostname has no usable address records.", 422);
  }

  // Fail closed if any returned address is non-public; do not pick a public
  // answer from a mixed public/private DNS response.
  if (unique.some((address) => !isPublicAddress(address))) {
    throw new ScanError("UNSAFE_DESTINATION", "The hostname resolves to a non-public or restricted address.", 400);
  }

  let cname: string[] = [];
  try {
    cname = await dns.resolveCname(host);
  } catch {
    // CNAME absence is normal; the A/AAAA lookup above is authoritative for connecting.
  }

  return { addresses: unique, cname: cname.slice(0, 5) };
}

type TlsObservation = ScanResult["tls"];

function inspectTls(host: string, address: string): Promise<TlsObservation> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (callback: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      callback();
    };

    const rawSocket = net.connect({
      host: address,
      port: HTTPS_PORT,
      family: net.isIP(address),
    });

    const timer = setTimeout(() => {
      rawSocket.destroy();
      finish(() => reject(new ScanError("SCAN_TIMEOUT", "The TLS connection timed out.", 504)));
    }, CONNECT_TIMEOUT_MS);

    rawSocket.once("error", () => {
      finish(() => reject(new ScanError("TLS_CONNECTION_FAILED", "A secure TLS connection could not be established.", 502)));
    });

    rawSocket.once("connect", () => {
      // The TCP socket is pinned to the validated DNS address. TLS SNI still
      // uses the hostname, preventing a second DNS resolution during connect.
      const secureSocket = tls.connect({
        socket: rawSocket,
        servername: host,
        minVersion: "TLSv1.2",
        rejectUnauthorized: false,
      });

      secureSocket.once("secureConnect", () => {
        const cert = secureSocket.getPeerCertificate();
        const cipher = secureSocket.getCipher();
        const ephemeral = secureSocket.getEphemeralKeyInfo() as
          | { type?: string; name?: string; size?: number }
          | null;
        const observation: TlsObservation = {
          connected: true,
          protocol: secureSocket.getProtocol(),
          cipher: cipher
            ? {
                name: cipher.name,
                version: cipher.version,
                ...(cipher.standardName ? { standardName: cipher.standardName } : {}),
              }
            : null,
          authorized: secureSocket.authorized,
          authorizationError: secureSocket.authorizationError
            ? String(secureSocket.authorizationError).slice(0, 180)
            : null,
          ephemeralKey: ephemeral
            ? {
                type: ephemeral.type ?? "unknown",
                ...(ephemeral.name ? { name: ephemeral.name } : {}),
                ...(typeof ephemeral.size === "number" ? { size: ephemeral.size } : {}),
              }
            : null,
          serverCertificate: cert && Object.keys(cert).length
            ? {
                subject: firstString(cert.subject?.CN),
                issuer: firstString(cert.issuer?.CN),
                validFrom: cert.valid_from,
                validTo: cert.valid_to,
                ...(cert.subjectaltname ? { subjectAltName: cert.subjectaltname.slice(0, 500) } : {}),
                ...(cert.fingerprint256 ? { fingerprint256: cert.fingerprint256 } : {}),
              }
            : null,
        };

        secureSocket.end();
        finish(() => resolve(observation));
      });

      secureSocket.once("error", () => {
        finish(() => reject(new ScanError("TLS_CONNECTION_FAILED", "The remote host rejected the TLS handshake.", 502)));
      });
    });
  });
}

function firstString(value: string | string[] | undefined): string {
  if (Array.isArray(value)) return value[0] ?? "Not provided";
  return value ?? "Not provided";
}

function explainPqc(
  classification: ReadinessAssessment["classification"],
  probe: ProbeObservation | null,
): string {
  if (!probe) {
    return "The dedicated TLS probe was not available for this scan, so hybrid post-quantum key exchange is neither confirmed nor ruled out.";
  }
  if (classification === "hybrid_pqc_confirmed") {
    return `The server negotiated ${probe.negotiatedGroup}, a hybrid post-quantum key exchange, with a probe that offered X25519MLKEM768 first. This protects the session key against harvest-now-decrypt-later capture; it does not make the certificate signatures post-quantum.`;
  }
  if (classification === "classical_key_exchange_observed") {
    return probe.hybridOnlyHandshake.succeeded
      ? `The server negotiated the classical group ${probe.negotiatedGroup} even though a hybrid group was offered first. It does accept X25519MLKEM768 when that is the only option, so hybrid support exists but is not preferred on this endpoint.`
      : `The server negotiated the classical group ${probe.negotiatedGroup} when offered X25519MLKEM768 first, and did not complete a hybrid-only handshake. No hybrid post-quantum key exchange was observed on this endpoint.`;
  }
  return "The probe connected but did not report a key-exchange group, so hybrid post-quantum key exchange is neither confirmed nor ruled out.";
}

export async function scanPublicDomain(input: unknown): Promise<ScanResult> {
  const host = normalizeHostname(input);

  // Overall bound includes DNS + TCP + TLS.
  let totalTimer: ReturnType<typeof setTimeout> | undefined;
  const overallTimeout = new Promise<never>((_, reject) => {
    totalTimer = setTimeout(
      () => reject(new ScanError("SCAN_TIMEOUT", "The scan exceeded its time limit.", 504)),
      TOTAL_TIMEOUT_MS,
    );
  });

  try {
    return await Promise.race([
      (async () => {
        const resolved = await resolvePublicAddresses(host);
        // The dedicated probe runs in parallel and never rejects; null means unavailable.
        const probePromise = runTlsProbe(host);
        let tlsObservation: TlsObservation | null = null;
        let lastError: unknown;

        // Connect to one pinned, validated address at a time; cap attempts.
        for (const address of resolved.addresses.slice(0, 2)) {
          try {
            tlsObservation = await inspectTls(host, address);
            break;
          } catch (error) {
            lastError = error;
          }
        }

        if (!tlsObservation) {
          if (lastError instanceof ScanError) throw lastError;
          throw new ScanError("TLS_CONNECTION_FAILED", "A secure TLS connection could not be established.", 502);
        }

        // Node's TLS API cannot expose the negotiated group, so it is only known when the
        // dedicated probe answered. Never infer PQC from TLS version, cipher or ephemeral-key metadata.
        const probe = await probePromise;
        const readiness = assessReadiness({
          protocol: tlsObservation.protocol,
          negotiatedGroup: probe?.negotiatedGroup ?? null,
          hybridOnlyAccepted: probe?.hybridOnlyHandshake.succeeded ?? false,
          certificateChain: probe?.chain,
        });
        const certificateAnalysis = probe ? analyzeCertificateChain(probe.chain, probe.verification) : null;
        const recommendations = buildRecommendations({ cnames: resolved.cname, probe, certificateAnalysis });
        return {
          domain: host,
          scannedAt: new Date().toISOString(),
          dns: resolved,
          tls: tlsObservation,
          pqc: {
            hybridKeyExchangeConfirmed: readiness.classification === "hybrid_pqc_confirmed",
            status: readiness.classification,
            explanation: explainPqc(readiness.classification, probe),
          },
          probe,
          certificateAnalysis,
          recommendations,
          readiness,
          limitations: [
            "This is one external TLS observation from the scan server's network location.",
            "TLS protocol and cipher do not prove post-quantum key exchange.",
            "The probe does not enumerate every edge location, hostname, internal service, certificate or application dependency.",
            probe
              ? "The negotiated group is what the server chose when offered X25519MLKEM768 first; other hostnames, ports and edge locations may behave differently."
              : "The negotiated TLS group and complete certificate-chain signature posture were not observed because the dedicated probe was unavailable.",
            "A successful connection is not a compliance certification or a complete cryptographic inventory.",
          ],
        } satisfies ScanResult;
      })(),
      overallTimeout,
    ]);
  } finally {
    if (totalTimer) clearTimeout(totalTimer);
  }
}
