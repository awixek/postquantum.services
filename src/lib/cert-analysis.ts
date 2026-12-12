import type { ProbeChainCertificate, ProbeObservation } from "./probe-client";

export type FindingSeverity = "high" | "medium" | "low" | "info";

export type CertificateFinding = {
  id: string;
  severity: FindingSeverity;
  title: string;
  detail: string;
};

export type CertificateAnalysis = {
  leafDaysRemaining: number | null;
  findings: CertificateFinding[];
};

const DAY_MS = 86_400_000;
// CA/Browser Forum baseline maximum validity for publicly trusted TLS certificates.
const MAX_PUBLIC_VALIDITY_DAYS = 398;

function parseDate(value: string): number | null {
  const time = Date.parse(value);
  return Number.isFinite(time) ? time : null;
}

function rsaBits(cert: ProbeChainCertificate): number | null {
  const match = /^RSA-(\d+)$/.exec(cert.publicKeyDetail ?? "");
  return match ? Number(match[1]) : null;
}

function weakHash(signatureAlgorithm: string): string | null {
  const upper = signatureAlgorithm.toUpperCase();
  if (upper.includes("MD2") || upper.includes("MD5")) return "MD2/MD5";
  if (upper.includes("SHA1") || upper.includes("SHA-1")) return "SHA-1";
  return null;
}

/**
 * Hygiene and quantum-exposure findings for the certificate chain a TLS probe observed.
 * These findings are informational and do not change the readiness score.
 */
export function analyzeCertificateChain(
  chain: ProbeChainCertificate[],
  verification: ProbeObservation["verification"],
  now: Date = new Date(),
): CertificateAnalysis {
  const findings: CertificateFinding[] = [];
  if (chain.length === 0) {
    return { leafDaysRemaining: null, findings };
  }

  const leaf = chain[0];
  const notBefore = parseDate(leaf.notBefore);
  const notAfter = parseDate(leaf.notAfter);
  let leafDaysRemaining: number | null = null;

  if (notAfter !== null) {
    leafDaysRemaining = Math.floor((notAfter - now.getTime()) / DAY_MS);
    if (leafDaysRemaining < 0) {
      findings.push({
        id: "leaf-expired",
        severity: "high",
        title: "Certificate has expired",
        detail: `The leaf certificate expired ${Math.abs(leafDaysRemaining)} day(s) ago.`,
      });
    } else if (leafDaysRemaining <= 14) {
      findings.push({
        id: "leaf-expiring-soon",
        severity: "high",
        title: "Certificate expires within 14 days",
        detail: `The leaf certificate expires in ${leafDaysRemaining} day(s). Check that automated renewal is working.`,
      });
    } else if (leafDaysRemaining <= 30) {
      findings.push({
        id: "leaf-expiring",
        severity: "medium",
        title: "Certificate expires within 30 days",
        detail: `The leaf certificate expires in ${leafDaysRemaining} day(s).`,
      });
    }
  }

  if (notBefore !== null && notBefore > now.getTime()) {
    findings.push({
      id: "leaf-not-yet-valid",
      severity: "high",
      title: "Certificate is not valid yet",
      detail: "The leaf certificate's validity period starts in the future.",
    });
  }

  if (notBefore !== null && notAfter !== null && verification.trusted) {
    const validityDays = Math.round((notAfter - notBefore) / DAY_MS);
    if (validityDays > MAX_PUBLIC_VALIDITY_DAYS) {
      findings.push({
        id: "leaf-long-validity",
        severity: "low",
        title: "Unusually long certificate lifetime",
        detail: `The certificate is valid for ${validityDays} days, longer than the ${MAX_PUBLIC_VALIDITY_DAYS}-day maximum for publicly trusted TLS certificates.`,
      });
    }
  }

  if (!verification.trusted) {
    findings.push({
      id: "chain-untrusted",
      severity: "high",
      title: "Certificate chain did not verify",
      detail: verification.error
        ? `Verification against system roots failed: ${verification.error}`
        : "Verification against system roots failed.",
    });
  }

  if (chain.length === 1 && !verification.trusted) {
    findings.push({
      id: "no-intermediates",
      severity: "medium",
      title: "Only one certificate was sent",
      detail:
        "The server sent no intermediate certificates. Clients that do not fetch missing intermediates will fail to validate the chain.",
    });
  }

  chain.forEach((cert, index) => {
    const label = index === 0 ? "Leaf certificate" : `Chain certificate ${index + 1}`;

    const bits = rsaBits(cert);
    if (bits !== null && bits < 2048) {
      findings.push({
        id: `weak-rsa-${index}`,
        severity: "high",
        title: `${label} uses a weak RSA key`,
        detail: `${label} (${cert.subject}) uses RSA-${bits}, below the 2048-bit minimum.`,
      });
    }

    const hash = weakHash(cert.signatureAlgorithm);
    if (hash) {
      findings.push({
        id: `weak-hash-${index}`,
        severity: "high",
        title: `${label} is signed with ${hash}`,
        detail: `${label} (${cert.subject}) uses the ${cert.signatureAlgorithm} signature algorithm, which is considered broken for signatures.`,
      });
    }
  });

  const allClassical = chain.every((cert) => cert.quantumVulnerable);
  if (allClassical) {
    const algorithms = [...new Set(chain.map((cert) => cert.publicKeyDetail ?? cert.publicKeyAlgorithm))].join(", ");
    findings.push({
      id: "classical-signatures",
      severity: "info",
      title: "Certificate signatures are classical",
      detail: `Every certificate in the chain uses a classical public-key algorithm (${algorithms}) that a cryptographically relevant quantum computer could break. Post-quantum certificate signatures (ML-DSA) are not yet used by publicly trusted CAs, so this is expected today. Forging a signature requires such a computer to exist at connection time, which makes it less urgent than protecting recorded traffic with a hybrid key exchange.`,
    });
  }

  return { leafDaysRemaining, findings };
}
