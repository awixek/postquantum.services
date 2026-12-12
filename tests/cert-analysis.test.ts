import { describe, expect, it } from "vitest";
import { analyzeCertificateChain } from "../src/lib/cert-analysis";
import type { ProbeChainCertificate } from "../src/lib/probe-client";

const NOW = new Date("2026-12-12T00:00:00Z");

function cert(overrides: Partial<ProbeChainCertificate> = {}): ProbeChainCertificate {
  return {
    subject: "example.com",
    issuer: "Example CA",
    signatureAlgorithm: "ECDSA-SHA256",
    publicKeyAlgorithm: "ECDSA",
    publicKeyDetail: "ECDSA P-256",
    notBefore: "2026-11-01T00:00:00Z",
    notAfter: "2027-02-01T00:00:00Z",
    quantumVulnerable: true,
    ...overrides,
  };
}

const trusted = { trusted: true };
const ids = (r: ReturnType<typeof analyzeCertificateChain>) => r.findings.map((f) => f.id);

describe("analyzeCertificateChain", () => {
  it("returns nothing for an empty chain", () => {
    expect(analyzeCertificateChain([], trusted, NOW)).toEqual({ leafDaysRemaining: null, findings: [] });
  });

  it("computes days remaining and only reports the classical-signature note for a healthy chain", () => {
    const r = analyzeCertificateChain([cert(), cert({ subject: "Example CA" })], trusted, NOW);
    expect(r.leafDaysRemaining).toBe(51);
    expect(ids(r)).toEqual(["classical-signatures"]);
    expect(r.findings[0].severity).toBe("info");
  });

  it("flags expired, soon-expiring and not-yet-valid certificates", () => {
    expect(ids(analyzeCertificateChain([cert({ notAfter: "2026-12-01T00:00:00Z" })], trusted, NOW))).toContain("leaf-expired");
    expect(ids(analyzeCertificateChain([cert({ notAfter: "2026-12-20T00:00:00Z" })], trusted, NOW))).toContain("leaf-expiring-soon");
    expect(ids(analyzeCertificateChain([cert({ notAfter: "2027-01-05T00:00:00Z" })], trusted, NOW))).toContain("leaf-expiring");
    expect(ids(analyzeCertificateChain([cert({ notBefore: "2026-12-20T00:00:00Z" })], trusted, NOW))).toContain("leaf-not-yet-valid");
  });

  it("flags weak RSA keys and SHA-1 / MD5 signatures anywhere in the chain", () => {
    const r = analyzeCertificateChain(
      [cert(), cert({ subject: "Old CA", publicKeyDetail: "RSA-1024", publicKeyAlgorithm: "RSA", signatureAlgorithm: "SHA1-RSA" })],
      trusted,
      NOW,
    );
    expect(ids(r)).toEqual(expect.arrayContaining(["weak-rsa-1", "weak-hash-1"]));
    expect(analyzeCertificateChain([cert({ signatureAlgorithm: "MD5-RSA" })], trusted, NOW).findings.some((f) => f.id === "weak-hash-0")).toBe(true);
  });

  it("does not flag RSA-2048 or SHA-256", () => {
    const r = analyzeCertificateChain(
      [cert({ publicKeyDetail: "RSA-2048", publicKeyAlgorithm: "RSA", signatureAlgorithm: "SHA256-RSA" })],
      trusted,
      NOW,
    );
    expect(ids(r)).toEqual(["classical-signatures"]);
  });

  it("reports an unverified chain and a missing-intermediate hint", () => {
    const r = analyzeCertificateChain([cert()], { trusted: false, error: "x509: unknown authority" }, NOW);
    expect(ids(r)).toEqual(expect.arrayContaining(["chain-untrusted", "no-intermediates"]));
    expect(r.findings.find((f) => f.id === "chain-untrusted")?.detail).toContain("unknown authority");
  });

  it("flags lifetimes beyond the public-CA maximum only for trusted chains", () => {
    const long = cert({ notBefore: "2026-01-01T00:00:00Z", notAfter: "2027-12-01T00:00:00Z" });
    expect(ids(analyzeCertificateChain([long], trusted, NOW))).toContain("leaf-long-validity");
    expect(ids(analyzeCertificateChain([long], { trusted: false }, NOW))).not.toContain("leaf-long-validity");
  });

  it("omits the classical-signature note when a non-classical certificate is present", () => {
    const r = analyzeCertificateChain([cert({ quantumVulnerable: false })], trusted, NOW);
    expect(ids(r)).not.toContain("classical-signatures");
  });
});
