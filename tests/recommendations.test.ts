import { describe, expect, it } from "vitest";
import { buildRecommendations, detectProvider } from "../src/lib/recommendations";
import type { ProbeObservation } from "../src/lib/probe-client";

function probe(overrides: Partial<ProbeObservation> = {}): ProbeObservation {
  return {
    address: "93.184.216.34:443",
    probedAt: "2026-12-12T00:00:00Z",
    durationMs: 100,
    tlsVersion: "TLS 1.3",
    negotiatedGroup: "x25519",
    groupId: "0x001d",
    hybrid: false,
    classification: "classical_key_exchange_observed",
    hybridOnlyHandshake: { attempted: true, succeeded: false },
    verification: { trusted: true },
    chain: [],
    notes: [],
    ...overrides,
  };
}

const ids = (items: ReturnType<typeof buildRecommendations>) => items.map((i) => i.id);

describe("detectProvider", () => {
  it("only trusts CNAMEs that point at a known CDN", () => {
    expect(detectProvider(["d111.cloudfront.net."])).toBe("cloudfront");
    expect(detectProvider(["example.com.cdn.cloudflare.net"])).toBe("cloudflare");
    expect(detectProvider(["evil-cloudfront.net.example.org"])).toBeNull();
    expect(detectProvider([])).toBeNull();
  });
});

describe("buildRecommendations", () => {
  it("asks to re-run when the probe is unavailable", () => {
    const r = buildRecommendations({ cnames: [], probe: null, certificateAnalysis: null });
    expect(ids(r)).toContain("rerun-probe");
    expect(ids(r)).not.toContain("enable-hybrid-kex");
  });

  it("tells a TLS 1.2 endpoint to enable TLS 1.3 first", () => {
    const r = buildRecommendations({ cnames: [], probe: probe({ tlsVersion: "TLS 1.2" }), certificateAnalysis: null });
    expect(r[0].id).toBe("enable-tls13");
    expect(r[0].priority).toBe("high");
  });

  it("separates 'supports but does not prefer' from 'does not support' hybrid", () => {
    const prefers = buildRecommendations({
      cnames: [],
      probe: probe({ hybridOnlyHandshake: { attempted: true, succeeded: true } }),
      certificateAnalysis: null,
    });
    expect(ids(prefers)).toContain("prefer-hybrid-group");
    expect(ids(prefers)).not.toContain("enable-hybrid-kex");

    const lacks = buildRecommendations({ cnames: [], probe: probe(), certificateAnalysis: null });
    expect(ids(lacks)).toContain("enable-hybrid-kex");
  });

  it("adds provider-specific text only when a CDN CNAME is observed", () => {
    const cf = buildRecommendations({ cnames: ["x.cloudfront.net"], probe: probe(), certificateAnalysis: null });
    expect(cf.find((i) => i.id === "enable-hybrid-kex")?.detail).toContain("CloudFront");
    const generic = buildRecommendations({ cnames: [], probe: probe(), certificateAnalysis: null });
    expect(generic.find((i) => i.id === "enable-hybrid-kex")?.detail).toContain("OpenSSL 3.5");
  });

  it("keeps a hybrid endpoint's advice low priority and sorts high priority first", () => {
    const ok = buildRecommendations({
      cnames: [],
      probe: probe({ hybrid: true, negotiatedGroup: "X25519MLKEM768", classification: "hybrid_pqc_confirmed" }),
      certificateAnalysis: null,
    });
    expect(ok.find((i) => i.id === "keep-hybrid")?.priority).toBe("low");

    const mixed = buildRecommendations({
      cnames: [],
      probe: probe(),
      certificateAnalysis: {
        leafDaysRemaining: 3,
        findings: [{ id: "leaf-expiring-soon", severity: "high", title: "t", detail: "d" }],
      },
    });
    const priorities = mixed.map((i) => i.priority);
    expect(priorities).toEqual([...priorities].sort((a, b) => ({ high: 0, medium: 1, low: 2 }[a] - { high: 0, medium: 1, low: 2 }[b])));
    expect(ids(mixed)).toContain("cert-leaf-expiring-soon");
  });
});
