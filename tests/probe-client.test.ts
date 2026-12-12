import { describe, expect, it } from "vitest";
import { parseProbeResponse } from "../src/lib/probe-client";
import { assessReadiness } from "../src/lib/readiness";

const valid = {
  host: "example.com",
  address: "93.184.216.34:443",
  probedAt: "2026-12-12T00:00:00Z",
  durationMs: 120,
  tlsVersion: "TLS 1.3",
  negotiatedGroup: "X25519MLKEM768",
  groupId: "0x11ec",
  hybrid: true,
  classification: "hybrid_pqc_confirmed",
  hybridOnlyHandshake: { attempted: true, succeeded: true },
  verification: { trusted: true },
  chain: [
    {
      subject: "example.com",
      issuer: "R11",
      signatureAlgorithm: "SHA256-RSA",
      publicKeyAlgorithm: "RSA",
      publicKeyDetail: "RSA-2048",
      notBefore: "2026-01-01T00:00:00Z",
      notAfter: "2027-01-01T00:00:00Z",
      quantumVulnerable: true,
    },
  ],
  notes: ["note"],
};

describe("parseProbeResponse", () => {
  it("accepts a well-formed response", () => {
    const parsed = parseProbeResponse(valid);
    expect(parsed?.negotiatedGroup).toBe("X25519MLKEM768");
    expect(parsed?.chain).toHaveLength(1);
  });

  it.each([null, undefined, "x", 42, [], {}, { ...valid, classification: "bogus" }, { ...valid, hybrid: "yes" }])(
    "rejects malformed input %#",
    (input) => {
      expect(parseProbeResponse(input)).toBeNull();
    },
  );

  it("bounds oversized strings and drops malformed chain entries", () => {
    const parsed = parseProbeResponse({
      ...valid,
      negotiatedGroup: "g".repeat(500),
      chain: [{ nope: true }, ...valid.chain],
    });
    expect(parsed?.negotiatedGroup.length).toBe(64);
    expect(parsed?.chain).toHaveLength(1);
  });
});

describe("readiness with probe evidence", () => {
  it("recognises a probe-observed hybrid group end to end", () => {
    const probe = parseProbeResponse(valid)!;
    const r = assessReadiness({
      protocol: "TLSv1.3",
      negotiatedGroup: probe.negotiatedGroup,
      certificateChain: probe.chain,
    });
    expect(r.classification).toBe("hybrid_pqc_confirmed");
    expect(r.score).toBe(80);
    expect(r.evidence.find((e) => e.id === "certificate-signature")?.status).toBe("not_observed");
  });

  it("does not award hybrid points for a classical group even if hybrid-only is accepted", () => {
    const r = assessReadiness({ protocol: "TLSv1.3", negotiatedGroup: "x25519", hybridOnlyAccepted: true });
    expect(r.classification).toBe("classical_key_exchange_observed");
    expect(r.evidence.find((e) => e.id === "hybrid-key-exchange")?.pointsAwarded).toBe(0);
    expect(r.evidence.find((e) => e.id === "hybrid-key-exchange")?.detail).toContain("accept");
  });
});
