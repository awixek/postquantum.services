import { describe, expect, it } from "vitest";
import { buildCbom, type CbomInput } from "../src/lib/cbom";

const base: CbomInput = {
  domain: "example.com",
  scannedAt: "2026-12-12T00:00:00.000Z",
  tls: { protocol: "TLSv1.3", cipher: { name: "TLS_AES_128_GCM_SHA256", standardName: "TLS_AES_128_GCM_SHA256" } },
  probe: {
    address: "93.184.216.34:443",
    probedAt: "2026-12-12T00:00:00Z",
    durationMs: 100,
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
        notBefore: "2026-11-01T00:00:00Z",
        notAfter: "2027-02-01T00:00:00Z",
        quantumVulnerable: true,
      },
    ],
    notes: [],
  },
};

type Component = { "bom-ref": string; name: string; cryptoProperties: { assetType: string; algorithmProperties?: Record<string, unknown> } };

describe("buildCbom", () => {
  it("describes the protocol, negotiated hybrid group and certificate chain", () => {
    const bom = buildCbom(base, "11111111-1111-4111-8111-111111111111") as { components: Component[]; serialNumber: string; specVersion: string };
    expect(bom.specVersion).toBe("1.6");
    expect(bom.serialNumber).toBe("urn:uuid:11111111-1111-4111-8111-111111111111");
    const group = bom.components.find((c) => c.name === "X25519MLKEM768");
    expect(group?.cryptoProperties.algorithmProperties).toMatchObject({ primitive: "kem", nistQuantumSecurityLevel: 3 });
    expect(bom.components.some((c) => c.cryptoProperties.assetType === "certificate")).toBe(true);
    const refs = bom.components.map((c) => c["bom-ref"]);
    expect(new Set(refs).size).toBe(refs.length);
  });

  it("marks classical groups as not quantum-safe and only claims what was observed", () => {
    const bom = buildCbom({ ...base, probe: { ...base.probe!, negotiatedGroup: "x25519", hybrid: false, chain: [] } }) as { components: Component[] };
    const group = bom.components.find((c) => c.name === "x25519");
    expect(group?.cryptoProperties.algorithmProperties).toMatchObject({ primitive: "key-agree", nistQuantumSecurityLevel: 0 });
  });

  it("falls back to protocol-only output when no probe result exists", () => {
    const bom = buildCbom({ ...base, probe: null }) as { components: Component[]; metadata: { properties: { name: string; value: string }[] } };
    expect(bom.components).toHaveLength(1);
    expect(bom.metadata.properties.find((p) => p.name === "negotiated-group-observed")?.value).toBe("false");
  });
});
