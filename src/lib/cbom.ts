import type { ProbeChainCertificate, ProbeObservation } from "./probe-client";

/**
 * Builds a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) from one scan.
 * It only describes what that single TLS observation saw; it is not a full inventory.
 */
export type CbomInput = {
  domain: string;
  scannedAt: string;
  tls: {
    protocol: string | null;
    cipher: { name: string; standardName?: string } | null;
  };
  probe: ProbeObservation | null;
};

type JsonObject = Record<string, unknown>;

const GROUP_PROFILES: Record<string, { primitive: string; functions: string[]; classical?: number; quantum: number }> = {
  x25519: { primitive: "key-agree", functions: ["keygen", "keyderive"], classical: 128, quantum: 0 },
  secp256r1: { primitive: "key-agree", functions: ["keygen", "keyderive"], classical: 128, quantum: 0 },
  secp384r1: { primitive: "key-agree", functions: ["keygen", "keyderive"], classical: 192, quantum: 0 },
  secp521r1: { primitive: "key-agree", functions: ["keygen", "keyderive"], classical: 256, quantum: 0 },
  x25519mlkem768: { primitive: "kem", functions: ["keygen", "encapsulate", "decapsulate"], quantum: 3 },
  secp256r1mlkem768: { primitive: "kem", functions: ["keygen", "encapsulate", "decapsulate"], quantum: 3 },
  secp384r1mlkem1024: { primitive: "kem", functions: ["keygen", "encapsulate", "decapsulate"], quantum: 5 },
};

function slug(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "unknown";
}

function tlsVersionNumber(protocol: string | null): string | undefined {
  const match = protocol ? /(\d(?:\.\d)?)$/.exec(protocol) : null;
  return match?.[1];
}

function isDateTime(value: string): boolean {
  return value !== "" && Number.isFinite(Date.parse(value));
}

export function buildCbom(input: CbomInput, uuid: string = crypto.randomUUID()): JsonObject {
  const components: JsonObject[] = [];
  const algorithmRefs = new Map<string, string>();
  const protocolRefs: string[] = [];

  function algorithmAsset(name: string, props: JsonObject): string {
    const existing = algorithmRefs.get(name);
    if (existing) return existing;
    const ref = `crypto/algorithm/${slug(name)}`;
    algorithmRefs.set(name, ref);
    components.push({
      type: "cryptographic-asset",
      "bom-ref": ref,
      name,
      cryptoProperties: { assetType: "algorithm", algorithmProperties: props },
    });
    return ref;
  }

  const probe = input.probe;

  // Key-exchange group actually negotiated (only known when the dedicated probe answered).
  if (probe) {
    const profile = GROUP_PROFILES[slug(probe.negotiatedGroup).replace(/-/g, "")];
    const ref = algorithmAsset(probe.negotiatedGroup, {
      primitive: profile?.primitive ?? "unknown",
      cryptoFunctions: profile?.functions ?? ["unknown"],
      ...(profile?.classical !== undefined ? { classicalSecurityLevel: profile.classical } : {}),
      ...(profile ? { nistQuantumSecurityLevel: profile.quantum } : {}),
    });
    protocolRefs.push(ref);
  }

  // Certificate chain.
  const chain: ProbeChainCertificate[] = probe?.chain ?? [];
  chain.forEach((cert, index) => {
    const signatureRef = algorithmAsset(cert.signatureAlgorithm, {
      primitive: "signature",
      cryptoFunctions: ["sign", "verify"],
      nistQuantumSecurityLevel: 0,
    });

    const keyName = cert.publicKeyDetail ?? cert.publicKeyAlgorithm;
    const keyAlgorithmRef = algorithmAsset(keyName, {
      primitive: "signature",
      cryptoFunctions: ["keygen", "sign", "verify"],
      nistQuantumSecurityLevel: 0,
    });

    const keyRef = `crypto/key/certificate-${index}-public-key`;
    const rsa = /^RSA-(\d+)$/.exec(cert.publicKeyDetail ?? "");
    components.push({
      type: "cryptographic-asset",
      "bom-ref": keyRef,
      name: `${keyName} public key`,
      cryptoProperties: {
        assetType: "related-crypto-material",
        relatedCryptoMaterialProperties: {
          type: "public-key",
          algorithmRef: keyAlgorithmRef,
          ...(rsa ? { size: Number(rsa[1]) } : {}),
        },
      },
    });

    const certRef = `crypto/certificate/${index}`;
    components.push({
      type: "cryptographic-asset",
      "bom-ref": certRef,
      name: cert.subject,
      cryptoProperties: {
        assetType: "certificate",
        certificateProperties: {
          subjectName: cert.subject,
          issuerName: cert.issuer,
          ...(isDateTime(cert.notBefore) ? { notValidBefore: new Date(cert.notBefore).toISOString() } : {}),
          ...(isDateTime(cert.notAfter) ? { notValidAfter: new Date(cert.notAfter).toISOString() } : {}),
          signatureAlgorithmRef: signatureRef,
          subjectPublicKeyRef: keyRef,
          certificateFormat: "X.509",
        },
      },
    });
    protocolRefs.push(certRef);
  });

  // TLS protocol asset, linked to the group and certificates above.
  const version = tlsVersionNumber(probe?.tlsVersion ?? input.tls.protocol);
  const cipherName = input.tls.cipher?.standardName ?? input.tls.cipher?.name;
  components.unshift({
    type: "cryptographic-asset",
    "bom-ref": "crypto/protocol/tls",
    name: "TLS",
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: {
        type: "tls",
        ...(version ? { version } : {}),
        ...(cipherName ? { cipherSuites: [{ name: cipherName }] } : {}),
        ...(protocolRefs.length > 0 ? { cryptoRefArray: protocolRefs } : {}),
      },
    },
  });

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${uuid}`,
    version: 1,
    metadata: {
      timestamp: new Date(input.scannedAt).toISOString(),
      tools: { components: [{ type: "application", name: "postquantum.services TLS scanner" }] },
      component: { type: "application", "bom-ref": "target/hostname", name: input.domain },
      properties: [
        { name: "scope", value: "Single external TLS observation of one public hostname on port 443." },
        { name: "negotiated-group-observed", value: probe ? "true" : "false" },
      ],
    },
    components,
  };
}
