import type { CertificateAnalysis } from "./cert-analysis";
import type { ProbeObservation } from "./probe-client";

export type RecommendationPriority = "high" | "medium" | "low";

export type Recommendation = {
  id: string;
  priority: RecommendationPriority;
  title: string;
  detail: string;
};

type Provider = "cloudfront" | "cloudflare" | null;

type RecommendationInput = {
  cnames: string[];
  probe: ProbeObservation | null;
  certificateAnalysis: CertificateAnalysis | null;
};

const ORDER: Record<RecommendationPriority, number> = { high: 0, medium: 1, low: 2 };

/** Conservative: only a CNAME that points at a known CDN counts as evidence of that CDN. */
export function detectProvider(cnames: string[]): Provider {
  for (const name of cnames) {
    const host = name.toLowerCase().replace(/\.$/, "");
    if (host.endsWith(".cloudfront.net")) return "cloudfront";
    if (host.endsWith(".cloudflare.net")) return "cloudflare";
  }
  return null;
}

function providerHint(provider: Provider): string {
  if (provider === "cloudflare") {
    return " This hostname points at Cloudflare: Cloudflare negotiates hybrid key exchange with compatible clients automatically when TLS 1.3 is enabled for the zone, so confirm TLS 1.3 is on in SSL/TLS settings.";
  }
  if (provider === "cloudfront") {
    return " This hostname points at Amazon CloudFront, which enables hybrid post-quantum key exchange for client-to-edge connections by default on TLS 1.3, so check that this hostname is actually served by a CloudFront distribution that allows TLS 1.3.";
  }
  return " If this hostname is behind a CDN or load balancer, check that provider's post-quantum settings; if you run your own TLS terminator, use a TLS library that supports X25519MLKEM768 (for example OpenSSL 3.5 or later, BoringSSL, or Go 1.24 or later) and make sure the group is enabled.";
}

export function buildRecommendations(input: RecommendationInput): Recommendation[] {
  const items: Recommendation[] = [];
  const { probe, certificateAnalysis } = input;
  const provider = detectProvider(input.cnames);

  if (!probe) {
    items.push({
      id: "rerun-probe",
      priority: "medium",
      title: "Run the scan again to verify key exchange",
      detail:
        "The dedicated TLS probe did not return a result, so hybrid post-quantum key exchange could not be checked. Try again in a minute; if it keeps failing, the probe service may be down.",
    });
  } else {
    const tls13 = probe.tlsVersion === "TLS 1.3";

    if (!tls13) {
      items.push({
        id: "enable-tls13",
        priority: "high",
        title: "Enable TLS 1.3",
        detail: `This endpoint negotiated ${probe.tlsVersion}. Hybrid post-quantum key exchange only exists in TLS 1.3, so enabling TLS 1.3 is the first step.${providerHint(provider)}`,
      });
    } else if (probe.classification === "classical_key_exchange_observed") {
      if (probe.hybridOnlyHandshake.succeeded) {
        items.push({
          id: "prefer-hybrid-group",
          priority: "medium",
          title: "Put X25519MLKEM768 first in the server's group preference",
          detail: `The server supports hybrid key exchange but chose ${probe.negotiatedGroup} when both were offered. Update the supported-groups or key-exchange preference order so X25519MLKEM768 comes before classical groups, and re-scan to confirm.`,
        });
      } else {
        items.push({
          id: "enable-hybrid-kex",
          priority: "high",
          title: "Enable hybrid post-quantum key exchange (X25519MLKEM768)",
          detail: `TLS 1.3 is in use but the server negotiated ${probe.negotiatedGroup} and rejected a hybrid-only handshake. Upgrade or reconfigure the TLS terminator so it advertises X25519MLKEM768.${providerHint(provider)}`,
        });
      }
    } else if (probe.classification === "hybrid_pqc_confirmed") {
      items.push({
        id: "keep-hybrid",
        priority: "low",
        title: "Keep hybrid key exchange enabled",
        detail: `${probe.negotiatedGroup} is negotiated here. Keep TLS 1.3 and this group enabled through upgrades and config changes, and re-scan after changing your TLS terminator, CDN or load balancer.`,
      });
    } else {
      items.push({
        id: "group-unknown",
        priority: "medium",
        title: "Verify the key-exchange group manually",
        detail: "The probe connected but did not report a key-exchange group. Check your TLS terminator's supported-groups configuration.",
      });
    }
  }

  for (const finding of certificateAnalysis?.findings ?? []) {
    if (finding.severity === "high") {
      items.push({ id: `cert-${finding.id}`, priority: "high", title: finding.title, detail: finding.detail });
    } else if (finding.severity === "medium") {
      items.push({ id: `cert-${finding.id}`, priority: "medium", title: finding.title, detail: finding.detail });
    }
  }

  items.push({
    id: "scan-other-hostnames",
    priority: "medium",
    title: "Check your other hostnames and services",
    detail:
      "A single public hostname is not your whole exposure. Repeat the scan for your apex domain, www, API, login and any other public hostnames, and list internal services, VPNs, mail and stored data that rely on RSA or elliptic-curve cryptography.",
  });

  items.push({
    id: "plan-signatures",
    priority: "low",
    title: "Plan for post-quantum signatures",
    detail:
      "Certificates and code-signing still rely on classical signatures. Post-quantum certificate signatures (ML-DSA) are not available from public CAs yet, so track your CA and CDN roadmaps and keep certificate automation in place so you can swap algorithms when they ship.",
  });

  return items.sort((a, b) => ORDER[a.priority] - ORDER[b.priority]);
}
