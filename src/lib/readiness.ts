export type EvidenceStatus =
  | "verified"
  | "not_observed"
  | "unsupported"
  | "inconclusive";

export type EvidenceItem = {
  id: string;
  label: string;
  status: EvidenceStatus;
  pointsAwarded: number;
  pointsAvailable: number;
  detail: string;
};

export type ReadinessAssessment = {
  score: number;
  scoreLabel: "provisional endpoint signal score";
  confidence: "low" | "medium" | "high";
  coverage: "limited";
  classification:
    | "hybrid_pqc_confirmed"
    | "classical_key_exchange_observed"
    | "not_verified";
  evidence: EvidenceItem[];
  unknownCount: number;
  methodology: string;
  disclaimer: string;
};

type AssessmentInput = {
  protocol: string | null;
  // This field must only be populated by a probe that directly observes the
  // negotiated ServerHello key_share group. Node's standard TLS API cannot.
  negotiatedGroup?: string | null;
};

const HYBRID_GROUPS = new Set([
  "x25519mlkem768",
  "mlkem768",
  "secp256r1mlkem768",
  "secp384r1mlkem1024",
]);

const CLASSICAL_GROUPS = new Set([
  "x25519",
  "secp256r1",
  "secp384r1",
  "secp521r1",
  "ffdhe2048",
  "ffdhe3072",
  "ffdhe4096",
  "ffdhe6144",
  "ffdhe8192",
]);

function normalizeGroup(group: string): string {
  return group.replace(/[^a-z0-9]/gi, "").toLowerCase();
}

/**
 * Scores only observable endpoint signals. This is deliberately NOT an
 * organization-wide PQC-readiness or compliance score.
 *
 * Unknown/unsupported checks receive zero points but are explicitly marked
 * unknown; they are not treated as proof of a classical-only endpoint.
 */
export function assessReadiness(input: AssessmentInput): ReadinessAssessment {
  const group = input.negotiatedGroup
    ? normalizeGroup(input.negotiatedGroup)
    : null;

  const hybridVerified = group ? HYBRID_GROUPS.has(group) : false;
  const classicalObserved = group ? CLASSICAL_GROUPS.has(group) : false;
  const tls13 = input.protocol === "TLSv1.3";

  const evidence: EvidenceItem[] = [
    {
      id: "hybrid-key-exchange",
      label: "Negotiated hybrid PQ key exchange",
      status: hybridVerified ? "verified" : group ? "not_observed" : "unsupported",
      pointsAwarded: hybridVerified ? 60 : 0,
      pointsAvailable: 60,
      detail: hybridVerified
        ? `Directly observed negotiated group: ${input.negotiatedGroup}.`
        : group
          ? `A negotiated group was reported (${input.negotiatedGroup}), but it is not in this assessment's recognized hybrid group list.`
          : "The current Node.js TLS probe does not expose the negotiated supported-group identifier.",
    },
    {
      id: "tls-version",
      label: "TLS 1.3 protocol",
      status: input.protocol ? (tls13 ? "verified" : "not_observed") : "inconclusive",
      pointsAwarded: tls13 ? 20 : 0,
      pointsAvailable: 20,
      detail: tls13
        ? "TLS 1.3 was negotiated. This is a modern transport signal, not proof of PQ key exchange."
        : input.protocol
          ? `${input.protocol} was negotiated; TLS 1.3 was not observed.`
          : "No negotiated TLS protocol was available.",
    },
    {
      id: "certificate-signature",
      label: "Post-quantum certificate signature",
      status: "unsupported",
      pointsAwarded: 0,
      pointsAvailable: 10,
      detail: "The current probe does not reliably inspect and validate the full certificate-chain signature algorithm posture for PQC.",
    },
    {
      id: "inventory-coverage",
      label: "Cryptographic inventory coverage",
      status: "unsupported",
      pointsAwarded: 0,
      pointsAvailable: 10,
      detail: "A single public hostname scan is not an inventory of all domains, services, applications, devices or stored data.",
    },
  ];

  const unknownCount = evidence.filter(
    (item) => item.status === "unsupported" || item.status === "inconclusive",
  ).length;

  return {
    score: evidence.reduce((total, item) => total + item.pointsAwarded, 0),
    scoreLabel: "provisional endpoint signal score",
    confidence: hybridVerified ? "medium" : "low",
    coverage: "limited",
    classification: hybridVerified
      ? "hybrid_pqc_confirmed"
      : classicalObserved
        ? "classical_key_exchange_observed"
        : "not_verified",
    evidence,
    unknownCount,
    methodology:
      "100-point transparent rubric: directly observed hybrid key exchange 60, TLS 1.3 20, PQ certificate-chain signature posture 10, and inventory coverage 10. Unsupported or unknown checks earn no points and remain explicitly unknown.",
    disclaimer:
      "This provisional score describes only the signals this endpoint probe can observe. It is not a complete PQC-readiness score, security rating, audit, or compliance certification. A zero hybrid score does not prove that the endpoint lacks PQC support.",
  };
}
