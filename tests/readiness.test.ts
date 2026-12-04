import { describe, expect, it } from "vitest";
import { assessReadiness } from "../src/lib/readiness";

describe("assessReadiness", () => {
  it("never confirms hybrid PQC without an observed group", () => {
    const r = assessReadiness({ protocol: "TLSv1.3" });
    expect(r.classification).toBe("not_verified");
    expect(r.evidence.find((e) => e.id === "hybrid-key-exchange")?.pointsAwarded).toBe(0);
  });

  it("confirms hybrid only for a recognized hybrid group", () => {
    expect(assessReadiness({ protocol: "TLSv1.3", negotiatedGroup: "X25519MLKEM768" }).classification).toBe(
      "hybrid_pqc_confirmed",
    );
  });

  it("reports classical key exchange when a classical group is observed", () => {
    expect(assessReadiness({ protocol: "TLSv1.3", negotiatedGroup: "x25519" }).classification).toBe(
      "classical_key_exchange_observed",
    );
  });

  it("scores a hybrid endpoint higher than a TLS-1.3-only endpoint", () => {
    const hybrid = assessReadiness({ protocol: "TLSv1.3", negotiatedGroup: "X25519MLKEM768" });
    const tlsOnly = assessReadiness({ protocol: "TLSv1.3" });
    expect(hybrid.score).toBeGreaterThan(tlsOnly.score);
  });
});
