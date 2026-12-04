import { describe, expect, it } from "vitest";
import { validateLead } from "../src/lib/leads";

const valid = {
  name: "Ada Lovelace",
  email: "Ada@Example.com",
  organization: "Analytical Engines",
  role: "CISO",
  domain: "",
  interest: "Readiness assessment",
  timeline: "Exploring",
  message: "Hello",
  consent: true,
  website: "",
};

describe("validateLead", () => {
  it("accepts a valid lead and lowercases the email", () => {
    const r = validateLead(valid);
    expect(r.ok).toBe(true);
    if (r.ok === true) expect(r.lead.email).toBe("ada@example.com");
  });

  it("flags the honeypot as spam", () => {
    expect(validateLead({ ...valid, website: "http://spam.test" }).ok).toBe("spam");
  });

  it("requires consent", () => {
    const r = validateLead({ ...valid, consent: false });
    expect(r.ok).toBe(false);
    if (r.ok === false) expect(r.errors.consent).toBeDefined();
  });

  it("rejects bad email, interest and timeline", () => {
    const r = validateLead({ ...valid, email: "nope", interest: "x", timeline: "y" });
    expect(r.ok).toBe(false);
    if (r.ok === false) expect(Object.keys(r.errors)).toEqual(expect.arrayContaining(["email", "interest", "timeline"]));
  });

  it("normalizes a pasted URL in the domain field", () => {
    const r = validateLead({ ...valid, domain: "https://Example.com/path" });
    expect(r.ok).toBe(true);
    if (r.ok === true) expect(r.lead.domain).toBe("example.com");
  });

  it("rejects an invalid domain", () => {
    expect(validateLead({ ...valid, domain: "not a domain" }).ok).toBe(false);
  });

  it("strips control characters and caps length", () => {
    const r = validateLead({ ...valid, name: "Ada\u0000\u0007 L", message: "x".repeat(5000) });
    expect(r.ok).toBe(true);
    if (r.ok === true) {
      expect(r.lead.name).toBe("Ada L");
      expect(r.lead.message.length).toBe(2000);
    }
  });

  it("rejects non-object bodies", () => {
    expect(validateLead(null).ok).toBe(false);
    expect(validateLead("x").ok).toBe(false);
  });
});
