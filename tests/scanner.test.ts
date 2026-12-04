import { describe, expect, it } from "vitest";
import { normalizeHostname } from "../src/lib/scanner";

describe("normalizeHostname", () => {
  it("lowercases and strips a trailing dot", () => {
    expect(normalizeHostname(" Example.COM. ")).toBe("example.com");
  });

  it.each([
    "http://example.com",
    "example.com/path",
    "user@example.com",
    "example.com:8443",
    "127.0.0.1",
    "::1",
    "localhost",
    "a..example.com",
    "-bad.example.com",
    "exa mple.com",
    "example.123",
    "",
  ])("rejects %s", (input) => {
    expect(() => normalizeHostname(input)).toThrow();
  });

  it("rejects non-strings", () => {
    expect(() => normalizeHostname(undefined)).toThrow();
    expect(() => normalizeHostname(42)).toThrow();
  });
});
