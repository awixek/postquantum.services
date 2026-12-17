import type { NextConfig } from "next";

const isDev = process.env.NODE_ENV !== "production";
const plausibleHost = process.env.NEXT_PUBLIC_PLAUSIBLE_DOMAIN ? "https://plausible.io" : "";
const gaOn = Boolean(process.env.NEXT_PUBLIC_GA_ID);
const gaScript = gaOn ? "https://www.googletagmanager.com" : "";
const gaConnect = gaOn
  ? "https://www.google-analytics.com https://*.google-analytics.com https://*.analytics.google.com https://www.googletagmanager.com"
  : "";
const gaImg = gaOn ? "https://www.google-analytics.com https://*.google-analytics.com https://www.googletagmanager.com" : "";

// Next.js injects inline bootstrap scripts, so 'unsafe-inline' is required
// until nonce-based CSP is adopted. Everything else is locked down.
const csp = [
  "default-src 'self'",
  `script-src 'self' 'unsafe-inline'${isDev ? " 'unsafe-eval'" : ""} ${plausibleHost} ${gaScript}`.replace(/\s+/g, " ").trim(),
  "style-src 'self' 'unsafe-inline'",
  `img-src 'self' data: blob: ${gaImg}`.trim(),
  "font-src 'self'",
  `connect-src 'self' ${plausibleHost} ${gaConnect}`.replace(/\s+/g, " ").trim(),
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  ...(isDev ? [] : ["upgrade-insecure-requests"]),
].join("; ");

const nextConfig: NextConfig = {
  // Self-contained server output so the app can run in a small Docker container (Render).
  output: "standalone",
  poweredByHeader: false,
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "Content-Security-Policy", value: csp },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
          { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), payment=()" },
          { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains" },
        ],
      },
    ];
  },
};

export default nextConfig;
