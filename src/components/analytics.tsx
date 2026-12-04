import Script from "next/script";

// Optional, cookie-free analytics (Plausible). Renders nothing unless
// NEXT_PUBLIC_PLAUSIBLE_DOMAIN is set. Scan inputs and form contents are never sent.
export function Analytics() {
  const domain = process.env.NEXT_PUBLIC_PLAUSIBLE_DOMAIN;
  if (!domain) return null;
  return <Script defer data-domain={domain} src="https://plausible.io/js/script.js" strategy="afterInteractive" />;
}
