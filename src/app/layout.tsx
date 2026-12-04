import type { Metadata } from "next";
import "./globals.css";
import { Navbar } from "@/components/navbar";
import { Footer } from "@/components/footer";
import { Analytics } from "@/components/analytics";

export const metadata: Metadata = {
  title: "postquantum.services | Post-Quantum Readiness",
  description:
    "Assess observable website cryptography signals, understand NIST post-quantum standards, and plan your PQC migration.",
  metadataBase: new URL("https://postquantum.services"),
  alternates: { canonical: "/" },
  openGraph: {
    type: "website",
    siteName: "postquantum.services",
    title: "postquantum.services | Post-Quantum Readiness",
    description: "Observable cryptography signals, NIST PQC standards and migration planning.",
    url: "https://postquantum.services",
  },
  twitter: { card: "summary_large_image" },
};

const jsonLd = {
  "@context": "https://schema.org",
  "@type": "WebSite",
  name: "postquantum.services",
  url: "https://postquantum.services",
  description: "Post-quantum cryptography readiness information and assessment platform.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body>
        <Navbar />
        <main>{children}</main>
        <Footer />
        <Analytics />
        <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }} />
      </body>
    </html>
  );
}
