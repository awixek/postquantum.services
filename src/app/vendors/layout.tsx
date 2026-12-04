import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "PQC Vendor Directory | postquantum.services",
  description: "Searchable discovery listings for post-quantum cryptography providers. Listings are not endorsements or certifications.",
  alternates: { canonical: "/vendors" },
};

export default function VendorsLayout({ children }: { children: React.ReactNode }) {
  return children;
}
