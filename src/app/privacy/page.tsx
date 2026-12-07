import Link from "next/link";
import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Privacy Policy | postquantum.services",
  description: "What postquantum.services collects when you run a scan or request a consultation, why, and who processes it.",
  alternates: { canonical: "/privacy" },
};

// TODO(owner): review this policy with qualified counsel before collecting real leads.
// Fill in the controller identity, a contact address and retention periods below.
const LAST_UPDATED = "2026-12-04";

const sections: { title: string; body: React.ReactNode }[] = [
  {
    title: "Who is responsible",
    body: (
      <p>
        postquantum.services is operated by its site owner (the &quot;controller&quot;).
        To ask a privacy question or make a request, use the{" "}
        <Link href="/consultation" className="text-emerald-300 hover:text-emerald-200">consultation form</Link>{" "}
        and mention &quot;privacy request&quot; in the message. {/* TODO(owner): add legal entity name and a privacy contact email. */}
      </p>
    ),
  },
  {
    title: "Domain scanner",
    body: (
      <>
        <p>
          When you run a scan, the hostname you enter is sent to our server, which resolves its DNS
          records and opens a TLS connection to it to observe publicly visible signals. Scan results are
          returned to your browser. The scan feature does not store the hostname or the result in our database.
        </p>
        <p>
          Only scan domains you own or are authorized to assess. Results are a limited external
          observation, not a complete cryptographic inventory.
        </p>
      </>
    ),
  },
  {
    title: "Consultation requests",
    body: (
      <>
        <p>
          If you submit the consultation form we collect your name, email address, organization,
          role (optional), domain (optional), topic, timeline and message (optional). You must tick the
          consent checkbox before submitting. We use these details only to respond to your request.
        </p>
        <p>
          Please do not include secrets, keys, credentials or sensitive personal data in the message field.
        </p>
        <p>
          Submissions are stored in a database hosted by our database provider (Supabase). If email
          notifications are enabled, the submission is also sent to the site owner through our email
          provider (Resend). We do not sell your details or use them for unrelated marketing.
        </p>
      </>
    ),
  },
  {
    title: "Abuse prevention",
    body: (
      <p>
        To limit spam and abuse, the scanner and the form are rate limited. Your IP address is converted
        into a keyed hash on our server and only that hash is stored, together with a request counter, for
        a short period. The IP address itself is not stored for this purpose. Our hosting provider may
        keep standard server logs, including IP addresses, for security and operations.
      </p>
    ),
  },
  {
    title: "Analytics and cookies",
    body: (
      <p>
        This site sets no cookies of its own. If analytics is enabled, Google Analytics may set cookies to
        record aggregate usage such as page views, and Plausible (if enabled) records page views without cookies.
        Scan inputs and form contents are never sent to analytics.
      </p>
    ),
  },
  {
    title: "Third-party processors",
    body: (
      <p>
        We rely on service providers to run the site: a hosting provider, Supabase (database), and
        optionally Resend (email), Google Analytics and Plausible (analytics). They process data only to provide those
        services to us. External links, such as vendor websites, are governed by those sites&apos; own policies.
      </p>
    ),
  },
  {
    title: "Retention",
    body: (
      <p>
        We keep consultation requests for as long as needed to respond and follow up, and then delete
        them. You can ask us to delete your request at any time. {/* TODO(owner): state a concrete retention period. */}
      </p>
    ),
  },
  {
    title: "Your rights",
    body: (
      <p>
        Depending on where you live, you may have the right to access, correct or delete your personal data,
        to object to or restrict processing, and to withdraw consent. Contact us as described above and we
        will respond within a reasonable time. You may also have the right to complain to your local data
        protection authority.
      </p>
    ),
  },
  {
    title: "Changes",
    body: <p>We may update this policy. The date at the top shows when it last changed.</p>,
  },
];

export default function PrivacyPage() {
  return (
    <div className="site-container max-w-3xl py-16 sm:py-20">
      <p className="eyebrow mb-4">Legal</p>
      <h1 className="text-4xl font-semibold tracking-tight">Privacy Policy</h1>
      <p className="mt-3 text-sm text-slate-500">Last updated: {LAST_UPDATED}</p>
      <div className="mt-10 space-y-10">
        {sections.map((section) => (
          <section key={section.title}>
            <h2 className="text-xl font-semibold text-slate-100">{section.title}</h2>
            <div className="mt-3 space-y-3 text-sm leading-7 text-slate-400">{section.body}</div>
          </section>
        ))}
      </div>
    </div>
  );
}
