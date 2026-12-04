import Link from "next/link";
import { ShieldCheck } from "lucide-react";

const links = [
  { href: "/#scanner", label: "Scanner" },
  { href: "/vendors", label: "Vendors" },
  { href: "/guide", label: "Migration guide" },
  { href: "/consultation", label: "Consultation" },
];

export function Navbar() {
  return (
    <header className="sticky top-0 z-50 border-b border-white/10 bg-[#070b14]/85 backdrop-blur-xl">
      <div className="site-container flex h-[72px] items-center justify-between gap-5">
        <Link href="/" className="flex items-center gap-2.5" aria-label="postquantum.services home">
          <span className="flex h-9 w-9 items-center justify-center rounded-xl border border-emerald-400/25 bg-emerald-400/10 text-emerald-300">
            <ShieldCheck size={20} />
          </span>
          <span className="text-[15px] font-semibold tracking-tight">
            postquantum<span className="text-emerald-400">.services</span>
          </span>
        </Link>

        <nav className="hidden items-center gap-7 text-sm text-slate-300 md:flex" aria-label="Main navigation">
          {links.map((link) => (
            <Link key={link.href} href={link.href} className="transition hover:text-emerald-300">
              {link.label}
            </Link>
          ))}
        </nav>

        <Link
          href="/#scanner"
          className="rounded-lg border border-emerald-400/30 bg-emerald-400/10 px-4 py-2.5 text-sm font-semibold text-emerald-300 transition hover:bg-emerald-400/15"
        >
          Check a domain
        </Link>
      </div>
    </header>
  );
}
