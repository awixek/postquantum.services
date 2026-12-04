import Link from "next/link";

export function Footer() {
  return (
    <footer className="mt-24 border-t border-white/10">
      <div className="site-container flex flex-col gap-4 py-8 text-sm text-slate-500 sm:flex-row sm:items-center sm:justify-between">
        <p>© {new Date().getFullYear()} postquantum.services</p>
        <div className="flex gap-5">
          <Link href="/guide" className="transition hover:text-emerald-300">PQC guide</Link>
          <Link href="/vendors" className="transition hover:text-emerald-300">Vendor directory</Link>
          <Link href="/consultation" className="transition hover:text-emerald-300">Consultation</Link>
          <Link href="/privacy" className="transition hover:text-emerald-300">Privacy</Link>
        </div>
      </div>
    </footer>
  );
}
