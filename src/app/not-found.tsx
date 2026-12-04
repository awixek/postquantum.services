import Link from "next/link";

export default function NotFound() {
  return (
    <div className="site-container flex min-h-[55vh] flex-col items-center justify-center text-center">
      <p className="eyebrow mb-3">404 · Not found</p>
      <h1 className="text-3xl font-semibold">This page is not ready yet.</h1>
      <p className="mt-3 text-sm text-slate-400">We are building the platform one phase at a time.</p>
      <Link href="/" className="mt-7 rounded-lg bg-emerald-500 px-5 py-3 text-sm font-semibold text-[#04110d]">
        Back to home
      </Link>
    </div>
  );
}
