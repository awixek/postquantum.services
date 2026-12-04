# Phase 10 — Database & Integrations

## Delivered
- `supabase/phase10.sql`: `rate_limits` table (RLS on, no policies) and atomic `check_rate_limit` function, executable only by the service role.
- `src/lib/rate-limit.ts`: shared limiter used by `/api/scan` (5/min) and `/api/consultation` (3/10 min). Client IPs are HMAC-hashed with `RATE_LIMIT_SECRET`; raw IPs are not stored. Falls back to a process-local limiter if Supabase or the secret is not configured, or if the call fails.
- `src/lib/notify.ts`: optional plain-text email on each new lead via Resend. Failures are logged and never fail the submission.
- Env template updated.

## Setup
1. Run `supabase/consultation_leads.sql` (Phase 09), then `supabase/phase10.sql`.
2. Set `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `RATE_LIMIT_SECRET` in Vercel.
3. Optional: `RESEND_API_KEY`, `LEAD_NOTIFY_EMAIL`, `LEAD_FROM_EMAIL` (sender must be a verified Resend domain).

## Limitations
- `x-forwarded-for` is trusted as set by the hosting platform (Vercel). Behind other proxies, verify header handling.
- The limiter fails over to per-instance limits, so it degrades rather than blocks if Supabase is down.
- No admin UI; view leads in the Supabase dashboard. No saved scan history, accounts or CRM sync.

## Verification
Not run here: `npm install`, `npm run lint`, `npm run build`. Run them locally before deploying.
