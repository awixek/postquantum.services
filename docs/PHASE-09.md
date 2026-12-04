# Phase 09 — Consultation Lead Capture

## Delivered
- `/consultation` page with a lead form (name, email, organization, optional role/domain, topic, timeline, message, explicit consent).
- `POST /api/consultation`: same-origin check, 8 KB body cap, per-IP rate limit (3 per 10 min, process-local), honeypot field, server-side validation and sanitization.
- `src/lib/leads.ts`: validation and storage via the Supabase REST API using server-only env vars.
- `supabase/consultation_leads.sql`: table with RLS enabled and no public policies (writes only via service-role key on the server).
- Navbar and footer links added.

## Setup
1. Run `supabase/consultation_leads.sql` in the Supabase SQL editor.
2. Set `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` in Vercel (server env, not `NEXT_PUBLIC_`).
3. Without these, production returns 503 rather than pretending to save. In development, leads are only logged as a warning, not persisted.

## Limitations
- Rate limiting is per serverless instance; use a shared store in Phase 10/11.
- No email notification, CRM sync, spam service (CAPTCHA) or admin view yet; read leads in the Supabase dashboard.
- No privacy policy page yet; add one before collecting real leads.

## Verification
Not run here: `npm install`, `npm run lint`, `npm run build`. Run them locally before deploying.
