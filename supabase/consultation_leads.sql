-- Run in the Supabase SQL editor. Leads are written only by the server
-- using the service-role key; RLS is enabled with no public policies.
create table if not exists public.consultation_leads (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  name text not null check (char_length(name) between 2 and 100),
  email text not null check (char_length(email) <= 254),
  organization text not null check (char_length(organization) between 2 and 150),
  role text not null default '',
  domain text not null default '',
  interest text not null,
  timeline text not null,
  message text not null default '' check (char_length(message) <= 2000),
  source text not null default 'web',
  status text not null default 'new'
);

alter table public.consultation_leads enable row level security;
-- Intentionally no policies: anon/authenticated roles cannot read or write.
