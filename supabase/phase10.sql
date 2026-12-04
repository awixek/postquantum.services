-- Phase 10: shared rate limiting. Run in the Supabase SQL editor.
create table if not exists public.rate_limits (
  key text primary key,
  count integer not null,
  window_start timestamptz not null default now()
);
alter table public.rate_limits enable row level security;
-- No policies: only the server (service role) can touch this table.

create or replace function public.check_rate_limit(p_key text, p_limit integer, p_window_seconds integer)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_count integer;
  v_expired timestamptz := now() - make_interval(secs => p_window_seconds);
begin
  insert into public.rate_limits as r (key, count, window_start)
  values (p_key, 1, now())
  on conflict (key) do update set
    count = case when r.window_start < v_expired then 1 else r.count + 1 end,
    window_start = case when r.window_start < v_expired then now() else r.window_start end
  returning r.count into v_count;

  -- Occasional cleanup of stale keys.
  if random() < 0.01 then
    delete from public.rate_limits where window_start < now() - interval '1 day';
  end if;

  return v_count <= p_limit;
end;
$$;

revoke all on function public.check_rate_limit(text, integer, integer) from public, anon, authenticated;
grant execute on function public.check_rate_limit(text, integer, integer) to service_role;
