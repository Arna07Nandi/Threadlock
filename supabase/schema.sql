-- Threadlock v1.1 — Supabase Postgres Schema (Run once in Supabase SQL Editor)
-- All tables enforce Row Level Security (RLS) so only the backend service_role key can read/write.

create table if not exists public.threadlock_waitlist (
  email text primary key,
  platform text not null default 'macOS',
  created_at timestamptz not null default now()
);

create table if not exists public.threadlock_agreement_diffs (
  id bigint generated always as identity primary key,
  fingerprint text not null,
  drift_count integer not null default 0,
  drifted_fields jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now()
);

create table if not exists public.threadlock_oauth_connections (
  user_id text not null,
  provider text not null,
  status text not null default 'connected',
  scopes jsonb not null default '[]'::jsonb,
  updated_at timestamptz not null default now(),
  primary key (user_id, provider)
);

-- Enable RLS and block public/anon access completely (backend uses SUPABASE_SERVICE_ROLE_KEY)
alter table public.threadlock_waitlist enable row level security;
alter table public.threadlock_agreement_diffs enable row level security;
alter table public.threadlock_oauth_connections enable row level security;
