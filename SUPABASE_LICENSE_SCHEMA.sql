-- Supabase schema for Piso WiFi license server (simple)
-- Run in Supabase SQL editor

create table if not exists public.license_keys (
  license_key text primary key,
  plan text not null default 'monthly',
  status text not null default 'active', -- active | revoked | expired
  expires_at timestamptz not null,
  max_devices integer not null default 1 check (max_devices > 0),
  note text not null default '',
  created_at timestamptz not null default now(),
  activated_at timestamptz null,
  last_seen_at timestamptz null,
  revoked_at timestamptz null,
  reason text not null default ''
);

create table if not exists public.license_devices (
  license_key text not null references public.license_keys(license_key) on delete cascade,
  device_id text not null,
  first_seen_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  app_version text null,
  primary key (license_key, device_id)
);

create table if not exists public.license_audit_logs (
  id bigint generated always as identity primary key,
  ts timestamptz not null default now(),
  action text not null,
  license_key text null,
  device_id text null,
  details jsonb not null default '{}'::jsonb
);

create index if not exists idx_license_keys_status on public.license_keys(status);
create index if not exists idx_license_devices_license_key on public.license_devices(license_key);
create index if not exists idx_license_audit_logs_ts on public.license_audit_logs(ts desc);

-- Recommended: enable RLS and only allow service-role access from your server.
alter table public.license_keys enable row level security;
alter table public.license_devices enable row level security;
alter table public.license_audit_logs enable row level security;
