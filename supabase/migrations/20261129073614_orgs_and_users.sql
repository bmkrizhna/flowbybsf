create table public.orgs(
  id text primary key,
  name text not null,
  short text not null,
  color text not null default '#fde6a8',
  logo text,
  status text not null default 'active' check (status in ('active','inactive')),
  state_id text not null unique,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table public.app_users(
  id uuid primary key default gen_random_uuid(),
  org_id text not null references public.orgs(id) on delete cascade,
  username text not null unique check (username ~ '^[a-z0-9._-]+@[a-z0-9._-]+$'),
  pin_hash text not null,
  name text not null,
  email text, phone text, designation text,
  role text not null check (role in ('super_admin','org_admin','project_manager','production_lead','creative_lead','editor','team_member')),
  access text[] not null default '{}',
  status text not null default 'active' check (status in ('active','inactive')),
  prefs jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  last_login timestamptz
);
create index on public.app_users(org_id);
alter table public.orgs enable row level security;
alter table public.app_users enable row level security;

alter table public.app_sessions add column user_id uuid references public.app_users(id) on delete cascade;
alter table public.app_sessions add column org_id text references public.orgs(id) on delete set null;

insert into public.orgs(id,name,short,color,state_id) values ('bsf','Big Short Films','BSF','#fde6a8','default');

insert into public.app_users(org_id,username,pin_hash,name,email,phone,designation,role,access)
select 'bsf','bala@bigshortfilms',a.password_hash,'Bala',
  nullif((select data->'profiles'->'admin'->>'email' from public.app_state where id='default'),''),
  nullif((select data->'profiles'->'admin'->>'phone' from public.app_state where id='default'),''),
  'Administrator','super_admin','{pre,prod,post}'
from public.app_auth a where a.role='admin';

insert into public.app_users(org_id,username,pin_hash,name,role,access)
select 'bsf','team@bigshortfilms',a.password_hash,'Team','team_member','{pre,prod,post}'
from public.app_auth a where a.role='team';

update public.app_sessions s set user_id=u.id, org_id='bsf'
from public.app_users u where s.role='admin' and u.username='bala@bigshortfilms';
update public.app_sessions s set user_id=u.id, org_id='bsf'
from public.app_users u where s.role='team' and u.username='team@bigshortfilms';
