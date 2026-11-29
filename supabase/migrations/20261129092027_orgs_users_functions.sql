alter table public.orgs add column if not exists domain text;
update public.orgs set domain='bigshortfilms.com' where id='bsf';
update public.app_users set username='bala@bigshortfilms.com' where username='bala@bigshortfilms';
update public.app_users set username='team@bigshortfilms.com' where username='team@bigshortfilms';

create or replace function public._pin_hash(p text) returns text language sql immutable set search_path to 'public','extensions'
as $$ select encode(extensions.digest(convert_to(coalesce(p,''),'utf8'),'sha256'),'hex') $$;
create or replace function public._rand_pin() returns text language sql volatile set search_path to 'public','extensions'
as $$ select lpad((('x'||encode(extensions.gen_random_bytes(2),'hex'))::bit(16)::int % 10000)::text,4,'0') $$;
create or replace function public._app_role(p_urole text) returns text language sql immutable
as $$ select case when p_urole in ('super_admin','org_admin','project_manager') then 'admin' else 'team' end $$;

create or replace function public._gen_username(p_name text, p_domain text) returns text
language plpgsql volatile security definer set search_path to 'public' as $$
declare b text := regexp_replace(lower(split_part(trim(coalesce(p_name,'')),' ',1)), '[^a-z0-9]', '', 'g'); d text := lower(coalesce(p_domain,'')); u text; n int := 1;
begin
  if b = '' then b := 'user'; end if;
  d := regexp_replace(d, '[^a-z0-9.-]', '', 'g'); if d = '' then d := 'flow'; end if;
  u := b || '@' || d;
  while exists (select 1 from public.app_users where username = u) loop n := n + 1; u := b || n || '@' || d; end loop;
  return u;
end $$;

create or replace function public._session_role(p_token text)
returns text language plpgsql security definer set search_path to 'public' as $function$
declare r text; v_uid uuid; v_org text; u record;
begin
  if p_token is null or length(p_token) < 20 then return null; end if;
  update public.app_sessions set last_seen = now(), expires_at = greatest(expires_at, now() + interval '60 days')
   where token = p_token and expires_at > now() returning role, user_id, org_id into r, v_uid, v_org;
  if r is null then return null; end if;
  if v_uid is null then return r; end if;
  select au.role, au.status, o.status ostatus into u from public.app_users au left join public.orgs o on o.id = au.org_id where au.id = v_uid;
  if not found or u.status <> 'active' or (u.ostatus <> 'active' and u.role <> 'super_admin') then
    delete from public.app_sessions where token = p_token; return null;
  end if;
  return public._app_role(u.role);
end $function$;

create or replace function public._session_user(p_token text) returns public.app_users
language plpgsql security definer set search_path to 'public' as $$
declare u public.app_users;
begin
  if public._session_role(p_token) is null then return null; end if;
  select au.* into u from public.app_sessions s join public.app_users au on au.id = s.user_id where s.token = p_token;
  return u;
end $$;
create or replace function public._session_org(p_token text) returns text language sql stable security definer set search_path to 'public'
as $$ select coalesce((select org_id from public.app_sessions where token = p_token),'bsf') $$;
create or replace function public._session_state_id(p_token text) returns text language sql stable security definer set search_path to 'public'
as $$ select coalesce((select state_id from public.orgs where id = public._session_org(p_token)),'default') $$;
create or replace function public._can_manage(u public.app_users, p_org text) returns boolean language sql immutable
as $$ select u.id is not null and (u.role = 'super_admin' or (u.role = 'org_admin' and u.org_id = p_org)) $$;

create or replace function public._org_json(p_org text) returns json language sql stable security definer set search_path to 'public' as $$
  select json_build_object('id',o.id,'name',o.name,'short',o.short,'color',o.color,'logo',o.logo,'status',o.status,'domain',o.domain,'created_at',o.created_at,
    'users',(select count(*) from public.app_users u where u.org_id=o.id),
    'projects',coalesce((select jsonb_array_length(coalesce(s.data->'projects','[]'::jsonb)) from public.app_state s where s.id=o.state_id),0),
    'resources',coalesce((select jsonb_array_length(coalesce(s.data->'crew','[]'::jsonb))+jsonb_array_length(coalesce(s.data->'equipment','[]'::jsonb))+jsonb_array_length(coalesce(s.data->'production','[]'::jsonb)) from public.app_state s where s.id=o.state_id),0))
  from public.orgs o where o.id = p_org $$;
create or replace function public._user_json(u public.app_users) returns json language sql stable
as $$ select json_build_object('id',u.id,'org_id',u.org_id,'username',u.username,'name',u.name,'email',u.email,'phone',u.phone,
  'designation',u.designation,'role',u.role,'access',u.access,'status',u.status,'prefs',u.prefs,'created_at',u.created_at,
  'updated_at',u.updated_at,'last_login',u.last_login) $$;

create or replace function public.state_get(p_token text)
returns json language plpgsql security definer set search_path to 'public' as $function$
declare v_role text := public._session_role(p_token); r record;
begin
  if v_role is null then return json_build_object('ok', false, 'auth', false); end if;
  select data, updated_at into r from public.app_state where id = public._session_state_id(p_token);
  return json_build_object('ok', true, 'role', v_role, 'org', public._session_org(p_token),
    'data', case when v_role = 'admin' then r.data else public._team_safe_json(r.data) end, 'updated_at', r.updated_at);
end $function$;

create or replace function public.state_put(p_token text, p_data jsonb, p_base timestamp with time zone)
returns json language plpgsql security definer set search_path to 'public' as $function$
declare v_role text := public._session_role(p_token); v_sid text; r record; v_now timestamptz := clock_timestamp();
begin
  if v_role is null then return json_build_object('ok', false, 'auth', false); end if;
  if v_role <> 'admin' then return json_build_object('ok', false, 'forbidden', true); end if;
  if p_data is null or jsonb_typeof(p_data->'projects') <> 'array' then return json_build_object('ok', false, 'error', 'invalid'); end if;
  v_sid := public._session_state_id(p_token);
  select data, updated_at into r from public.app_state where id = v_sid for update;
  if not found then
    insert into public.app_state(id, data, updated_at, updated_by) values (v_sid, p_data, v_now, v_role);
    return json_build_object('ok', true, 'updated_at', v_now);
  end if;
  if p_base is null or r.updated_at is distinct from p_base then
    return json_build_object('ok', false, 'conflict', true, 'data', r.data, 'updated_at', r.updated_at);
  end if;
  update public.app_state set data = p_data, updated_at = v_now, updated_by = v_role where id = v_sid;
  return json_build_object('ok', true, 'updated_at', v_now);
end $function$;

create or replace function public.app_login2(p_username text, p_pin text)
returns json language plpgsql security definer set search_path to 'public','extensions' as $function$
declare v_ip text := public._req_ip(); v_fail_ip int; v_fail_all int; u public.app_users; v_ost text; v_token text; v_found boolean;
begin
  delete from public.app_login_attempts where at < now() - interval '1 day';
  select count(*) into v_fail_ip from public.app_login_attempts where not ok and ip = v_ip and at > now() - interval '15 minutes';
  select count(*) into v_fail_all from public.app_login_attempts where not ok and at > now() - interval '15 minutes';
  if v_fail_ip >= 8 or v_fail_all >= 40 then return json_build_object('ok', false, 'locked', true); end if;
  select * into u from public.app_users where username = lower(trim(coalesce(p_username,''))) and pin_hash = public._pin_hash(p_pin);
  v_found := found;
  if v_found then select status into v_ost from public.orgs where id = u.org_id; end if;
  if not v_found or u.status <> 'active' or (v_ost <> 'active' and u.role <> 'super_admin') then
    insert into public.app_login_attempts(ip, ok) values (v_ip, false);
    return json_build_object('ok', false, 'inactive', v_found, 'remaining', greatest(0, 7 - v_fail_ip));
  end if;
  insert into public.app_login_attempts(ip, ok) values (v_ip, true);
  v_token := encode(gen_random_bytes(32), 'hex');
  insert into public.app_sessions(token, role, user_id, org_id) values (v_token, public._app_role(u.role), u.id, u.org_id);
  update public.app_users set last_login = now() where id = u.id;
  delete from public.app_sessions where expires_at < now();
  return json_build_object('ok', true, 'token', v_token, 'role', public._app_role(u.role), 'org', u.org_id);
end $function$;

create or replace function public.app_login(p_pin text)
returns json language plpgsql security definer set search_path to 'public','extensions' as $function$
declare v_ip text := public._req_ip(); v_fail_ip int; v_fail_all int; u public.app_users; v_token text;
begin
  delete from public.app_login_attempts where at < now() - interval '1 day';
  select count(*) into v_fail_ip from public.app_login_attempts where not ok and ip = v_ip and at > now() - interval '15 minutes';
  select count(*) into v_fail_all from public.app_login_attempts where not ok and at > now() - interval '15 minutes';
  if v_fail_ip >= 8 or v_fail_all >= 40 then return json_build_object('ok', false, 'locked', true); end if;
  select * into u from public.app_users where username in ('bala@bigshortfilms.com','team@bigshortfilms.com') and status='active' and pin_hash = public._pin_hash(p_pin) limit 1;
  insert into public.app_login_attempts(ip, ok) values (v_ip, found);
  if u.id is null then return json_build_object('ok', false, 'remaining', greatest(0, 7 - v_fail_ip)); end if;
  v_token := encode(gen_random_bytes(32), 'hex');
  insert into public.app_sessions(token, role, user_id, org_id) values (v_token, public._app_role(u.role), u.id, u.org_id);
  update public.app_users set last_login = now() where id = u.id;
  return json_build_object('ok', true, 'token', v_token, 'role', public._app_role(u.role));
end $function$;

create or replace function public.app_verify_pin(p_token text, p_pin text)
returns json language plpgsql security definer set search_path to 'public','extensions' as $function$
declare u public.app_users := public._session_user(p_token); v_ip text := public._req_ip(); v_fail int;
begin
  if u.id is null then return json_build_object('ok', false, 'auth', false); end if;
  select count(*) into v_fail from public.app_login_attempts where not ok and ip = v_ip and at > now() - interval '15 minutes';
  if v_fail >= 8 then return json_build_object('ok', false, 'locked', true); end if;
  if u.pin_hash = public._pin_hash(p_pin) then return json_build_object('ok', true); end if;
  insert into public.app_login_attempts(ip, ok) values (v_ip, false);
  return json_build_object('ok', false, 'reason', 'wrong_old');
end $function$;

create or replace function public.app_change_pin(p_token text, p_old_pin text, p_new_pin text)
returns json language plpgsql security definer set search_path to 'public','extensions' as $function$
declare u public.app_users := public._session_user(p_token); v_ip text := public._req_ip(); v_fail int;
begin
  if u.id is null then return json_build_object('ok', false, 'auth', false); end if;
  select count(*) into v_fail from public.app_login_attempts where not ok and ip = v_ip and at > now() - interval '15 minutes';
  if v_fail >= 8 then return json_build_object('ok', false, 'locked', true); end if;
  if coalesce(p_new_pin,'') !~ '^[0-9]{4}$' then return json_build_object('ok', false, 'reason', 'format'); end if;
  if u.pin_hash <> public._pin_hash(p_old_pin) then
    insert into public.app_login_attempts(ip, ok) values (v_ip, false);
    return json_build_object('ok', false, 'reason', 'wrong_old');
  end if;
  update public.app_users set pin_hash = public._pin_hash(p_new_pin), updated_at = now() where id = u.id;
  delete from public.app_sessions where user_id = u.id and token <> p_token;
  return json_build_object('ok', true);
end $function$;

create or replace function public.me_get(p_token text)
returns json language plpgsql security definer set search_path to 'public' as $$
declare u public.app_users := public._session_user(p_token); v_org text;
begin
  if u.id is null then return json_build_object('ok', false, 'auth', false); end if;
  v_org := public._session_org(p_token);
  return json_build_object('ok', true, 'user', public._user_json(u), 'org', public._org_json(v_org),
    'home_org', u.org_id, 'can_manage', public._can_manage(u, v_org), 'super', u.role = 'super_admin');
end $$;

create or replace function public.me_update(p_token text, p jsonb)
returns json language plpgsql security definer set search_path to 'public' as $$
declare u public.app_users := public._session_user(p_token);
begin
  if u.id is null then return json_build_object('ok', false, 'auth', false); end if;
  if length(trim(coalesce(p->>'name',''))) = 0 then return json_build_object('ok', false, 'reason', 'name'); end if;
  update public.app_users set name = left(trim(p->>'name'),60), email = nullif(trim(coalesce(p->>'email','')),''),
    phone = nullif(trim(coalesce(p->>'phone','')),''), designation = nullif(trim(coalesce(p->>'designation','')),''),
    prefs = coalesce(p->'prefs', prefs), updated_at = now()
  where id = u.id returning * into u;
  return json_build_object('ok', true, 'user', public._user_json(u));
end $$;

create or replace function public.org_get(p_token text, p_org text default null)
returns json language plpgsql security definer set search_path to 'public' as $$
declare u public.app_users := public._session_user(p_token); v_org text := coalesce(p_org, public._session_org(p_token));
begin
  if u.id is null then return json_build_object('ok', false, 'auth', false); end if;
  if not public._can_manage(u, v_org) then return json_build_object('ok', false, 'forbidden', true); end if;
  return json_build_object('ok', true, 'org', public._org_json(v_org));
end $$;

create or replace function public.org_update(p_token text, p_org text, p jsonb)
returns json language plpgsql security definer set search_path to 'public' as $$
declare u public.app_users := public._session_user(p_token);
begin
  if u.id is null then return json_build_object('ok', false, 'auth', false); end if;
  if not public._can_manage(u, p_org) then return json_build_object('ok', false, 'forbidden', true); end if;
  if p ? 'name' and length(trim(coalesce(p->>'name',''))) = 0 then return json_build_object('ok', false, 'reason', 'name'); end if;
  if p ? 'logo' and length(coalesce(p->>'logo','')) > 400000 then return json_build_object('ok', false, 'reason', 'logo_size'); end if;
  if p_org = (select org_id from public.app_users where id = u.id) and p->>'status' = 'inactive' then return json_build_object('ok', false, 'reason', 'self'); end if;
  update public.orgs set
    name = case when p ? 'name' then left(trim(p->>'name'),80) else name end,
    short = case when p ? 'short' and length(trim(coalesce(p->>'short','')))>0 then upper(left(trim(p->>'short'),5)) else short end,
    color = case when p ? 'color' and (p->>'color') ~ '^#[0-9a-fA-F]{6}$' then p->>'color' else color end,
    logo = case when p ? 'logo' then nullif(p->>'logo','') else logo end,
    domain = case when p ? 'domain' and u.role = 'super_admin' and length(regexp_replace(lower(coalesce(p->>'domain','')), '[^a-z0-9.-]', '', 'g'))>0
      then regexp_replace(lower(p->>'domain'), '[^a-z0-9.-]', '', 'g') else domain end,
    status = case when p ? 'status' and u.role = 'super_admin' and (p->>'status') in ('active','inactive') then p->>'status' else status end,
    updated_at = now()
  where id = p_org;
  return json_build_object('ok', true, 'org', public._org_json(p_org));
end $$;

create or replace function public.orgs_list(p_token text)
returns json language plpgsql security definer set search_path to 'public' as $$
declare u public.app_users := public._session_user(p_token);
begin
  if u.id is null then return json_build_object('ok', false, 'auth', false); end if;
  if u.role <> 'super_admin' then return json_build_object('ok', false, 'forbidden', true); end if;
  return json_build_object('ok', true, 'orgs', coalesce((select json_agg(public._org_json(id) order by created_at) from public.orgs),'[]'::json));
end $$;

create or replace function public.org_create(p_token text, p jsonb, p_state jsonb)
returns json language plpgsql security definer set search_path to 'public' as $$
declare u public.app_users := public._session_user(p_token); v_name text := trim(coalesce(p->>'name',''));
  v_base text; v_id text; v_n int := 1; v_admin text := trim(coalesce(p->>'admin_name','')); v_user text; v_pin text; v_dom text;
begin
  if u.id is null then return json_build_object('ok', false, 'auth', false); end if;
  if u.role <> 'super_admin' then return json_build_object('ok', false, 'forbidden', true); end if;
  if v_name = '' or v_admin = '' then return json_build_object('ok', false, 'reason', 'missing'); end if;
  if p_state is null or jsonb_typeof(p_state->'projects') <> 'array' then return json_build_object('ok', false, 'reason', 'state'); end if;
  v_base := trim(both '-' from regexp_replace(lower(v_name), '[^a-z0-9]+', '-', 'g'));
  if v_base = '' then v_base := 'org'; end if;
  v_id := v_base;
  while exists (select 1 from public.orgs where id = v_id) loop v_n := v_n + 1; v_id := v_base || '-' || v_n; end loop;
  v_dom := regexp_replace(lower(coalesce(p->>'domain','')), '[^a-z0-9.-]', '', 'g');
  if v_dom = '' then v_dom := replace(v_id,'-','') || '.com'; end if;
  insert into public.orgs(id,name,short,color,state_id,domain) values (v_id, left(v_name,80),
    upper(left(coalesce(nullif(trim(coalesce(p->>'short','')),''), nullif(regexp_replace(initcap(v_name), '[^A-Z]', '', 'g'),''), 'ORG'),5)),
    case when (p->>'color') ~ '^#[0-9a-fA-F]{6}$' then p->>'color' else '#e6f0e6' end, 'org_' || v_id, v_dom);
  insert into public.app_state(id, data, updated_at, updated_by) values ('org_' || v_id, p_state, clock_timestamp(), 'admin');
  v_user := public._gen_username(v_admin, v_dom);
  v_pin := public._rand_pin();
  insert into public.app_users(org_id,username,pin_hash,name,designation,role,access)
    values (v_id, v_user, public._pin_hash(v_pin), left(v_admin,60), 'Administrator', 'org_admin', '{pre,prod,post}');
  return json_build_object('ok', true, 'org', public._org_json(v_id), 'username', v_user, 'pin', v_pin);
end $$;

create or replace function public.org_switch(p_token text, p_org text)
returns json language plpgsql security definer set search_path to 'public' as $$
declare u public.app_users := public._session_user(p_token);
begin
  if u.id is null then return json_build_object('ok', false, 'auth', false); end if;
  if u.role <> 'super_admin' then return json_build_object('ok', false, 'forbidden', true); end if;
  if not exists (select 1 from public.orgs where id = p_org) then return json_build_object('ok', false, 'reason', 'missing'); end if;
  update public.app_sessions set org_id = p_org where token = p_token;
  return json_build_object('ok', true);
end $$;

create or replace function public.users_list(p_token text, p_org text default null)
returns json language plpgsql security definer set search_path to 'public' as $$
declare u public.app_users := public._session_user(p_token); v_org text := coalesce(p_org, public._session_org(p_token));
begin
  if u.id is null then return json_build_object('ok', false, 'auth', false); end if;
  if not public._can_manage(u, v_org) then return json_build_object('ok', false, 'forbidden', true); end if;
  return json_build_object('ok', true, 'users', coalesce((select json_agg(public._user_json(x) order by
    case x.role when 'super_admin' then 0 when 'org_admin' then 1 else 2 end, lower(x.name)) from public.app_users x where x.org_id = v_org),'[]'::json));
end $$;

-- usernames are always generated here; the super_admin role can never be assigned
create or replace function public.user_save(p_token text, p jsonb)
returns json language plpgsql security definer set search_path to 'public' as $$
declare me public.app_users := public._session_user(p_token); t public.app_users; v_org text; v_pin text; v_role text := p->>'role'; v_access text[];
begin
  if me.id is null then return json_build_object('ok', false, 'auth', false); end if;
  if nullif(p->>'id','') is not null then
    select * into t from public.app_users where id = (p->>'id')::uuid;
    if not found then return json_build_object('ok', false, 'reason', 'missing'); end if;
    v_org := t.org_id;
  else
    v_org := coalesce(nullif(p->>'org_id',''), public._session_org(p_token));
  end if;
  if not public._can_manage(me, v_org) then return json_build_object('ok', false, 'forbidden', true); end if;
  if length(trim(coalesce(p->>'name',''))) = 0 then return json_build_object('ok', false, 'reason', 'name'); end if;
  if t.role = 'super_admin' then
    if me.role <> 'super_admin' then return json_build_object('ok', false, 'forbidden', true); end if;
    v_role := 'super_admin';
  elsif v_role is null or v_role not in ('org_admin','project_manager','production_lead','creative_lead','editor','team_member') then
    return json_build_object('ok', false, 'reason', 'role');
  end if;
  if t.id = me.id and (v_role <> me.role or coalesce(p->>'status','active') <> 'active') then return json_build_object('ok', false, 'reason', 'self'); end if;
  select coalesce(array_agg(distinct a), '{}') into v_access from jsonb_array_elements_text(coalesce(p->'access','[]'::jsonb)) a where a in ('pre','prod','post');
  if public._app_role(v_role) = 'admin' then v_access := '{pre,prod,post}'; end if;
  if t.id is null then
    v_pin := case when coalesce(p->>'pin','') ~ '^[0-9]{4}$' then p->>'pin' else public._rand_pin() end;
    insert into public.app_users(org_id,username,pin_hash,name,email,phone,designation,role,access,status)
    values (v_org, public._gen_username(p->>'name', (select domain from public.orgs where id = v_org)), public._pin_hash(v_pin),
      left(trim(p->>'name'),60), nullif(trim(coalesce(p->>'email','')),''), nullif(trim(coalesce(p->>'phone','')),''),
      nullif(trim(coalesce(p->>'designation','')),''), v_role, v_access, case when p->>'status' = 'inactive' then 'inactive' else 'active' end)
    returning * into t;
  else
    update public.app_users set name = left(trim(p->>'name'),60), email = nullif(trim(coalesce(p->>'email','')),''),
      phone = nullif(trim(coalesce(p->>'phone','')),''), designation = nullif(trim(coalesce(p->>'designation','')),''),
      role = v_role, access = v_access, status = case when p->>'status' = 'inactive' then 'inactive' else 'active' end, updated_at = now()
    where id = t.id returning * into t;
    if t.status <> 'active' then delete from public.app_sessions where user_id = t.id; end if;
    update public.app_sessions set role = public._app_role(t.role) where user_id = t.id;
  end if;
  return json_build_object('ok', true, 'user', public._user_json(t), 'pin', v_pin);
end $$;

-- admin / super admin set a chosen PIN, or generate one when p_pin is null
create or replace function public.user_set_pin(p_token text, p_id uuid, p_pin text default null)
returns json language plpgsql security definer set search_path to 'public' as $$
declare me public.app_users := public._session_user(p_token); t public.app_users; v_pin text;
begin
  if me.id is null then return json_build_object('ok', false, 'auth', false); end if;
  select * into t from public.app_users where id = p_id;
  if not found or not public._can_manage(me, t.org_id) or (t.role = 'super_admin' and me.role <> 'super_admin') then
    return json_build_object('ok', false, 'forbidden', true); end if;
  if p_pin is not null and p_pin !~ '^[0-9]{4}$' then return json_build_object('ok', false, 'reason', 'format'); end if;
  v_pin := coalesce(p_pin, public._rand_pin());
  update public.app_users set pin_hash = public._pin_hash(v_pin), updated_at = now() where id = t.id;
  if t.id <> me.id then delete from public.app_sessions where user_id = t.id; end if;
  return json_build_object('ok', true, 'pin', v_pin, 'username', t.username);
end $$;

create or replace function public.user_delete(p_token text, p_id uuid)
returns json language plpgsql security definer set search_path to 'public' as $$
declare me public.app_users := public._session_user(p_token); t public.app_users;
begin
  if me.id is null then return json_build_object('ok', false, 'auth', false); end if;
  select * into t from public.app_users where id = p_id;
  if not found or t.id = me.id or t.role = 'super_admin' or not public._can_manage(me, t.org_id) then
    return json_build_object('ok', false, 'forbidden', true); end if;
  delete from public.app_users where id = t.id;
  return json_build_object('ok', true);
end $$;

revoke execute on function public._pin_hash(text), public._rand_pin(), public._gen_username(text,text), public._session_user(text), public._session_org(text),
  public._session_state_id(text), public._can_manage(public.app_users,text), public._org_json(text), public._user_json(public.app_users),
  public._app_role(text), public._session_role(text) from public, anon, authenticated;
