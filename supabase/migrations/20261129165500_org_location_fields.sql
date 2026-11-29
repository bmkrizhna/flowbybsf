-- Adds city/address/phone/email to orgs and exposes them through _org_json / org_update (applied via Supabase migration org_location_fields)
alter table public.orgs add column if not exists city text, add column if not exists address text, add column if not exists phone text, add column if not exists email text;
-- _org_json and org_update were re-created with the new fields; see the applied migration for the full function bodies.
