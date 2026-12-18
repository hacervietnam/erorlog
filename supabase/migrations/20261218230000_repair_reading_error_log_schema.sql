-- Repair migration: re-apply the idempotent schema without an unclosed explicit transaction.
-- Keep this as a NEW migration because the prior version may already be recorded remotely.

-- IELTS Reading Error Log: initial Supabase schema and security policies
-- Generated from reading_error_log_supabase.sql for Supabase CLI migrations.
-- Target project ref: xmjjmhctclkcnufftwqx

-- IELTS Reading Error Log — Supabase PostgreSQL schema
-- Apply this file through Supabase CLI from the linked repository.
-- Safe browser credentials: Project URL + Publishable key only. Never expose service_role/secret keys.


-- -----------------------------------------------------------------------------
-- 1. User profiles (one row per auth.users user)
-- -----------------------------------------------------------------------------
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text,
  full_name text,
  email text,
  avatar_url text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint profiles_username_format check (
    username is null or username ~ '^[a-z0-9_][a-z0-9_.-]{2,23}$'
  )
);

-- Global case-insensitive username uniqueness; NULL is allowed for first-time Google OAuth users.
create unique index if not exists profiles_username_lower_uidx
  on public.profiles (lower(username))
  where username is not null;

-- -----------------------------------------------------------------------------
-- 2. Reading sessions (the existing app's “Bài luyện” tabs)
-- -----------------------------------------------------------------------------
create table if not exists public.reading_sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  legacy_id text,
  session_name text not null default 'Bài luyện',
  test_name text,
  test_source text,
  test_date date,
  score numeric(5,2),
  total_questions integer check (total_questions is null or total_questions >= 0),
  correct_answers integer check (correct_answers is null or correct_answers >= 0),
  notes text,
  app_metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  -- Composite key is used by reading_errors to enforce same-owner session references.
  constraint reading_sessions_id_user_unique unique (id, user_id),
  constraint reading_sessions_user_legacy_unique unique (user_id, legacy_id)
);

create index if not exists reading_sessions_user_updated_idx
  on public.reading_sessions (user_id, updated_at desc);

-- -----------------------------------------------------------------------------
-- 3. Reading errors (all columns used by the current HTML are retained)
-- -----------------------------------------------------------------------------
create table if not exists public.reading_errors (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  session_id uuid not null,
  legacy_id text,
  error_date date,
  passage_number smallint check (passage_number is null or passage_number in (1,2,3)),
  question_number text,
  question_type text,
  question_text text,
  user_answer text,
  correct_answer text,
  error_reason text,
  vocabulary text,
  explanation text,
  notes text,
  lesson text,
  app_metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint reading_errors_session_owner_fk
    foreign key (session_id, user_id)
    references public.reading_sessions (id, user_id)
    on delete cascade,
  constraint reading_errors_user_legacy_unique unique (user_id, legacy_id)
);

create index if not exists reading_errors_user_session_date_idx
  on public.reading_errors (user_id, session_id, error_date desc);
create index if not exists reading_errors_user_passage_idx
  on public.reading_errors (user_id, passage_number);
create index if not exists reading_errors_user_reason_idx
  on public.reading_errors (user_id, error_reason);

-- -----------------------------------------------------------------------------
-- 4. updated_at trigger
-- -----------------------------------------------------------------------------
create or replace function public.set_updated_at()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists profiles_set_updated_at on public.profiles;
create trigger profiles_set_updated_at
before update on public.profiles
for each row execute function public.set_updated_at();

drop trigger if exists reading_sessions_set_updated_at on public.reading_sessions;
create trigger reading_sessions_set_updated_at
before update on public.reading_sessions
for each row execute function public.set_updated_at();

drop trigger if exists reading_errors_set_updated_at on public.reading_errors;
create trigger reading_errors_set_updated_at
before update on public.reading_errors
for each row execute function public.set_updated_at();

-- -----------------------------------------------------------------------------
-- 5. Automatically create a profile after Email/Password or Google Auth signup
-- -----------------------------------------------------------------------------
create or replace function public.handle_new_auth_user()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  meta_username text;
  meta_full_name text;
  meta_avatar text;
begin
  meta_username := nullif(lower(btrim(coalesce(new.raw_user_meta_data->>'username',''))), '');
  if meta_username !~ '^[a-z0-9_][a-z0-9_.-]{2,23}$' then
    meta_username := null;
  end if;

  meta_full_name := nullif(btrim(coalesce(
    new.raw_user_meta_data->>'full_name',
    new.raw_user_meta_data->>'name',
    ''
  )), '');
  meta_avatar := nullif(coalesce(
    new.raw_user_meta_data->>'avatar_url',
    new.raw_user_meta_data->>'picture',
    ''
  ), '');

  insert into public.profiles as existing_profile (id, username, full_name, email, avatar_url)
  values (new.id, meta_username, meta_full_name, new.email, meta_avatar)
  on conflict (id) do update
    set email = excluded.email,
        full_name = coalesce(existing_profile.full_name, excluded.full_name),
        avatar_url = coalesce(existing_profile.avatar_url, excluded.avatar_url);

  return new;
end;
$$;

drop trigger if exists on_auth_user_created_profile on auth.users;
create trigger on_auth_user_created_profile
after insert on auth.users
for each row execute function public.handle_new_auth_user();

-- Keep the profile email in sync if the Auth user changes their email later.
drop trigger if exists on_auth_user_updated_profile on auth.users;
create trigger on_auth_user_updated_profile
after update of email, raw_user_meta_data on auth.users
for each row execute function public.handle_new_auth_user();

-- -----------------------------------------------------------------------------
-- 6. Username RPCs
--    Availability returns only a boolean (not another user's profile details).
-- -----------------------------------------------------------------------------
create or replace function public.is_username_available(p_username text)
returns boolean
language plpgsql
stable
security definer
set search_path = public, pg_temp
as $$
declare
  normalized text;
begin
  normalized := lower(btrim(coalesce(p_username, '')));
  if normalized !~ '^[a-z0-9_][a-z0-9_.-]{2,23}$' then
    return false;
  end if;

  return not exists (
    select 1
    from public.profiles p
    where lower(p.username) = normalized
      and p.id <> coalesce(auth.uid(), '00000000-0000-0000-0000-000000000000'::uuid)
  );
end;
$$;

create or replace function public.set_my_username(p_username text)
returns text
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  normalized text;
  saved_username text;
begin
  if auth.uid() is null then
    raise exception 'AUTH_REQUIRED' using errcode = '42501';
  end if;

  normalized := lower(btrim(coalesce(p_username, '')));
  if normalized !~ '^[a-z0-9_][a-z0-9_.-]{2,23}$' then
    raise exception 'USERNAME_INVALID' using errcode = '22023';
  end if;

  update public.profiles
     set username = normalized
   where id = auth.uid()
   returning username into saved_username;

  if saved_username is null then
    raise exception 'PROFILE_NOT_FOUND' using errcode = 'P0002';
  end if;

  return saved_username;
exception
  when unique_violation then
    raise exception 'USERNAME_TAKEN' using errcode = '23505';
end;
$$;

-- -----------------------------------------------------------------------------
-- 7. Row Level Security
-- -----------------------------------------------------------------------------
alter table public.profiles enable row level security;
alter table public.reading_sessions enable row level security;
alter table public.reading_errors enable row level security;

-- Profiles: users can read their own row and update only full_name/avatar_url.
drop policy if exists profiles_select_own on public.profiles;
create policy profiles_select_own
on public.profiles for select to authenticated
using (id = auth.uid());

drop policy if exists profiles_update_own on public.profiles;
create policy profiles_update_own
on public.profiles for update to authenticated
using (id = auth.uid())
with check (id = auth.uid());

-- Sessions: every operation is scoped to auth.uid().
drop policy if exists reading_sessions_select_own on public.reading_sessions;
create policy reading_sessions_select_own
on public.reading_sessions for select to authenticated
using (user_id = auth.uid());

drop policy if exists reading_sessions_insert_own on public.reading_sessions;
create policy reading_sessions_insert_own
on public.reading_sessions for insert to authenticated
with check (user_id = auth.uid());

drop policy if exists reading_sessions_update_own on public.reading_sessions;
create policy reading_sessions_update_own
on public.reading_sessions for update to authenticated
using (user_id = auth.uid())
with check (user_id = auth.uid());

drop policy if exists reading_sessions_delete_own on public.reading_sessions;
create policy reading_sessions_delete_own
on public.reading_sessions for delete to authenticated
using (user_id = auth.uid());

-- Errors: own records only; the composite FK proves the linked session has the same owner.
drop policy if exists reading_errors_select_own on public.reading_errors;
create policy reading_errors_select_own
on public.reading_errors for select to authenticated
using (user_id = auth.uid());

drop policy if exists reading_errors_insert_own on public.reading_errors;
create policy reading_errors_insert_own
on public.reading_errors for insert to authenticated
with check (user_id = auth.uid());

drop policy if exists reading_errors_update_own on public.reading_errors;
create policy reading_errors_update_own
on public.reading_errors for update to authenticated
using (user_id = auth.uid())
with check (user_id = auth.uid());

drop policy if exists reading_errors_delete_own on public.reading_errors;
create policy reading_errors_delete_own
on public.reading_errors for delete to authenticated
using (user_id = auth.uid());

-- -----------------------------------------------------------------------------
-- 8. Explicit grants: no anonymous access to personal data.
-- -----------------------------------------------------------------------------
revoke all on table public.profiles from anon, authenticated;
revoke all on table public.reading_sessions from anon, authenticated;
revoke all on table public.reading_errors from anon, authenticated;

grant select on table public.profiles to authenticated;
grant update (full_name, avatar_url) on table public.profiles to authenticated;

grant select, insert, update, delete on table public.reading_sessions to authenticated;
grant select, insert, update, delete on table public.reading_errors to authenticated;

revoke all on function public.is_username_available(text) from public;
revoke all on function public.set_my_username(text) from public;
grant execute on function public.is_username_available(text) to anon, authenticated;
grant execute on function public.set_my_username(text) to authenticated;


-- -----------------------------------------------------------------------------
-- 9. Optional verification queries (run after the script)
-- -----------------------------------------------------------------------------
-- select tablename, rowsecurity from pg_tables
-- where schemaname = 'public'
--   and tablename in ('profiles','reading_sessions','reading_errors');
--
-- select schemaname, tablename, policyname, roles, cmd, qual, with_check
-- from pg_policies
-- where schemaname = 'public'
--   and tablename in ('profiles','reading_sessions','reading_errors')
-- order by tablename, policyname;
