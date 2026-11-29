-- Run as the database owner in the Supabase SQL editor. Re-runnable migration.
begin;
create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;
create schema if not exists study_private;
revoke all on schema study_private from public, anon, authenticated;
create table if not exists study_private.config (
  singleton boolean primary key default true check (singleton),
  signing_secret text not null check (length(signing_secret) >= 32)
);
revoke all on study_private.config from public, anon, authenticated;

create table if not exists public.datasets (
  dataset_hash text primary key check (dataset_hash ~ '^[a-f0-9]{64}$'),
  manifest jsonb not null,
  created_at timestamptz not null default now()
);
create table if not exists public.nice_tasks (
  id text primary key, description text not null
);
create table if not exists public.pairs (
  pair_id text primary key,
  dataset_hash text not null references public.datasets(dataset_hash),
  attack_id text not null, attack_name text not null, attack_description text not null,
  attack_tactics text,
  nice_task_id text not null references public.nice_tasks(id),
  nice_task_description text not null,
  prelabel text not null check (prelabel in ('AI_UNCERTAIN','AI_RELEVANT','AI_NOT_RELEVANT')),
  candidate_rank integer check (candidate_rank > 0), similarity double precision,
  threshold_distance double precision check (threshold_distance >= 0),
  model_disagreement boolean not null default false,
  is_control boolean not null default false,
  control_label text check (control_label in ('DIRECTLY_RELEVANT','CONTEXT_DEPENDENT','NOT_RELEVANT')),
  check ((is_control and control_label is not null) or (not is_control and control_label is null)),
  unique(attack_id, nice_task_id), unique(pair_id, dataset_hash)
);
create table if not exists public.contributors (
  id uuid primary key default gen_random_uuid(),
  anonymous_identifier text not null unique check (anonymous_identifier ~ '^[a-f0-9]{64}$'),
  contributor_group text not null check (contributor_group in ('community','verified')),
  professional_profile text not null check (professional_profile in
    ('Academic/researcher','Cybersecurity practitioner','Student','Other')),
  experience_range text not null check (experience_range in ('Less than 1 year','1–3 years','4–7 years','8–15 years','16+ years')),
  attack_familiarity text not null check (attack_familiarity in ('None','Low','Medium','High')),
  nice_familiarity text not null check (nice_familiarity in ('None','Low','Medium','High')),
  consent_timestamp timestamptz not null default now(),
  created_at timestamptz not null default now()
);
create table if not exists public.annotations (
  id uuid primary key default gen_random_uuid(),
  pair_id text not null references public.pairs(pair_id),
  contributor_id uuid not null references public.contributors(id),
  human_label text not null check (human_label in ('DIRECTLY_RELEVANT','CONTEXT_DEPENDENT','NOT_RELEVANT','UNABLE_TO_ASSESS')),
  confidence text not null check (confidence in ('HIGH','MEDIUM','LOW')),
  alternative_task_id text references public.nice_tasks(id),
  no_alternative_known boolean not null default false,
  comment text not null default '' check (char_length(comment) <= 1000),
  created_at timestamptz not null default now(),
  app_version text not null check (length(app_version) between 1 and 80),
  dataset_hash text not null,
  sampling_strategy text not null check (length(sampling_strategy) between 1 and 200),
  sampling_seed text not null,
  contributor_group text not null check (contributor_group in ('community','verified')),
  foreign key(pair_id,dataset_hash) references public.pairs(pair_id,dataset_hash),
  unique(contributor_id,pair_id),
  check ((human_label = 'NOT_RELEVANT') or (alternative_task_id is null and not no_alternative_known)),
  check (not (no_alternative_known and alternative_task_id is not null))
);
create index if not exists annotations_pair_idx on public.annotations(pair_id);
create index if not exists annotations_dataset_idx on public.annotations(dataset_hash);

-- No table access for browser-facing roles. Only the narrowly signed RPC is exposed.
alter table public.datasets enable row level security;
alter table public.nice_tasks enable row level security;
alter table public.pairs enable row level security;
alter table public.contributors enable row level security;
alter table public.annotations enable row level security;
revoke all on public.datasets, public.nice_tasks, public.pairs, public.contributors, public.annotations
  from public, anon, authenticated;
revoke all on public.datasets, public.nice_tasks, public.pairs, public.contributors, public.annotations from service_role;
grant select, insert on public.datasets, public.nice_tasks, public.pairs to service_role;
grant select on public.contributors, public.annotations to service_role;
-- With no anon/authenticated table policies, RLS denies every direct row operation.
-- SECURITY DEFINER below is the sole participant path; search_path is fixed.

create or replace function public.configure_study(secret text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if length(secret) < 32 then raise exception 'Invalid secret'; end if;
  if exists(select 1 from public.contributors) and
     exists(select 1 from study_private.config where signing_secret <> secret) then
    raise exception 'Changing the identity secret would break participant continuity';
  end if;
  insert into study_private.config(singleton,signing_secret) values(true,secret)
    on conflict(singleton) do update set signing_secret=excluded.signing_secret;
end; $$;
revoke all on function public.configure_study(text) from public, anon, authenticated;
grant execute on function public.configure_study(text) to service_role;

create or replace function public.study_call(request_text text, signature text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  secret text; req jsonb; d jsonb; ident text; grp text; cid uuid; inserted_id uuid;
  result jsonb; seen jsonb; count_data jsonb; p public.pairs%rowtype;
  n integer; largest integer; target integer;
begin
  if length(request_text) > 16000 then raise exception 'Invalid request'; end if;
  select signing_secret into secret from study_private.config where singleton;
  if secret is null or signature is null or signature !~ '^[a-f0-9]{64}$' or
     extensions.hmac(convert_to(request_text,'UTF8'),convert_to(secret,'UTF8'),'sha256') <> decode(signature,'hex') then
    raise exception 'Unauthorized';
  end if;
  req := request_text::jsonb; d := req->'data'; ident := req->>'identifier'; grp := req->>'group';
  if (req->>'expires') is null or (req->>'expires')::bigint < extract(epoch from clock_timestamp()) or
     (req->>'expires')::bigint > extract(epoch from clock_timestamp()) + 180 or
     ident is null or ident !~ '^[a-f0-9]{64}$' or grp is null or grp not in ('community','verified') then
    raise exception 'Invalid request';
  end if;
  if req->>'action' = 'register' then
    if coalesce((d->>'consent')::boolean,false) is not true then raise exception 'Consent required'; end if;
    insert into public.contributors(anonymous_identifier,contributor_group,professional_profile,
                                   experience_range,attack_familiarity,nice_familiarity)
      values(ident,grp,d->>'professional_profile',d->>'experience_range',d->>'attack_familiarity',d->>'nice_familiarity')
      on conflict(anonymous_identifier) do nothing;
    select id into cid from public.contributors where anonymous_identifier=ident and contributor_group=grp;
    if cid is null then raise exception 'Identity group mismatch'; end if;
    return jsonb_build_object('id',cid);
  end if;
  select id into cid from public.contributors where anonymous_identifier=ident and contributor_group=grp;
  if req->>'action' = 'state' then
    if not exists(select 1 from public.datasets where dataset_hash=d->>'dataset_hash') then
      raise exception 'Dataset not provisioned';
    end if;
    select coalesce(jsonb_agg(pair_id),'[]'::jsonb) into seen from public.annotations where contributor_id=cid;
    select coalesce(jsonb_object_agg(pair_id,counts),'{}'::jsonb) into count_data from (
      select pair_id,jsonb_object_agg(human_label,votes.n) as counts from (
        select pair_id,human_label,count(*) as n from public.annotations
        where dataset_hash=d->>'dataset_hash' and human_label<>'UNABLE_TO_ASSESS'
        group by pair_id,human_label
      ) votes group by pair_id
    ) grouped;
    return jsonb_build_object('registered',cid is not null,'seen',seen,'counts',count_data);
  elsif req->>'action' = 'submit' then
    if cid is null then raise exception 'Registration required'; end if;
    -- Serializes independent submissions to the same pair: targets cannot overshoot.
    select * into p from public.pairs where pair_id=d->>'pair_id' for update;
    if not found or p.dataset_hash <> d->>'dataset_hash' then raise exception 'Unknown dataset or pair'; end if;
    if exists(select 1 from public.annotations where contributor_id=cid and pair_id=p.pair_id) then
      return jsonb_build_object('status','already_saved');
    end if;
    select coalesce(sum(v.n),0),coalesce(max(v.n),0) into n,largest from (
      select count(*) as n from public.annotations where pair_id=p.pair_id
      and human_label<>'UNABLE_TO_ASSESS' group by human_label
    ) v;
    target := case when n>=4 or (n>=3 and largest*2<=n) then 5 else 3 end;
    if n>=target then return jsonb_build_object('status','pair_complete'); end if;
    if d->>'alternative_task_id'=p.nice_task_id then raise exception 'Alternative must differ from current task'; end if;
    insert into public.annotations(pair_id,contributor_id,human_label,confidence,alternative_task_id,
      no_alternative_known,comment,app_version,dataset_hash,sampling_strategy,sampling_seed,contributor_group)
    values(p.pair_id,cid,d->>'human_label',d->>'confidence',nullif(d->>'alternative_task_id',''),
      coalesce((d->>'no_alternative_known')::boolean,false),coalesce(d->>'comment',''),
      d->>'app_version',p.dataset_hash,d->>'sampling_strategy',d->>'sampling_seed',grp)
    returning id into inserted_id;
    return jsonb_build_object('status','saved','id',inserted_id);
  end if;
  raise exception 'Unknown action';
end; $$;
revoke all on function public.study_call(text,text) from public, authenticated;
grant execute on function public.study_call(text,text) to anon;

create or replace function public.admin_snapshot() returns jsonb
language sql security definer set search_path = '' as $$
  select jsonb_build_object(
    'annotations',coalesce((select jsonb_agg(a) from public.annotations a),'[]'::jsonb),
    'contributors',coalesce((select jsonb_agg(c) from public.contributors c),'[]'::jsonb),
    'pairs',coalesce((select jsonb_agg(p) from public.pairs p),'[]'::jsonb),
    'datasets',coalesce((select jsonb_agg(d) from public.datasets d),'[]'::jsonb));
$$;
revoke all on function public.admin_snapshot() from public, anon, authenticated;
grant execute on function public.admin_snapshot() to service_role;

-- Atomic, repeatable operator import. A study is immutable once imported.
create or replace function public.bootstrap_study(payload jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare d text := payload->>'dataset_hash';
begin
  perform pg_advisory_xact_lock(742195031);
  if exists(select 1 from public.datasets where dataset_hash <> d) then
    raise exception 'Use a separate study database for a different dataset version';
  end if;
  insert into public.datasets(dataset_hash,manifest) values(d,payload->'manifest') on conflict do nothing;
  insert into public.nice_tasks(id,description)
    select key,value from jsonb_each_text(payload->'tasks') on conflict do nothing;
  insert into public.pairs(pair_id,dataset_hash,attack_id,attack_name,attack_description,attack_tactics,
    nice_task_id,nice_task_description,prelabel,candidate_rank,similarity,threshold_distance,
    model_disagreement,is_control,control_label)
  select p.pair_id,d,p.attack_id,p.attack_name,p.attack_description,p.attack_tactics,
    p.nice_task_id,p.nice_task_description,p.prelabel,p.candidate_rank,p.similarity,p.threshold_distance,
    p.model_disagreement,p.is_control,p.control_label
  from jsonb_to_recordset(payload->'pairs') as p(pair_id text,attack_id text,attack_name text,
    attack_description text,attack_tactics text,nice_task_id text,nice_task_description text,prelabel text,
    candidate_rank integer,similarity double precision,threshold_distance double precision,
    model_disagreement boolean,is_control boolean,control_label text)
  on conflict do nothing;
  if (select count(*) from public.pairs where dataset_hash=d) <> jsonb_array_length(payload->'pairs') then
    raise exception 'Dataset import count mismatch';
  end if;
  return jsonb_build_object('pairs',(select count(*) from public.pairs), 'tasks',(select count(*) from public.nice_tasks));
end; $$;
revoke all on function public.bootstrap_study(jsonb) from public, anon, authenticated;
grant execute on function public.bootstrap_study(jsonb) to service_role;
commit;
