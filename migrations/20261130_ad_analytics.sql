-- Run once in the project's Supabase SQL Editor. No existing tables are altered.
begin;
create table if not exists public.ad_visits (
 id uuid primary key, visitor_id uuid not null, started_at timestamptz not null default now(),
 source text not null, medium text not null, campaign text not null, content text not null,
 landing_path text not null, device text not null
);
create table if not exists public.ad_pageviews (
 id uuid primary key, visit_id uuid not null references public.ad_visits(id) on delete cascade,
 viewed_at timestamptz not null default now(), path text not null,
 active_seconds integer not null default 0 check(active_seconds between 0 and 1800),
 scroll_percent integer not null default 0 check(scroll_percent between 0 and 100)
);
create table if not exists public.ad_order_links (
 order_id text primary key, visit_id uuid not null references public.ad_visits(id) on delete cascade,
 linked_at timestamptz not null default now()
);
create table if not exists public.ad_campaign_plans (
 id uuid primary key, name text not null, campaign text not null, content text not null default '',
 starts_at timestamptz not null, ends_at timestamptz not null,
 budget numeric not null check(budget >= 0), spend numeric check(spend >= 0),
 note text not null default '', check(ends_at > starts_at)
);
create index if not exists ad_visits_started on public.ad_visits(started_at);
create index if not exists ad_pageviews_visit on public.ad_pageviews(visit_id, viewed_at);
create index if not exists ad_links_visit on public.ad_order_links(visit_id);
alter table public.ad_visits enable row level security;
alter table public.ad_pageviews enable row level security;
alter table public.ad_order_links enable row level security;
alter table public.ad_campaign_plans enable row level security;
revoke all on public.ad_visits, public.ad_pageviews, public.ad_order_links, public.ad_campaign_plans from anon, authenticated;
grant all on public.ad_visits, public.ad_pageviews, public.ad_order_links, public.ad_campaign_plans to service_role;
-- A delayed beacon must never overwrite a newer, larger duration/scroll value.
create or replace function public.ad_record_engagement(p_page uuid, p_visit uuid, p_seconds integer, p_scroll integer)
returns void language sql security invoker set search_path = '' as $$
 update public.ad_pageviews set
 active_seconds = greatest(active_seconds, least(1800, greatest(0, p_seconds))),
 scroll_percent = greatest(scroll_percent, least(100, greatest(0, p_scroll)))
 where id = p_page and visit_id = p_visit;
$$;
revoke all on function public.ad_record_engagement(uuid, uuid, integer, integer) from public, anon, authenticated;
grant execute on function public.ad_record_engagement(uuid, uuid, integer, integer) to service_role;
commit;
