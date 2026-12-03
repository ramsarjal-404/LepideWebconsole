-- Tenant schema auditor: audit events and what the sink keeps beside them (data model §4, auditor.md §3.1, §9.1, §9.8).
-- The server's role may only insert into and read audit_events; partitions are created and dropped only by the two security-definer
-- functions below, owned by the owner role.

create extension if not exists pg_trgm;

create schema if not exists auditor;
grant usage on schema auditor to $app_role$;

create table auditor.audit_events (
    id                 uuid not null,
    tenant_id          uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    data_source_id     uuid not null,
    source_kind        text not null,
    occurred_at        timestamptz not null,
    received_at        timestamptz not null,
    category           text not null,
    operation          text not null,
    actor_identity_id  uuid null,
    actor_name         text null,
    target_kind        text null,
    target_resource_id uuid null,
    target_identity_id uuid null,
    target_path        text null,
    target_class       text null,
    what               jsonb not null,
    where_host         text null,
    from_host          text null,
    from_ip            text null,
    outcome            text not null check (outcome in ('success', 'failure')),
    source_event_id    text null,
    dedupe_key         text not null,
    time_suspect       bool not null default false,
    created_at         timestamptz not null default now(),
    primary key (id, occurred_at),
    unique (data_source_id, dedupe_key, occurred_at)
) partition by range (occurred_at);

create index audit_events_time on auditor.audit_events (occurred_at);
create index audit_events_category on auditor.audit_events (category, occurred_at);
create index audit_events_source_category on auditor.audit_events (data_source_id, category, occurred_at);
create index audit_events_operation on auditor.audit_events (category, operation, occurred_at);
create index audit_events_actor on auditor.audit_events (actor_identity_id, occurred_at);
create index audit_events_target_resource on auditor.audit_events (target_resource_id, occurred_at);
create index audit_events_target_identity on auditor.audit_events (target_identity_id, occurred_at);
create index audit_events_path on auditor.audit_events using gin (lower(target_path) gin_trgm_ops);

grant select, insert on auditor.audit_events to $app_role$;

create table auditor.event_batches (
    id              uuid primary key,
    tenant_id       uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    data_source_id  uuid not null,
    source_kind     text not null,
    received_at     timestamptz not null,
    inserted_count  int not null,
    duplicate_count int not null,
    too_old_count   int not null,
    invalid_count   int not null,
    categories      text[] not null,
    occurred_from   timestamptz not null,
    occurred_to     timestamptz not null,
    created_at      timestamptz not null default now()
);
create index event_batches_received on auditor.event_batches (received_at);

create table auditor.source_coverage (
    data_source_id uuid primary key,
    tenant_id      uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    source_kind    text not null,
    events_from    timestamptz null,
    activity_from  timestamptz null,
    state_from     timestamptz null,
    last_event_at  timestamptz null,
    audited        bool not null default false,
    gaps           jsonb not null default '[]',
    created_at     timestamptz not null default now(),
    updated_at     timestamptz not null default now()
);

create table auditor.account_activity (
    identity_id          uuid primary key,
    tenant_id            uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    data_source_id       uuid not null,
    last_logon_at        timestamptz null,
    last_logon_from      text null,
    last_failed_logon_at timestamptz null,
    last_lockout_at      timestamptz null,
    created_at           timestamptz not null default now(),
    updated_at           timestamptz not null default now()
);

grant select, insert, update, delete on auditor.event_batches, auditor.source_coverage, auditor.account_activity to $app_role$;

-- The retention cut-off (auditor.md §9.8 item 1): the first day of the month that is the retention period before the current month, UTC.
create function auditor.retention_cutoff() returns date
language sql stable security definer set search_path = auditor, pg_temp set timezone = 'UTC' as $$
    select (date_trunc('month', now()) - make_interval(months =>
        coalesce((select (value #>> '{}')::int from core.settings where key = 'core.retention.audit_events_months'), 12)))::date;
$$;

-- Creates the partition for the month that holds the given date, if it is missing. Refuses a month before the retention cut-off
-- and one more than three months ahead of the current month. Month boundaries are UTC whatever the session's zone (data model §4).
create function auditor.ensure_partition(month date) returns text
language plpgsql security definer set search_path = auditor, pg_temp set timezone = 'UTC' as $$
declare
    first_day date := date_trunc('month', month)::date;
    name text := format('audit_events_y%sm%s', to_char(first_day, 'YYYY'), to_char(first_day, 'MM'));
begin
    if first_day < auditor.retention_cutoff() then
        raise exception 'auditor.ensure_partition: % is before the retention cut-off', first_day using errcode = '22023';
    end if;
    if first_day > (date_trunc('month', now()) + interval '3 months')::date then
        raise exception 'auditor.ensure_partition: % is more than three months ahead', first_day using errcode = '22023';
    end if;
    if to_regclass('auditor.' || name) is null then
        execute format('create table auditor.%I partition of auditor.audit_events for values from (%L) to (%L)',
                       name, first_day::timestamptz, (first_day + interval '1 month')::timestamptz);
    end if;
    return name;
end;
$$;

-- Drops the partition of a month that ends on or before the retention cut-off. Refuses any month less than 3 months old.
create function auditor.drop_expired_partition(month date) returns bigint
language plpgsql security definer set search_path = auditor, pg_temp set timezone = 'UTC' as $$
declare
    first_day date := date_trunc('month', month)::date;
    name text := format('audit_events_y%sm%s', to_char(first_day, 'YYYY'), to_char(first_day, 'MM'));
    rows bigint;
begin
    if first_day + interval '1 month' > auditor.retention_cutoff()
       or first_day + interval '1 month' > date_trunc('month', now()) - interval '3 months' then
        raise exception 'auditor.drop_expired_partition: % is inside the retention period', first_day using errcode = '22023';
    end if;
    if to_regclass('auditor.' || name) is null then
        return 0;
    end if;
    execute format('select count(*) from auditor.%I', name) into rows;
    execute format('drop table auditor.%I', name);
    return rows;
end;
$$;

revoke all on function auditor.retention_cutoff(), auditor.ensure_partition(date), auditor.drop_expired_partition(date) from public;
grant execute on function auditor.retention_cutoff(), auditor.ensure_partition(date), auditor.drop_expired_partition(date) to $app_role$;
