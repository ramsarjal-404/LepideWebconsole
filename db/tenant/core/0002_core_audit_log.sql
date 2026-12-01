-- Tenant schema core: settings and the platform audit log. core.md §3, §9.4 (BD-55).

create table core.settings (
    key                 text primary key,
    tenant_id           uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    value               jsonb not null,
    updated_by          uuid null,
    changed_by_user_ids uuid[] not null default '{}',
    created_at          timestamptz not null default now(),
    updated_at          timestamptz not null default now(),
    version             int not null default 1
);

create table core.audit_log (
    seq            bigint primary key,
    tenant_id      uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    occurred_at    timestamptz not null,
    actor_kind     text not null check (actor_kind in ('user', 'api_key', 'service', 'ai')),
    actor_id       uuid null,
    actor_name     text not null,
    action         text not null check (action ~ '^[a-z0-9_]+(\.[a-z0-9_]+){2,}$'),
    target_kind    text null,
    target_id      text null,
    target_name    text null,
    outcome        text not null check (outcome in ('success', 'failure')),
    summary        text not null,
    details        jsonb null,
    ip             text null,
    correlation_id text null,
    prev_hash      bytea not null,
    hash           bytea not null,
    canonical      text not null,
    created_at     timestamptz not null default now()
);
create index audit_log_occurred on core.audit_log (occurred_at desc);

create table core.audit_log_head (
    tenant_id uuid primary key default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    last_seq  bigint not null,
    last_hash bytea null
);

create table core.audit_log_checkpoints (
    id            uuid primary key,
    tenant_id     uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    kind          text not null check (kind in ('retention', 'verification')),
    seq           bigint not null,
    hash          bytea null,
    result        text null check (result in ('ok', 'broken')),
    first_bad_seq bigint null,
    reason        text null,
    anchored_at   timestamptz null,
    created_at    timestamptz not null default now()
);
create index audit_log_checkpoints_kind on core.audit_log_checkpoints (kind, created_at desc);

-- No UPDATE on the audit log, for every role (core.md §9.4).
create function core.audit_log_reject_update() returns trigger language plpgsql as $$
begin
    raise exception 'core.audit_log is append-only';
end;
$$;
create trigger audit_log_no_update before update on core.audit_log
    for each row execute function core.audit_log_reject_update();

-- The only way old entries are removed. Takes no argument; never removes an entry younger than 30 days;
-- writes a retention checkpoint before deleting; at most 10,000 rows a call; returns how many it removed.
create function core.audit_log_prune() returns int
language plpgsql security definer set search_path = core, pg_temp as $$
declare
    months int;
    cutoff timestamptz;
    first_seq bigint;
    first_young bigint;
    last_seq_to_remove bigint;
    last_hash_to_remove bytea;
    removed int;
begin
    select coalesce((select (value #>> '{}')::int from core.settings where key = 'core.retention.audit_log_months'), 24)
      into months;
    cutoff := least(now() - make_interval(months => months), now() - interval '30 days');

    select min(seq) into first_seq from core.audit_log;
    if first_seq is null then
        return 0;
    end if;
    -- Only a prefix of the chain is removed, so verification can start from the checkpoint.
    select min(seq) into first_young from core.audit_log where occurred_at >= cutoff;
    last_seq_to_remove := least(coalesce(first_young - 1, (select max(seq) from core.audit_log)), first_seq + 9999);
    if last_seq_to_remove < first_seq then
        return 0;
    end if;
    select hash into last_hash_to_remove from core.audit_log where seq = last_seq_to_remove;

    insert into core.audit_log_checkpoints (id, kind, seq, hash, created_at)
    values (gen_random_uuid(), 'retention', last_seq_to_remove, last_hash_to_remove, now());

    -- Runs as the function owner; the calling role has no DELETE right on the table.
    delete from core.audit_log where seq <= last_seq_to_remove;
    get diagnostics removed = row_count;
    return removed;
end;
$$;

grant select, insert, update, delete on core.settings to $app_role$;
grant select, insert on core.audit_log to $app_role$;
grant select, update on core.audit_log_head to $app_role$;
grant select, insert, update on core.audit_log_checkpoints to $app_role$;
revoke all on function core.audit_log_prune() from public;
grant execute on function core.audit_log_prune() to $app_role$;

insert into core.audit_log_head (tenant_id, last_seq, last_hash) values ('$tenant_id$', 0, null);
