-- Tenant schema core: jobs, outbox, idempotency, secrets, licence usage. data model §3.2, core.md §3.2, §7 (BD-26, BD-27).

create table core.jobs (
    id                  uuid primary key,
    tenant_id           uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    type                text not null,
    status              text not null check (status in ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    progress            int not null default 0 check (progress between 0 and 100),
    payload             jsonb not null default '{}',
    result              jsonb null,
    error               jsonb null,
    requested_by        uuid null,
    run_after           timestamptz not null,
    attempts            int not null default 0,
    max_attempts        int not null,
    idempotency_key     text null,
    locked_by           text null,
    locked_until        timestamptz null,
    cancel_requested_at timestamptz null,
    started_at          timestamptz null,
    finished_at         timestamptz null,
    created_at          timestamptz not null default now(),
    updated_at          timestamptz not null default now()
);
create index jobs_queue on core.jobs (run_after) where status = 'queued';
create index jobs_running_lease on core.jobs (locked_until) where status = 'running';
create unique index jobs_idempotency on core.jobs (type, idempotency_key)
    where status in ('queued', 'running') and idempotency_key is not null;

create table core.job_schedules (
    id          uuid primary key,
    tenant_id   uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    key         text not null unique,
    type        text not null,
    cron        text not null,
    time_zone   text not null,
    payload     jsonb not null default '{}',
    enabled     bool not null default true,
    next_run_at timestamptz null,
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now()
);

create table core.outbox_events (
    event_id      uuid primary key,
    tenant_id     uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    type          text not null,
    occurred_at   timestamptz not null,
    subject_kind  text null,
    subject_id    text null,
    payload       jsonb not null,
    dispatched_at timestamptz null,
    created_at    timestamptz not null default now()
);
create index outbox_events_undispatched on core.outbox_events (created_at) where dispatched_at is null;

create table core.outbox_deliveries (
    event_id            uuid not null references core.outbox_events (event_id) on delete cascade,
    handler             text not null,
    tenant_id           uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    attempts            int not null default 0,
    next_attempt_at     timestamptz not null,
    first_attempt_at    timestamptz null,
    last_error_category text null,
    locked_until        timestamptz null,
    delivered_at        timestamptz null,
    dead_at             timestamptz null,
    created_at          timestamptz not null default now(),
    primary key (event_id, handler)
);
create index outbox_deliveries_due on core.outbox_deliveries (next_attempt_at)
    where delivered_at is null and dead_at is null;

create table core.event_inbox (
    consumer     text not null,
    event_id     uuid not null,
    tenant_id    uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    processed_at timestamptz not null,
    primary key (consumer, event_id)
);

create table core.idempotency_keys (
    actor_id      uuid not null,
    key           text not null check (char_length(key) between 1 and 200),
    tenant_id     uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    request_hash  bytea not null,
    status        text not null check (status in ('in_progress', 'completed')),
    resource_kind text null,
    resource_id   text null,
    created_at    timestamptz not null,
    primary key (actor_id, key)
);

create table core.secrets (
    id            uuid primary key,
    tenant_id     uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    purpose       text not null,
    ciphertext    bytea not null,
    key_version   int not null,
    pending_until timestamptz null,
    rotated_at    timestamptz null,
    created_at    timestamptz not null default now()
);

create table core.licence_usage (
    metric      text primary key,
    tenant_id   uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    used        bigint not null,
    "limit"     bigint null,
    measured_at timestamptz not null
);

grant select, insert, update, delete on core.jobs, core.job_schedules, core.outbox_events, core.outbox_deliveries,
    core.event_inbox, core.idempotency_keys, core.secrets, core.licence_usage to $app_role$;
