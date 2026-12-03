-- Tenant schema core: collection (data model §3.3, core-collection.md §3.2, §3.3) and identities, resources and the graph (data model
-- §3.4). File servers, audit policies, effective access and broad classes come with their milestones (M4).

create table core.collectors (
    id                 uuid primary key,
    tenant_id          uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    name               text not null,
    machine            text null,
    version            text null,
    status             text not null check (status in ('pending', 'online', 'offline', 'revoked')),
    last_heartbeat_at  timestamptz null,
    capabilities       text[] not null default '{}',
    is_central         bool not null default false,
    enrolled_at        timestamptz null,
    os_version         text null,
    service_account    text null,
    buffer_bytes       bigint null,
    buffer_limit_bytes bigint null,
    config_etag        text null,
    desired_version    text null,
    update_status      text not null default 'none' check (update_status in ('none', 'requested', 'installing', 'failed')),
    update_error       text null,
    tamper_suspected   bool not null default false,
    revoked_at         timestamptz null,
    revoked_by         uuid null,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),
    row_version        int not null default 1
);
create unique index collectors_one_central on core.collectors (is_central) where is_central;

create table core.collector_enrolment_tokens (
    id             uuid primary key,
    tenant_id      uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    token_hash     bytea not null unique,
    collector_id   uuid not null references core.collectors (id) on delete cascade,
    data_source_id uuid null,
    expires_at     timestamptz not null,
    used_at        timestamptz null,
    created_by     uuid null,
    created_at     timestamptz not null default now()
);

create table core.data_sources (
    id                           uuid primary key,
    tenant_id                    uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    kind                         text not null check (kind in ('active_directory', 'windows_file_server', 'entra_id', 'microsoft_365')),
    name                         text not null,
    collector_id                 uuid null references core.collectors (id),
    config                       jsonb not null default '{}',
    secret_ref                   text null,
    credential_kind              text not null default 'secret' check (credential_kind in ('secret', 'certificate')),
    status                       text not null check (status in ('configuring', 'healthy', 'degraded', 'failed', 'stopped')),
    status_detail                text null,
    last_event_at                timestamptz null,
    last_batch_at                timestamptz null,
    audit_options                jsonb not null default '{}',
    collection_counts            jsonb null,
    missing_optional_permissions jsonb null,
    stopped_at                   timestamptz null,
    stopped_by                   uuid null,
    created_by                   uuid null,
    created_at                   timestamptz not null default now(),
    updated_at                   timestamptz not null default now(),
    version                      int not null default 1
);
create unique index data_sources_kind_name on core.data_sources (kind, lower(name));
alter table core.collector_enrolment_tokens
    add constraint collector_enrolment_tokens_source foreign key (data_source_id) references core.data_sources (id) on delete set null;

create table core.directory_domains (
    data_source_id             uuid primary key references core.data_sources (id) on delete cascade,
    tenant_id                  uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    dns_name                   text not null,
    netbios_name               text null,
    domain_sid                 text null,
    account_upn                text not null,
    native_auditing            text not null default 'unknown' check (native_auditing in ('enabled', 'not_enabled', 'unknown')),
    native_auditing_checked_at timestamptz null,
    native_auditing_detail     jsonb null,
    forest                     text null,
    naming_context             text null,
    upn_suffixes               text[] not null default '{}',
    created_at                 timestamptz not null default now()
);
create unique index directory_domains_dns on core.directory_domains (lower(dns_name));

create table core.domain_controllers (
    id                uuid primary key,
    tenant_id         uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    data_source_id    uuid not null references core.data_sources (id) on delete cascade,
    name              text not null,
    ip                text null,
    ip_override       text null,
    site              text null,
    included          bool not null default true,
    preferred         bool not null default false,
    is_pdc            bool not null default false,
    read_only         bool not null default false,
    collection_status text not null default 'unknown'
        check (collection_status in ('collecting', 'unreachable', 'access_denied', 'excluded', 'unknown')),
    status_detail     text null,
    last_checked_at   timestamptz null,
    created_at        timestamptz not null default now(),
    updated_at        timestamptz not null default now(),
    version           int not null default 1
);
create unique index domain_controllers_name on core.domain_controllers (data_source_id, lower(name));
create unique index domain_controllers_one_preferred on core.domain_controllers (data_source_id) where preferred;

create table core.collection_checkpoints (
    data_source_id uuid not null references core.data_sources (id) on delete cascade,
    stream         text not null,
    tenant_id      uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    position       jsonb not null,
    updated_at     timestamptz not null default now(),
    primary key (data_source_id, stream)
);

create table core.ingestion_batches (
    batch_id          uuid primary key,
    tenant_id         uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    collector_id      uuid not null,
    data_source_id    uuid not null,
    stream            text not null,
    sequence          bigint not null,
    schema_version    int not null,
    scan_run_id       uuid null,
    received_at       timestamptz not null,
    record_count      int not null,
    size_bytes        int not null,
    status            text not null check (status in ('staged', 'processed', 'rejected')),
    attempts          int not null default 0,
    next_attempt_at   timestamptz null,
    processed_at      timestamptz null,
    stuck_reason      text null,
    quarantined_count int not null default 0,
    error             jsonb null,
    unique (data_source_id, stream, sequence),
    -- An events or health batch is acknowledged data: it is staged or processed, never rejected (§9.7.3).
    check (status <> 'rejected' or stream not in ('events', 'health'))
);
create index ingestion_batches_waiting on core.ingestion_batches (data_source_id, stream, sequence) where status = 'staged';

create table core.ingestion_batch_payloads (
    batch_id  uuid primary key references core.ingestion_batches (batch_id) on delete cascade,
    tenant_id uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    payload   bytea not null,
    stored_at timestamptz not null default now()
);

create table core.ingestion_quarantine (
    id                uuid primary key,
    tenant_id         uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    batch_id          uuid not null,
    data_source_id    uuid not null,
    stream            text not null,
    ordinal           int not null,
    raw_record        bytea not null,
    reason            text not null check (reason in ('schema_invalid', 'missing_key', 'time_in_future', 'sink_refused')),
    detail            jsonb not null default '{}',
    quarantined_at    timestamptz not null,
    reprocessed_at    timestamptz null,
    reprocess_outcome text null check (reprocess_outcome in ('stored', 'duplicate', 'failed', 'discarded')),
    unique (batch_id, ordinal)
);
create index ingestion_quarantine_source on core.ingestion_quarantine (data_source_id, quarantined_at);

create table core.source_health_events (
    id             uuid primary key,
    tenant_id      uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    data_source_id uuid not null references core.data_sources (id) on delete cascade,
    kind           text not null,
    severity       text not null check (severity in ('info', 'warning', 'error')),
    raised_by      text not null,
    occurrence_key text not null default '',
    detail         text null,
    data           jsonb null,
    raised_at      timestamptz not null,
    cleared_at     timestamptz null,
    cleared_reason text null check (cleared_reason in ('condition_ended', 'stopped_by_user', 'source_removed', 'expired'))
);
create unique index source_health_events_open on core.source_health_events (data_source_id, kind, occurrence_key) where cleared_at is null;

create table core.scan_runs (
    id             uuid primary key,
    tenant_id      uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    data_source_id uuid not null references core.data_sources (id) on delete cascade,
    kind           text not null check (kind in ('identities', 'permissions', 'structure')),
    trigger        text not null check (trigger in ('baseline', 'schedule', 'manual', 'reconcile', 'requested')),
    requested_by   text null,
    status         text not null check (status in ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    started_at     timestamptz null,
    finished_at    timestamptz null,
    counts         jsonb null,
    error          jsonb null,
    complete       bool null,
    -- The collector's scan_finished marker, held until every state batch it names is processed (§9.7.5).
    finish_marker  jsonb null,
    created_at     timestamptz not null default now()
);
create index scan_runs_source on core.scan_runs (data_source_id, started_at desc);

create table core.identities (
    id                  uuid primary key,
    tenant_id           uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    data_source_id      uuid null references core.data_sources (id),
    source_key          text not null,
    kind                text not null check (kind in ('user', 'group', 'service_account', 'computer', 'application', 'guest', 'well_known', 'unresolved')),
    sid                 text null,
    name                text not null,
    display_name        text null,
    upn                 text null,
    email               text null,
    distinguished_name  text null,
    enabled             bool null,
    privileged          bool not null default false,
    last_logon_at       timestamptz null,
    password_last_set_at timestamptz null,
    attributes          jsonb not null default '{}',
    first_seen_at       timestamptz not null,
    last_seen_at        timestamptz not null,
    deleted_at          timestamptz null
);
-- Well-known and unresolved principals belong to no source (data_source_id null) and are one per SID per tenant (§9.7.3 step 4).
create unique index identities_source_key on core.identities (coalesce(data_source_id, '00000000-0000-0000-0000-000000000000'), source_key);
create unique index identities_unresolved_sid on core.identities (sid) where kind = 'unresolved';
create unique index identities_well_known_sid on core.identities (sid) where kind = 'well_known' and data_source_id is null;
create index identities_sid on core.identities (sid) where sid is not null;
create index identities_upn on core.identities (lower(upn)) where upn is not null;
create index identities_name on core.identities (data_source_id, lower(name));

create table core.identity_links (
    identity_id        uuid not null references core.identities (id) on delete cascade,
    linked_identity_id uuid not null references core.identities (id) on delete cascade,
    tenant_id          uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    reason             text not null,
    created_at         timestamptz not null default now(),
    primary key (identity_id, linked_identity_id)
);

create table core.resources (
    id                  uuid primary key,
    tenant_id           uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    data_source_id      uuid not null references core.data_sources (id),
    source_key          text not null,
    kind                text not null check (kind in ('file', 'folder', 'share', 'site', 'library', 'mailbox', 'team', 'channel', 'drive', 'ou', 'gpo', 'domain', 'container')),
    parent_id           uuid null references core.resources (id),
    path                text not null,
    name                text not null,
    owner_identity_id   uuid null references core.identities (id),
    size_bytes          bigint null,
    modified_at         timestamptz null,
    attributes          jsonb not null default '{}',
    permission_root_id  uuid null,
    first_seen_at       timestamptz not null,
    last_seen_at        timestamptz not null,
    deleted_at          timestamptz null,
    unique (data_source_id, source_key)
);
create index resources_parent on core.resources (parent_id);
create index resources_root on core.resources (permission_root_id);

create table core.edges (
    id         uuid primary key,
    tenant_id  uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    kind       text not null check (kind in ('member_of', 'has_permission', 'owns', 'inherits_from', 'shared_with', 'manages')),
    from_kind  text not null,
    from_id    uuid not null,
    to_kind    text not null,
    to_id      uuid not null,
    properties jsonb not null default '{}',
    valid_from timestamptz not null,
    valid_to   timestamptz null
);
create unique index edges_current on core.edges (kind, from_id, to_id, coalesce(properties ->> 'source', ''), coalesce(properties ->> 'entryKey', ''))
    where valid_to is null;
create index edges_from on core.edges (from_id, kind) where valid_to is null;
create index edges_to on core.edges (to_id, kind) where valid_to is null;
create index edges_history on core.edges (from_id, to_id, valid_from);

create table core.nested_membership (
    group_id  uuid not null references core.identities (id) on delete cascade,
    member_id uuid not null references core.identities (id) on delete cascade,
    tenant_id uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    depth     int not null check (depth >= 1),
    primary key (group_id, member_id)
);
create index nested_membership_member on core.nested_membership (member_id);

grant select, insert, update, delete on
    core.collectors, core.collector_enrolment_tokens, core.data_sources, core.directory_domains, core.domain_controllers,
    core.collection_checkpoints, core.ingestion_batches, core.ingestion_batch_payloads, core.ingestion_quarantine,
    core.source_health_events, core.scan_runs, core.identities, core.identity_links, core.resources, core.edges,
    core.nested_membership
to $app_role$;
