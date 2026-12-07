-- Collector commands (core-actions.md §3, core-collection.md §9.3): the one queue behind GET /collector/v1/commands, and the tenant's
-- Ed25519 command signing keys. The private key is a vault secret (purpose command_signing); only its public half is stored here.

create table core.command_keys (
    key_id     text primary key,
    tenant_id  uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    secret_ref uuid not null,
    public_key text not null,
    created_at timestamptz not null,
    retired_at timestamptz null
);
create unique index command_keys_one_current on core.command_keys ((true)) where retired_at is null;

create table core.collector_commands (
    id                     uuid primary key,
    tenant_id              uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    collector_id           uuid not null references core.collectors (id),
    data_source_id         uuid null,
    kind                   text not null check (kind in ('connection_test', 'scan_now', 'action_step', 'action_account_test', 'detect_domain',
                                                         'discover_controllers', 'check_native_auditing', 'list_shares', 'update')
                                                or kind ~ '^[a-z]+\.[a-z_]+$'),
    step_id                uuid null,
    phase                  text null check (phase in ('execute', 'rollback')),
    payload                jsonb not null,
    key_id                 text not null,
    signature              text not null,
    status                 text not null check (status in ('queued', 'delivered', 'completed', 'failed', 'expired')),
    issued_at              timestamptz not null,
    not_after              timestamptz not null,
    delivered_at           timestamptz null,
    completed_at           timestamptz null,
    result                 jsonb null,
    -- The one secret this command may read with GET /collector/v1/credentials/{reference}, and when it did (released once, §4.6).
    credential_ref         uuid null,
    credential_released_at timestamptz null
);
create unique index collector_commands_step on core.collector_commands (step_id, phase) where step_id is not null and status not in ('failed', 'expired');
create index collector_commands_waiting on core.collector_commands (collector_id, issued_at) where status = 'queued';

grant select, insert, update, delete on core.command_keys, core.collector_commands to $app_role$;

-- A removed source (DELETE /data-sources/{id}) keeps its row, because its identities and resources keep pointing at it with deleted_at set;
-- the name is free again for a new source.
alter table core.data_sources add column removed_at timestamptz null;
drop index core.data_sources_kind_name;
create unique index data_sources_kind_name on core.data_sources (kind, lower(name)) where removed_at is null;
