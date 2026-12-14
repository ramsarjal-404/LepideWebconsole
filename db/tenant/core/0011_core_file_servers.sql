-- Tenant schema core: file servers and their auditing configuration (data model §3.3, core-collection.md §3.2, §4.3, §9.9, §9.10).
-- The rule, policy and user-group endpoints come in the next slice; the tables and the built-in content come now because every file
-- server points at a policy.

create table core.file_audit_policies (
    id           uuid primary key,
    tenant_id    uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    name         text not null,
    description  text null,
    built_in_key text null unique,
    created_at   timestamptz not null default now(),
    updated_at   timestamptz not null default now(),
    version      int not null default 1
);
create unique index file_audit_policies_name on core.file_audit_policies (lower(name));

create table core.file_audit_user_groups (
    id          uuid primary key,
    tenant_id   uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    name        text not null,
    description text null,
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now(),
    version     int not null default 1
);
create unique index file_audit_user_groups_name on core.file_audit_user_groups (lower(name));

create table core.file_audit_user_group_members (
    group_id    uuid not null references core.file_audit_user_groups (id) on delete cascade,
    identity_id uuid not null references core.identities (id),
    tenant_id   uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    primary key (group_id, identity_id)
);
create index file_audit_user_group_members_identity on core.file_audit_user_group_members (identity_id);

create table core.file_audit_rules (
    id           uuid primary key,
    tenant_id    uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    policy_id    uuid not null references core.file_audit_policies (id) on delete cascade,
    name         text not null,
    action       text not null check (action in ('include', 'exclude')),
    paths        text[] not null default '{}',
    file_types   text[] not null default '{}',
    operations   text[] not null default '{}',
    processes    text[] not null default '{}',
    users_mode   text not null default 'all' check (users_mode in ('all', 'selected')),
    enabled      bool not null default true,
    built_in_key text null unique,
    created_at   timestamptz not null default now(),
    updated_at   timestamptz not null default now(),
    version      int not null default 1
);
create unique index file_audit_rules_name on core.file_audit_rules (policy_id, lower(name));

create table core.file_audit_rule_user_groups (
    rule_id   uuid not null references core.file_audit_rules (id) on delete cascade,
    group_id  uuid not null references core.file_audit_user_groups (id),
    tenant_id uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    primary key (rule_id, group_id)
);
create index file_audit_rule_user_groups_group on core.file_audit_rule_user_groups (group_id);

-- The detail row of a windows_file_server source. auditing_status is not stored: it is data_sources.status shown with "healthy" as
-- "running" (D-M4-02), so the two can never disagree. agent_status "offline" is likewise read from the collector's status.
create table core.file_servers (
    data_source_id             uuid primary key references core.data_sources (id) on delete cascade,
    tenant_id                  uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    host                       text not null,
    server_type                text not null default 'windows' check (server_type = 'windows'),
    mode                       text not null check (mode in ('local', 'remote')),
    domain_or_workgroup        text null,
    account_upn                text null,
    agent_status               text not null check (agent_status in ('not_installed', 'enrolling', 'installed', 'offline', 'updating', 'update_failed')),
    agent_status_detail        text null,
    installed_collector_id     uuid null references core.collectors (id) on delete set null,
    policy_id                  uuid not null references core.file_audit_policies (id),
    native_auditing            text not null default 'unknown' check (native_auditing in ('enabled', 'not_enabled', 'unknown')),
    native_auditing_detail     jsonb null,
    native_auditing_checked_at timestamptz null,
    os_version                 text null,
    created_at                 timestamptz not null default now()
);
create index file_servers_policy on core.file_servers (policy_id);
create index file_servers_installed_collector on core.file_servers (installed_collector_id);

-- §9.10 built-in content: the policy "Audit all" with its one rule, "Temporary and system files".
insert into core.file_audit_policies (id, name, description, built_in_key)
values (gen_random_uuid(), 'Audit all', 'All activity on every share, except temporary and system files.', 'audit_all');

insert into core.file_audit_rules (id, policy_id, name, action, file_types, built_in_key)
select gen_random_uuid(), p.id, 'Temporary and system files', 'exclude', array['~$*', '*.tmp', '*.lnk', 'Thumbs.db', 'desktop.ini', '.DS_Store'],
       'temporary_and_system_files'
from core.file_audit_policies p where p.built_in_key = 'audit_all';

grant select, insert, update, delete on core.file_audit_policies, core.file_audit_user_groups, core.file_audit_user_group_members, core.file_audit_rules,
    core.file_audit_rule_user_groups, core.file_servers to $app_role$;
