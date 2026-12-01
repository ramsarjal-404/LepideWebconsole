-- Tenant schema core: access. data model §3.1, core.md §3.1 to §3.3.
-- Variables: $tenant_id$ (this database's tenant), $app_role$ (the run-time role).
-- Every table carries tenant_id with a check that it equals the database's tenant (BD-24).

create schema if not exists core;
grant usage on schema core to $app_role$;

create table core.roles (
    id          uuid primary key,
    tenant_id   uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    name        text not null check (char_length(name) between 1 and 100),
    description text not null default '' check (char_length(description) <= 500),
    built_in    bool not null default false,
    built_in_key text null unique,
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now(),
    version     int not null default 1
);
create unique index roles_name_unique on core.roles (lower(name));

create table core.permissions (
    key         text primary key,
    tenant_id   uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    module      text not null,
    description text not null,
    high_impact bool not null default false,
    created_at  timestamptz not null default now()
);

create table core.role_permissions (
    role_id        uuid not null references core.roles (id) on delete cascade,
    permission_key text not null references core.permissions (key) on delete cascade,
    tenant_id      uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    created_at     timestamptz not null default now(),
    primary key (role_id, permission_key)
);

create table core.users (
    id                   uuid primary key,
    tenant_id            uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    kind                 text not null check (kind in ('local', 'directory', 'sso')),
    login                text not null check (login = lower(login)),
    display_name         text not null check (char_length(display_name) between 1 and 200),
    email                text null,
    identity_id          uuid null,
    status               text not null default 'active' check (status in ('active', 'disabled')),
    built_in             bool not null default false,
    last_sign_in_at      timestamptz null,
    created_by           uuid null,
    approver_since       timestamptz null,
    last_admin_reset_at  timestamptz null,
    last_admin_reset_by  uuid null,
    removed_at           timestamptz null,
    removed_by           uuid null,
    directory_sid        text null,
    directory_object_id  text null,
    created_at           timestamptz not null default now(),
    updated_at           timestamptz not null default now(),
    version              int not null default 1
);
-- Unique indexes include removed rows: the same account always finds its row again (core.md §3.2).
create unique index users_login_unique on core.users (login);
create unique index users_directory_sid_unique on core.users (directory_sid) where directory_sid is not null;
create unique index users_directory_object_unique on core.users (directory_object_id) where directory_object_id is not null;

create table core.user_credentials (
    user_id              uuid primary key references core.users (id),
    tenant_id            uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    password_hash        text not null,
    password_changed_at  timestamptz not null,
    failed_count         int not null default 0,
    locked_until         timestamptz null,
    must_change_password bool not null default false,
    temporary_expires_at timestamptz null,
    created_at           timestamptz not null default now(),
    updated_at           timestamptz not null default now()
);

create table core.user_mfa (
    user_id              uuid primary key references core.users (id),
    tenant_id            uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    totp_secret_ref      uuid not null,
    enrolled_at          timestamptz not null,
    recovery_codes_hash  text[] not null,
    last_totp_step       bigint null,
    failed_count         int not null default 0,
    locked_until         timestamptz null,
    created_at           timestamptz not null default now(),
    updated_at           timestamptz not null default now()
);

-- Per-address failure counter for the built-in administrator, which is never locked (core.md §9.2).
create table core.address_throttle (
    user_id       uuid not null references core.users (id),
    address       text not null,
    tenant_id     uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    failed_count  int not null default 0,
    refused_until timestamptz null,
    updated_at    timestamptz not null default now(),
    primary key (user_id, address)
);

create table core.sign_in_throttle (
    login         text primary key check (login = lower(login)),
    tenant_id     uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    failed_count  int not null default 0,
    refused_until timestamptz null,
    updated_at    timestamptz not null default now()
);

create table core.sessions (
    id                         uuid primary key,
    tenant_id                  uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    user_id                    uuid not null references core.users (id),
    token_hash                 bytea not null unique,
    directory_group_ids        uuid[] not null default '{}',
    second_factor_verified_at  timestamptz not null,
    ip                         text null,
    user_agent                 text null,
    created_at                 timestamptz not null default now(),
    last_seen_at               timestamptz not null,
    expires_at                 timestamptz not null,
    revoked_at                 timestamptz null
);
create index sessions_user on core.sessions (user_id) where revoked_at is null;

create table core.pre_auth_tickets (
    id                      uuid primary key,
    tenant_id               uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    token_hash              bytea not null unique,
    user_id                 uuid not null references core.users (id),
    purpose                 text not null check (purpose in ('second_factor', 'enrol_mfa', 'change_password')),
    pending_totp_secret_ref uuid null,
    ip                      text null,
    created_at              timestamptz not null default now(),
    expires_at              timestamptz not null,
    consumed_at             timestamptz null
);

create table core.api_keys (
    id              uuid primary key,
    tenant_id       uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    name            text not null check (char_length(name) between 1 and 100),
    prefix          text not null,
    key_hash        bytea not null unique,
    role_id         uuid not null references core.roles (id),
    created_by      uuid not null references core.users (id),
    last_rotated_by uuid null references core.users (id),
    last_rotated_at timestamptz null,
    expires_at      timestamptz null,
    last_used_at    timestamptz null,
    revoked_at      timestamptz null,
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now(),
    version         int not null default 1
);

create table core.role_assignments (
    id             uuid primary key,
    tenant_id      uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    role_id        uuid not null references core.roles (id),
    principal_kind text not null check (principal_kind in ('user', 'directory_group')),
    principal_id   uuid not null,
    scope          jsonb null,
    granted_by     uuid null,
    created_at     timestamptz not null default now(),
    updated_at     timestamptz not null default now(),
    version        int not null default 1
);
create unique index role_assignments_one_per_member on core.role_assignments (principal_kind, principal_id);

grant select, insert, update, delete on all tables in schema core to $app_role$;
