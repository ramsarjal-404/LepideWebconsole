-- Control plane (lepide_control). data model §2, core.md §3.2, §3.3.
-- Variables: $app_role$ (the run-time role).

create table tenants (
    id            uuid primary key,
    name          text not null check (char_length(name) between 1 and 100),
    short_id      text not null unique check (short_id ~ '^[0-9a-f]{12}$'),
    status        text not null check (status in ('provisioning', 'active', 'suspended', 'deleting')),
    database_name text not null unique,
    region        text null,
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now()
);

create table tenant_keys (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    key_version int not null,
    wrapped_key bytea not null,
    created_at  timestamptz not null default now(),
    primary key (tenant_id, key_version)
);

create table installation_secrets (
    id          uuid primary key,
    purpose     text not null check (purpose in ('backup_passphrase', 'operator_totp')),
    ciphertext  bytea not null,
    key_version int not null default 1,
    rotated_at  timestamptz null,
    created_at  timestamptz not null default now()
);

create table platform_operators (
    id              uuid primary key,
    login           text not null unique,
    password_hash   text not null,
    totp_secret_ref uuid not null references installation_secrets (id),
    created_at      timestamptz not null default now()
);

create table licences (
    tenant_id       uuid primary key references tenants (id) on delete cascade,
    document        jsonb not null,
    signature       text not null,
    key_id          text not null,
    provider        text not null check (provider in ('signed_file', 'softwarekey')),
    valid_from      timestamptz not null,
    valid_to        timestamptz not null,
    status          text not null,
    activated_at    timestamptz not null,
    activated_by    text not null,
    last_checked_at timestamptz null,
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now()
);

create table collector_certificates (
    collector_id uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    thumbprint   text not null unique,
    not_after    timestamptz not null,
    revoked_at   timestamptz null,
    created_at   timestamptz not null default now()
);

create table tenant_hosts (
    host       text primary key check (host = lower(host)),
    tenant_id  uuid not null references tenants (id) on delete cascade,
    is_primary bool not null default false,
    created_at timestamptz not null default now()
);
create unique index tenant_hosts_one_primary on tenant_hosts (tenant_id) where is_primary;

create table audit_anchors (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    seq         bigint not null,
    hash        bytea not null,
    verified_at timestamptz not null,
    created_at  timestamptz not null default now(),
    primary key (tenant_id, seq)
);

create table installation_settings (
    key        text primary key,
    value      jsonb not null,
    updated_by text not null,
    updated_at timestamptz not null default now(),
    version    int not null default 1
);

grant usage on schema public to $app_role$;
grant select, insert, update, delete on all tables in schema public to $app_role$;
-- Anchors are written by the server and never changed by it.
revoke update, delete on audit_anchors from $app_role$;
