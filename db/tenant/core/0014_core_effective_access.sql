-- Effective access of permission roots (core-collection.md §9.14.4, §9.14.5; data model §3.4).

-- Each distinct set of broad principals that some identity belongs to; identities.broad_class_id names an identity's set.
create table core.broad_classes (
    id            uuid primary key,
    tenant_id     uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    principal_ids uuid[] not null,
    unique (principal_ids)
);

alter table core.identities add column broad_class_id uuid null references core.broad_classes (id);
create index identities_broad_class on core.identities (broad_class_id);

-- One row per identity evaluated on a root (possibly with no rights), or one per broad signature that ends with at least one right.
create table core.effective_access (
    id              uuid primary key,
    tenant_id       uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    resource_id     uuid not null references core.resources (id) on delete cascade,
    identity_id     uuid null references core.identities (id) on delete cascade,
    broad_signature uuid[] null,
    broad_class_ids uuid[] null,
    rights          text[] not null,
    mask            bigint not null,
    via             jsonb not null default '{}',
    computed_at     timestamptz not null,
    check ((identity_id is null) <> (broad_signature is null))
);
create unique index effective_access_identity on core.effective_access (resource_id, identity_id) where identity_id is not null;
create unique index effective_access_signature on core.effective_access (resource_id, broad_signature) where broad_signature is not null;
create index effective_access_by_identity on core.effective_access (identity_id) where identity_id is not null;
create index effective_access_by_class on core.effective_access using gin (broad_class_ids);

-- Roots waiting to be recomputed: priority 0 for a change, 1 for a scan; a root queued again keeps its place and the higher priority.
create table core.effective_access_queue (
    resource_id uuid primary key,
    tenant_id   uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    priority    smallint not null check (priority in (0, 1)),
    queued_at   timestamptz not null
);
create index effective_access_queue_order on core.effective_access_queue (priority, queued_at);

grant select, insert, update, delete on core.broad_classes, core.effective_access, core.effective_access_queue to $app_role$;
