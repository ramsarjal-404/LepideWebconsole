-- Notifications (core-collection.md §9.13): the email channel, rules per event type, the outbox of messages waiting to go, and the log of
-- what was sent. Webhook and syslog destinations (M7) use the same tables.

create table core.notifications_channels (
    id               uuid primary key,
    tenant_id        uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    kind             text not null check (kind in ('email', 'webhook', 'syslog')),
    name             text not null,
    config           jsonb not null default '{}'::jsonb,
    secret_ref       uuid null,
    enabled          bool not null default false,
    created_by       uuid null,
    created_at       timestamptz not null default now(),
    updated_at       timestamptz not null default now(),
    last_delivery_at timestamptz null,
    last_error       text null,
    version          int not null default 1
);
-- Exactly one email channel per tenant, created with the tenant, disabled, with an empty config.
create unique index notifications_channels_one_email on core.notifications_channels (kind) where kind = 'email';
insert into core.notifications_channels (id, kind, name) values (gen_random_uuid(), 'email', 'Email');

create table core.notification_rules (
    id         uuid primary key,
    tenant_id  uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    event_type text not null,
    channel_id uuid not null references core.notifications_channels (id) on delete cascade,
    group_key  text null,
    filter     jsonb not null default '{}'::jsonb,
    recipients jsonb null,
    frequency  text not null default 'immediate' check (frequency in ('immediate', 'hourly', 'daily')),
    enabled    bool not null default true,
    updated_by uuid null,
    updated_at timestamptz not null default now(),
    version    int not null default 1
);
create unique index notification_rules_type_channel on core.notification_rules (event_type, channel_id);
create index notification_rules_group on core.notification_rules (group_key);

create table core.notification_outbox (
    id          uuid primary key,
    tenant_id   uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    channel_id  uuid not null references core.notifications_channels (id) on delete cascade,
    rule_id     uuid null,
    event_type  text not null,
    recipients  jsonb not null,
    subject     text not null,
    body_text   text not null,
    body_html   text null,
    attachments jsonb null,
    payload     jsonb null,
    digest_key  text null,
    due_at      timestamptz not null,
    attempts    int not null default 0,
    status      text not null default 'queued' check (status in ('queued', 'sending', 'failed')),
    source      jsonb null,
    tags        jsonb null,
    last_error  text null,
    created_at  timestamptz not null default now()
);
create index notification_outbox_due on core.notification_outbox (due_at) where status = 'queued';

create table core.notifications_sent (
    id            uuid primary key,
    tenant_id     uuid not null default '$tenant_id$' check (tenant_id = '$tenant_id$'),
    rule_id       uuid null,
    channel_id    uuid not null,
    subject       text not null,
    recipient     text not null,
    sent_at       timestamptz not null,
    status        text not null check (status in ('sent', 'failed', 'suppressed')),
    error         text null,
    event_type    text null,
    sender        text not null default 'core',
    source_module text null,
    source_kind   text null,
    source_id     text null,
    tags          jsonb null,
    attempts      int not null default 0
);
create index notifications_sent_at on core.notifications_sent (sent_at desc);
create index notifications_sent_source on core.notifications_sent (event_type, source_id, sent_at desc);

grant select, insert, update, delete on core.notifications_channels, core.notification_rules, core.notification_outbox, core.notifications_sent to $app_role$;
