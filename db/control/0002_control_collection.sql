-- Control plane for collection (core-collection.md §3.3, §9.2): the installation's private certificate authority for collector
-- certificates, the collector installers this server holds, and what a collector certificate needs at the ingestion endpoint.

alter table collector_certificates
    add column certificate text null,
    add column replaced_by uuid null;
-- A collector holds at most two certificates while it renews (§9.2 item 8): the key moves from the collector to the certificate.
alter table collector_certificates drop constraint collector_certificates_pkey;
alter table collector_certificates add column id uuid not null default gen_random_uuid() primary key;
create index collector_certificates_collector on collector_certificates (collector_id);

alter table installation_secrets drop constraint installation_secrets_purpose_check;
alter table installation_secrets add constraint installation_secrets_purpose_check
    check (purpose in ('backup_passphrase', 'operator_totp', 'collector_ca_key'));

create table collector_ca (
    id                     uuid primary key,
    certificate            text not null,
    private_key_secret_ref text not null,
    not_after              timestamptz not null,
    created_at             timestamptz not null default now()
);

create table collector_packages (
    version            text primary key,
    file_name          text not null,
    sha256             text not null,
    signature          text not null,
    size_bytes         bigint not null,
    min_server_version text not null,
    added_at           timestamptz not null default now()
);

grant select, insert, update on collector_certificates, collector_ca, collector_packages to $app_role$;
grant select, insert on installation_secrets to $app_role$;
