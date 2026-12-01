-- A custom role can be removed once no member and no active API key holds it (core.md §4.2). A revoked or expired key keeps its row for
-- the record, so its link to the role is cleared instead of blocking the removal.
alter table core.api_keys alter column role_id drop not null;
alter table core.api_keys drop constraint api_keys_role_id_fkey;
alter table core.api_keys add constraint api_keys_role_id_fkey foreign key (role_id) references core.roles (id) on delete set null;
