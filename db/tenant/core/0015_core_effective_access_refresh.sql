-- A permission root that cannot be recomputed is tried three times, then left in the queue with its error (core-collection.md §8.3).
alter table core.effective_access_queue add column attempts int not null default 0;
alter table core.effective_access_queue add column error text null;

-- A root's rows are deleted and read by resource_id alone, which a partial index cannot serve: every refresh scanned the whole table
-- (A-COLL-14). The index covers every row now; it is as unique as before, since rows without an identity do not clash.
drop index core.effective_access_identity;
create unique index effective_access_identity on core.effective_access (resource_id, identity_id);

-- Only the few signature rows have classes; the index held an entry for every identity row as well.
drop index core.effective_access_by_class;
create index effective_access_by_class on core.effective_access using gin (broad_class_ids) where broad_class_ids is not null;

-- An administrator reaches every root: the index carries what the list of an identity's access needs, so that the wide rows are not read.
-- Vacuum keeps index-only reads possible; it runs after 2% of the rows change rather than 20%.
drop index core.effective_access_by_identity;
create index effective_access_by_identity on core.effective_access (identity_id) include (resource_id, mask, computed_at) where identity_id is not null;
alter table core.effective_access set (autovacuum_vacuum_scale_factor = 0.02, autovacuum_vacuum_insert_scale_factor = 0.02);
