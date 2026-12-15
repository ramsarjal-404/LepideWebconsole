-- When a resource's permissions were last sent by a collector (core-collection.md §9.7.5): a completed permissions scan closes the
-- has_permission edges of every resource of the source whose permissions it did not send.
alter table core.resources add column permissions_seen_at timestamptz null;
