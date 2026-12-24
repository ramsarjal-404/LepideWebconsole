-- Collector self-update (core-collection.md §9.5): when the update was asked for, so that one with no answer fails after 15 minutes.
alter table core.collectors add column update_requested_at timestamptz null;
