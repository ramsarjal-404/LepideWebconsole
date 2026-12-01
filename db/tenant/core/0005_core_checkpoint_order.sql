-- "The last verification" is the last one written, even when two share a timestamp (as under a test clock that does not move).
alter table core.audit_log_checkpoints add column ordinal bigint generated always as identity;
