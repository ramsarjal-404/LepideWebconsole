-- Per-source state reported in the collector's heartbeat, read by core.source.evaluate_health (core-collection.md §9.12).
alter table core.data_sources
    add column collector_state        text null,
    add column collector_state_detail text null,
    add column unreachable_beats      int not null default 0;
