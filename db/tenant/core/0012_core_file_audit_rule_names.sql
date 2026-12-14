-- Rule names are unique across all policies, not per policy (core-collection.md §9.10; screen rules TC-RULES-05).
drop index core.file_audit_rules_name;
create unique index file_audit_rules_name on core.file_audit_rules (lower(name));
