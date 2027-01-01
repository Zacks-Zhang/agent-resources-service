-- ARS MCP capability view event relay lease (expand).
--
-- Capability view publication events gain a bounded publisher lease and an
-- unpublished partial index mirroring kernel_events.outbox_publications.
-- DDL only; existing rows keep lease_epoch=0 and a NULL lease.

ALTER TABLE mcp.capability_view_events
    ADD COLUMN lease_owner text COLLATE "C",
    ADD COLUMN lease_epoch bigint NOT NULL DEFAULT 0 CHECK (lease_epoch >= 0),
    ADD COLUMN lease_expires_at timestamptz;

CREATE INDEX capability_view_events_unpublished_order
    ON mcp.capability_view_events (
        domain, tenant_id, caller_id, aggregate_id, aggregate_seq
    ) WHERE published_at IS NULL;
