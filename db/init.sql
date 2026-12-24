-- Schema, roles and row-level security for the operations gateway.
--
--   mcp_readonly   used by the MCP gateway. Reads business data, files write requests and appends
--                  audit rows. Has no UPDATE or DELETE on any business table.
--   mcp_executor   used by the approval service. The only role that can change an order, and only
--                  the refunded_cents column.
--
-- Neither role gets a password here. The seed job sets both from the environment, and until then
-- password login fails. Safe to run more than once.

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'mcp_readonly') THEN
        CREATE ROLE mcp_readonly LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'mcp_executor') THEN
        CREATE ROLE mcp_executor LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

ALTER ROLE mcp_readonly SET statement_timeout = '5s';
ALTER ROLE mcp_readonly SET idle_in_transaction_session_timeout = '10s';
ALTER ROLE mcp_executor SET statement_timeout = '5s';
ALTER ROLE mcp_executor SET idle_in_transaction_session_timeout = '10s';

-- Business data ----------------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS customers (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    company     TEXT NOT NULL,
    email       TEXT NOT NULL,
    phone       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS orders (
    id              INTEGER PRIMARY KEY,
    customer_id     INTEGER NOT NULL REFERENCES customers (id),
    placed_on       DATE NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('processing', 'shipped', 'delivered')),
    item            TEXT NOT NULL,
    quantity        INTEGER NOT NULL CHECK (quantity > 0),
    total_cents     INTEGER NOT NULL CHECK (total_cents > 0),
    refunded_cents  INTEGER NOT NULL DEFAULT 0 CHECK (refunded_cents BETWEEN 0 AND total_cents)
);
CREATE INDEX IF NOT EXISTS orders_customer ON orders (customer_id);
CREATE INDEX IF NOT EXISTS orders_placed_on ON orders (placed_on);

-- Costs sit in their own table so that row-level security can hide them from support.
CREATE TABLE IF NOT EXISTS order_costs (
    order_id         INTEGER PRIMARY KEY REFERENCES orders (id),
    unit_cost_cents  INTEGER NOT NULL CHECK (unit_cost_cents >= 0)
);

CREATE TABLE IF NOT EXISTS tickets (
    id           INTEGER PRIMARY KEY,
    customer_id  INTEGER NOT NULL REFERENCES customers (id),
    order_id     INTEGER REFERENCES orders (id),
    opened_on    DATE NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('open', 'pending', 'closed')),
    subject      TEXT NOT NULL,
    body         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS tickets_customer ON tickets (customer_id);

CREATE TABLE IF NOT EXISTS payouts (
    id            INTEGER PRIMARY KEY,
    period_start  DATE NOT NULL,
    period_end    DATE NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('paid', 'in_transit')),
    gross_cents   INTEGER NOT NULL,
    fee_cents     INTEGER NOT NULL
);

-- Write requests ---------------------------------------------------------------------------------

-- The payload is the only source for what will be executed. The other columns are generated from
-- it, so an index column can't say one thing while the approved payload says another.
CREATE TABLE IF NOT EXISTS write_requests (
    id              TEXT PRIMARY KEY,
    payload         JSONB NOT NULL,
    payload_sha256  TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending_approval'
                    CHECK (status IN ('pending_approval', 'executed', 'rejected', 'expired')),
    approver_id     TEXT,
    decided_at      TIMESTAMPTZ,
    order_id        INTEGER GENERATED ALWAYS AS ((payload ->> 'order_id')::INTEGER) STORED,
    ticket_id       INTEGER GENERATED ALWAYS AS ((payload ->> 'ticket_id')::INTEGER) STORED,
    amount_cents    INTEGER GENERATED ALWAYS AS ((payload ->> 'amount_cents')::INTEGER) STORED,
    expires_at      TEXT GENERATED ALWAYS AS (payload ->> 'expires_at') STORED
);
CREATE INDEX IF NOT EXISTS write_requests_order ON write_requests (order_id);

-- Audit log --------------------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS audit_log (
    id          BIGINT PRIMARY KEY,
    ts          TIMESTAMPTZ NOT NULL,
    event       TEXT NOT NULL,
    actor_id    TEXT NOT NULL,
    actor_role  TEXT NOT NULL,
    request_id  TEXT,
    detail      JSONB NOT NULL,
    prev_hash   TEXT NOT NULL,
    row_hash    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_log_request ON audit_log (request_id) WHERE request_id IS NOT NULL;

-- One row holding the last id and hash, sealed with a key that is not in the database.
CREATE TABLE IF NOT EXISTS audit_head (
    only_row  BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (only_row),
    last_id   BIGINT NOT NULL,
    row_hash  TEXT NOT NULL,
    seal      TEXT NOT NULL
);

CREATE OR REPLACE FUNCTION refuse_audit_change() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END
$$;

CREATE OR REPLACE TRIGGER audit_log_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_audit_change();

-- Privileges -------------------------------------------------------------------------------------

REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, mcp_readonly, mcp_executor;
GRANT USAGE ON SCHEMA public TO mcp_readonly, mcp_executor;

GRANT SELECT ON customers, orders, order_costs, tickets, payouts, write_requests TO mcp_readonly;
GRANT INSERT (id, payload, payload_sha256, status) ON write_requests TO mcp_readonly;
GRANT INSERT ON audit_log TO mcp_readonly;
GRANT SELECT, UPDATE ON audit_head TO mcp_readonly;

GRANT SELECT ON customers, orders, tickets, write_requests, audit_log, audit_head TO mcp_executor;
GRANT UPDATE (refunded_cents) ON orders TO mcp_executor;
GRANT UPDATE (status, approver_id, decided_at) ON write_requests TO mcp_executor;
GRANT INSERT ON audit_log TO mcp_executor;
GRANT UPDATE ON audit_head TO mcp_executor;

-- Row-level security -----------------------------------------------------------------------------

-- The gateway sets app.user_id and app.role at the start of every transaction. A session that
-- hasn't set them sees no rows at all.
CREATE OR REPLACE FUNCTION app_role() RETURNS TEXT LANGUAGE sql STABLE AS
    $$ SELECT coalesce(current_setting('app.role', TRUE), '') $$;
CREATE OR REPLACE FUNCTION app_user() RETURNS TEXT LANGUAGE sql STABLE AS
    $$ SELECT coalesce(current_setting('app.user_id', TRUE), '') $$;

ALTER TABLE customers      ENABLE ROW LEVEL SECURITY;
ALTER TABLE orders         ENABLE ROW LEVEL SECURITY;
ALTER TABLE order_costs    ENABLE ROW LEVEL SECURITY;
ALTER TABLE tickets        ENABLE ROW LEVEL SECURITY;
ALTER TABLE payouts        ENABLE ROW LEVEL SECURITY;
ALTER TABLE write_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log      ENABLE ROW LEVEL SECURITY;

DO $$
DECLARE
    shared TEXT;
    policy RECORD;
BEGIN
    FOR policy IN SELECT policyname, tablename FROM pg_policies WHERE schemaname = 'public' LOOP
        EXECUTE format('DROP POLICY %I ON %I', policy.policyname, policy.tablename);
    END LOOP;
    FOREACH shared IN ARRAY ARRAY['customers', 'orders', 'tickets', 'write_requests'] LOOP
        EXECUTE format(
            'CREATE POLICY gateway_read ON %I FOR SELECT TO mcp_readonly
             USING (app_role() IN (''support'', ''finance'', ''admin''))', shared);
        EXECUTE format('CREATE POLICY executor_read ON %I FOR SELECT TO mcp_executor USING (TRUE)', shared);
    END LOOP;
END
$$;

CREATE POLICY gateway_read ON order_costs FOR SELECT TO mcp_readonly
    USING (app_role() IN ('finance', 'admin'));
CREATE POLICY gateway_read ON payouts FOR SELECT TO mcp_readonly
    USING (app_role() IN ('finance', 'admin'));

CREATE POLICY gateway_file ON write_requests FOR INSERT TO mcp_readonly
    WITH CHECK (status = 'pending_approval' AND payload ->> 'requester_id' = app_user());
CREATE POLICY gateway_append ON audit_log FOR INSERT TO mcp_readonly
    WITH CHECK (actor_id = app_user());

CREATE POLICY executor_refund ON orders FOR UPDATE TO mcp_executor USING (TRUE) WITH CHECK (TRUE);
CREATE POLICY executor_decide ON write_requests FOR UPDATE TO mcp_executor USING (TRUE) WITH CHECK (TRUE);
CREATE POLICY executor_audit_read ON audit_log FOR SELECT TO mcp_executor USING (TRUE);
CREATE POLICY executor_append ON audit_log FOR INSERT TO mcp_executor WITH CHECK (TRUE);
