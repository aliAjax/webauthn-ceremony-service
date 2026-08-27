CREATE TABLE relying_parties (tenant_id TEXT NOT NULL, rp_id TEXT NOT NULL, document JSONB NOT NULL, PRIMARY KEY (tenant_id, rp_id));
CREATE TABLE challenges (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL, consumed_at TIMESTAMPTZ, document BYTEA NOT NULL);
CREATE TABLE credentials (id BYTEA PRIMARY KEY, tenant_id TEXT NOT NULL, user_id BYTEA NOT NULL, status TEXT NOT NULL, sign_count BIGINT NOT NULL, version BIGINT NOT NULL, document BYTEA NOT NULL);
CREATE UNIQUE INDEX credentials_tenant_user_id ON credentials(tenant_id,user_id,id);
CREATE TABLE audit_events (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, prev_hash BYTEA, hash BYTEA NOT NULL, document JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL);
