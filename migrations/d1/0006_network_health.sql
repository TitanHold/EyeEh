-- Additive D1 migration adding Canadian ISP BGP, DNS/DNSSEC, IXP, and network outage tracking.
-- Enforces E5: coalesced latest-state tables + bounded retention on network_events (LIMIT 250, >90d).

CREATE TABLE IF NOT EXISTS network_isp_state (
  asn INTEGER PRIMARY KEY,
  slug TEXT NOT NULL,
  name TEXT NOT NULL,
  tier TEXT NOT NULL CHECK (tier IN ('national', 'regional', 'independent', 'satellite_infra')),
  region TEXT NOT NULL,
  announced INTEGER,
  holder TEXT,
  v4_prefixes_ris INTEGER,
  v6_prefixes_ris INTEGER,
  v4_ips INTEGER,
  v6_48s INTEGER,
  ris_peers_v4_seeing INTEGER,
  ris_peers_v4_total INTEGER,
  ris_peers_v6_seeing INTEGER,
  ris_peers_v6_total INTEGER,
  observed_neighbours INTEGER,
  ioda_bgp_latest REAL,
  ioda_bgp_baseline REAL,
  ioda_ping_latest REAL,
  atlas_probes_connected INTEGER,
  atlas_probes_disconnected INTEGER,
  atlas_anchors INTEGER,
  last_ripestat_at_ms INTEGER,
  last_ioda_at_ms INTEGER,
  last_atlas_at_ms INTEGER,
  status TEXT NOT NULL DEFAULT 'unknown' CHECK (status IN ('operational', 'degraded', 'partial_outage', 'major_outage', 'unknown')),
  status_detail TEXT NOT NULL DEFAULT '',
  updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS network_dns_state (
  resolver_key TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  provider TEXT NOT NULL,
  endpoint_url TEXT NOT NULL,
  protocol TEXT NOT NULL CHECK (protocol IN ('doh_json', 'doh_wire')),
  target_qname TEXT NOT NULL,
  target_qtype TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('operational', 'degraded', 'major_outage', 'unknown')),
  latency_ms INTEGER,
  http_status INTEGER,
  dns_status INTEGER,
  dnssec_ad INTEGER,
  answer_count INTEGER,
  status_detail TEXT NOT NULL DEFAULT '',
  checked_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS network_events (
  event_id TEXT PRIMARY KEY,
  source TEXT NOT NULL CHECK (source IN ('ioda', 'radar', 'ripestat', 'dns')),
  entity_type TEXT NOT NULL CHECK (entity_type IN ('country', 'asn', 'resolver')),
  entity_code TEXT NOT NULL,
  entity_name TEXT NOT NULL,
  datasource TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  score REAL,
  started_at_ms INTEGER NOT NULL,
  ended_at_ms INTEGER,
  reference_url TEXT NOT NULL,
  updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS network_meta (
  meta_key TEXT PRIMARY KEY,
  payload_json TEXT NOT NULL,
  updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_network_events_started
  ON network_events (started_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_network_isp_tier
  ON network_isp_state (tier, asn ASC);
