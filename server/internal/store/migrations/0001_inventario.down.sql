-- Desfaz 0001. Apaga todo o inventário: o migrate faz o backup .bak antes.
DROP TABLE settings;
DROP TABLE probe_runs;
DROP TABLE scans;
DROP TABLE results;
DROP TABLE audit_log;
DROP TABLE network_events;
DROP TABLE device_history;
DROP TABLE port_states;
DROP TABLE device_macs;
DROP TABLE devices;
DROP TABLE agent_scopes;
DROP TABLE agents;
DROP TABLE routers;
DROP TABLE networks;
