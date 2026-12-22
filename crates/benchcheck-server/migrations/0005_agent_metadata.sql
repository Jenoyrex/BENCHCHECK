ALTER TABLE machines
ADD COLUMN agent_version TEXT;

ALTER TABLE machines
ADD COLUMN agent_capabilities_json TEXT;
