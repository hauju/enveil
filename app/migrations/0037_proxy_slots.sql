ALTER TABLE secrets ADD COLUMN proxy_slots TEXT[] NOT NULL DEFAULT '{auth}'
    CHECK (cardinality(proxy_slots) > 0);

-- Keep existing integrations working. Keys without hosts have no proxy traffic.
UPDATE secrets SET proxy_slots = '{header:*,path,query}'
WHERE cardinality(proxy_hosts) > 0;
