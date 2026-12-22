-- 0018: aparelho com mais de uma placa de rede (ex.: cabo e Wi-Fi na mesma rede).

-- As outras placas de um aparelho juntado. A principal continua em
-- devices.current_ip/current_mac.
CREATE TABLE device_cards (
  device_id        TEXT NOT NULL REFERENCES devices(id),
  mac              TEXT NOT NULL,
  ip               TEXT NOT NULL,
  present          INTEGER NOT NULL DEFAULT 1,
  missed_scans     INTEGER NOT NULL DEFAULT 0,
  last_seen_at     TEXT NOT NULL,
  ports_checked_ip TEXT,             -- IP desta placa na última sondagem respondida
  PRIMARY KEY (device_id, mac)
);
CREATE INDEX idx_device_cards_ip ON device_cards(ip);

-- Sinal de máquina única: o IP de uma placa (owner) também foi respondido por
-- outra (other) na mesma varredura. Com as duas direções, as duas placas
-- respondem pelos dois IPs. Só alimenta a sugestão de juntar.
CREATE TABLE mac_overlaps (
  router_id     TEXT NOT NULL REFERENCES routers(id) ON DELETE CASCADE,
  owner_mac     TEXT NOT NULL,
  other_mac     TEXT NOT NULL,
  owner_ip      TEXT NOT NULL,
  seen_count    INTEGER NOT NULL DEFAULT 1,
  first_seen_at TEXT NOT NULL,
  last_seen_at  TEXT NOT NULL,
  PRIMARY KEY (router_id, owner_mac, other_mac)
);
