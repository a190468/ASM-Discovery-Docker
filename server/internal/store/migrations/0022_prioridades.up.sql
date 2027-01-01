-- Fila de prioridades: o que as fontes públicas dizem de cada CVE. É dado
-- público e vale para o servidor inteiro: a tabela não diz em que aparelho ou
-- rede a CVE está. Fica guardado sem prazo, para a fila não mudar sozinha
-- quando um cache vence; cada fonte tem a data da consulta.
CREATE TABLE cve_facts (
  cve_id           TEXT PRIMARY KEY,
  -- Registro oficial da CVE (cvelistV5), com a avaliação SSVC da CISA.
  record_at        TEXT,             -- última consulta que teve resposta
  record_found     INTEGER NOT NULL DEFAULT 0,
  exploitation     TEXT CHECK (exploitation IN ('none', 'poc', 'active')),
  automatable      INTEGER,          -- NULL = a CISA não avaliou
  technical_impact TEXT CHECK (technical_impact IN ('partial', 'total')),
  ssvc_at          TEXT,             -- data da avaliação da CISA
  cvss_score       REAL,
  cvss_vector      TEXT,
  cvss_source      TEXT,             -- quem deu a nota (nome curto no registro)
  -- KEV: data de entrada. Fica mesmo se o catálogo guardado vencer.
  kev_added        TEXT,
  -- EPSS (FIRST): arquivo diário. epss NULL com epss_at = não está no arquivo.
  epss_at          TEXT,
  epss             REAL,
  epss_percentile  REAL,
  epss_date        TEXT              -- data do modelo no arquivo
);
