-- Criticidade do aparelho para a empresa, informada pelo técnico. NULL = ainda
-- não informada (diferente de baixa).
ALTER TABLE devices ADD COLUMN criticality TEXT CHECK (criticality IN ('high', 'medium', 'low'));
-- O que para na empresa se o aparelho parar. Só existe com a criticidade.
ALTER TABLE devices ADD COLUMN impact TEXT;
