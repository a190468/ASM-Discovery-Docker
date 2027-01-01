-- Criticidade do aparelho para a empresa, informada pelo técnico em duas
-- perguntas. NULL = ainda não informada (diferente de baixa).
-- Se o aparelho parar, o que acontece? impact diz o que para.
ALTER TABLE devices ADD COLUMN criticality TEXT CHECK (criticality IN ('high', 'medium', 'low'));
ALTER TABLE devices ADD COLUMN impact TEXT;
-- Se os dados dele vazarem, qual é o estrago? leak_data diz que dados são.
ALTER TABLE devices ADD COLUMN leak TEXT CHECK (leak IN ('high', 'medium', 'low'));
ALTER TABLE devices ADD COLUMN leak_data TEXT;
