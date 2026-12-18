-- 0005: números do log da sessão (rodapé "Log da sessão" da v0.8.5,
-- MainWindow.OnScanFinished e Inventory.RecordScan/RecordPortRun). Fatos em
-- JSON; o texto é montado na exibição, no idioma ativo.
--   scans.log_json:      fontes, com nome/fabricante/MAC privado/desconhecido,
--                        novos/voltaram/ausentes/mudanças, pacotes e erros de
--                        socket do agente, avisos, ordem na sessão do agente.
--   probe_runs.log_json: tipo da rodada, duração, portas abertas (UDP), abriram,
--                        fecharam, baseline silenciosa, aparelhos sem resposta.
ALTER TABLE scans ADD COLUMN log_json TEXT;
ALTER TABLE probe_runs ADD COLUMN log_json TEXT;
