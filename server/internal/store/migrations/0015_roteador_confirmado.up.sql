-- Marco 2, PR 3: aviso "Roteador novo". confirmed_at vazio = roteador que
-- apareceu num local que já tinha outro e ainda não foi confirmado pelo admin
-- ("É um roteador novo" ou "Substituiu outro"). Os que já existem ficam
-- confirmados.
ALTER TABLE routers ADD COLUMN confirmed_at TEXT;
UPDATE routers SET confirmed_at = created_at;
