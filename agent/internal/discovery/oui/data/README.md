# Base OUI embutida

| Item | Valor |
| :--- | :--- |
| Arquivo | `oui.tsv.gz` — `PREFIXO<TAB>Organização`, ordenado, gzip |
| Conteúdo | Registros MA-L (24 bits), MA-M (28 bits) e MA-S (36 bits) da IEEE Registration Authority |
| Fonte | pacote npm [`oui-data`](https://github.com/silverwind/oui-data) **2.1.81** (publicado em 2026-12-17), que espelha os CSVs públicos da IEEE |
| Licença da fonte | BSD-2-Clause (cópia em [`LICENSE.oui-data`](LICENSE.oui-data)), compatível com a Apache-2.0 do projeto |
| Gerador | [`../gen/main.go`](../gen/main.go) |

## Por que esta fonte

- **IEEE direto** (`standards-oui.ieee.org`) é a origem dos dados e continua sendo o
  formato aceito pela atualização via UI (`oui.txt`/`oui.csv`, ver `oui.Parse`). O
  gerador aceita os CSVs da IEEE com `-csv`. Não foi usado aqui porque o ambiente de
  build deste PR não alcança esse host.
- **Wireshark `manuf`** foi descartado: GPL-2.0, incompatível com distribuir embutido
  num binário Apache-2.0.
- **`nmap-mac-prefixes`** foi descartado: licença própria do Nmap (NPSL), com
  restrições de redistribuição.
- **`oui-data`** é BSD-2-Clause, atualizado automaticamente a partir da IEEE e traz as
  três faixas (MA-L, MA-M e MA-S), que o `oui.txt` sozinho não traz.

Os nomes de fabricante são fatos do registro público da IEEE; a licença BSD cobre a
compilação. A nota de copyright do `oui-data` acompanha o código-fonte neste diretório.

## Atualizar

A partir de `agent/`:

```bash
npm pack oui-data && tar xzf oui-data-*.tgz
go run ./internal/discovery/oui/gen/main.go -in package/index.json -version <versão>
```

Atualize a versão na tabela acima. Blocos MA-L que a IEEE subdividiu (organização
"IEEE Registration Authority") são omitidos: sem um prefixo mais longo, o nome só
confundiria.
