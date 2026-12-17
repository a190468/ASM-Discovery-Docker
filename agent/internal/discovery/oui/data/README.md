# Base OUI embutida

| Item | Valor |
| :--- | :--- |
| Arquivo | `oui.tsv.gz`: `PREFIXO<TAB>Organização`, ordenado, gzip determinístico |
| Conteúdo | Registros MA-L (24 bits), MA-M (28 bits) e MA-S (36 bits) da IEEE Registration Authority |
| Fonte e data da versão atual | [`SOURCE`](SOURCE), gravado pelo gerador |
| Gerador | [`../gen/main.go`](../gen/main.go) |
| Atualização | Automática e semanal, pelo workflow [`oui-update`](../../../../../.github/workflows/oui-update.yml), que abre um PR |

## Fontes

1. **IEEE Registration Authority** (preferida): `oui/oui.csv`, `oui28/mam.csv` e
   `oui36/oui36.csv` em `standards-oui.ieee.org`. É a origem dos dados e o mesmo formato que a atualização
   via UI vai aceitar (`oui.Parse`). A IEEE publica a lista para consulta pública e não
   traz uma licença explícita de redistribuição. O conteúdo são fatos (prefixo e nome
   da organização), e embuti-lo é prática comum em projetos de licença permissiva,
   como o `netaddr` (BSD) e o próprio `oui-data`.
2. **[`oui-data`](https://github.com/silverwind/oui-data)** (alternativa): pacote npm
   **BSD-2-Clause** que espelha os CSVs da IEEE. O workflow só usa essa fonte quando o
   download ou a validação dos CSVs da IEEE falha. A primeira versão da base (2.1.81) veio
   daqui porque o ambiente onde ela foi gerada não alcançava o host da IEEE. A nota de
   copyright está em [`LICENSE.oui-data`](LICENSE.oui-data) e vai na imagem do agente em
   `/licenses/oui-data.LICENSE`.

Fontes descartadas: o `manuf` do Wireshark (GPL-2.0, incompatível com embutir num
binário Apache-2.0) e o `nmap-mac-prefixes` (licença NPSL, com restrições de
redistribuição).

## Validação

O gerador recusa a base nova, sem gravar nada, quando:

- os CSVs não começam com o cabeçalho da IEEE (ex.: página de erro ou de bloqueio);
- há menos de 40 mil prefixos;
- falta alguma das três faixas (MA-L, MA-M ou MA-S);
- a contagem cai mais de 2% em relação à base atual.

Blocos MA-L que a IEEE subdividiu (organização "IEEE Registration Authority") são
omitidos: sem um prefixo mais longo, esse nome só confundiria.

## Atualizar à mão

A partir de `agent/`:

```bash
# IEEE
for p in oui/oui.csv oui28/mam.csv oui36/oui36.csv; do curl -fsSL -o /tmp/$(basename $p) https://standards-oui.ieee.org/$p; done
go run ./internal/discovery/oui/gen/main.go -csv /tmp/oui.csv,/tmp/mam.csv,/tmp/oui36.csv -source "IEEE Registration Authority"

# ou oui-data
npm pack oui-data && tar xzf oui-data-*.tgz
go run ./internal/discovery/oui/gen/main.go -in package/index.json -source "oui-data <versão>"
```
