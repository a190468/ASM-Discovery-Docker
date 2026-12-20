// Servidor falso do NVD e da API da Anthropic para o E2E (nada sai para a rede).
// GET /rest/json/cves/2.0 devolve duas CVEs; POST /v1/messages responde no
// esquema da análise, julgando a primeira CVE do texto como "sim".
// GET /v1/models derruba a conexão: o teste da chave segue em "Sem conexão".
// Firmware do roteador: GET /rest/json/cpes/2.0 acha o produto do UDR, a busca
// por virtualMatchString traz uma CVE do KEV até a 3.0.0, e /kev.json é o
// catálogo KEV.
// Uso: node e2e/fake-ai.mjs <porta>
import http from 'node:http';

const port = Number(process.argv[2] ?? 18099);

const nvd = {
  totalResults: 2,
  vulnerabilities: [
    {
      cve: {
        id: 'CVE-2024-0001',
        vulnStatus: 'Analyzed',
        cisaExploitAdd: '2024-03-01',
        published: '2024-02-01T10:00:00.000',
        descriptions: [{ lang: 'en', value: 'Remote code execution in the file sharing service.' }],
        metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8, baseSeverity: 'CRITICAL' } }] },
      },
    },
    {
      cve: {
        id: 'CVE-2023-0002',
        vulnStatus: 'Analyzed',
        published: '2023-05-01T10:00:00.000',
        descriptions: [{ lang: 'en', value: 'Information disclosure in the SSH banner.' }],
        metrics: { cvssMetricV31: [{ cvssData: { baseScore: 5.3, baseSeverity: 'MEDIUM' } }] },
      },
    },
  ],
};

const cpes = { products: [{ cpe: { cpeName: 'cpe:2.3:o:ui:udr_firmware:2.0.0:*:*:*:*:*:*:*' } }] };
const routerCVEs = {
  totalResults: 2,
  vulnerabilities: [
    {
      cve: {
        id: 'CVE-2024-4242',
        published: '2024-04-01T10:00:00.000',
        cisaExploitAdd: '2024-05-02',
        cisaActionDue: '2024-05-23',
        descriptions: [{ lang: 'en', value: 'Command injection in the router web interface.' }],
        metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8, baseSeverity: 'CRITICAL' } }] },
        configurations: [
          { nodes: [{ cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:o:ui:udr_firmware:*:*:*:*:*:*:*:*', versionEndExcluding: '3.0.0' }] }] },
        ],
      },
    },
    {
      cve: {
        id: 'CVE-2022-1111',
        published: '2022-01-01T10:00:00.000',
        metrics: { cvssMetricV31: [{ cvssData: { baseScore: 6.1, baseSeverity: 'MEDIUM' } }] },
        configurations: [
          { nodes: [{ cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:o:ui:udr_firmware:*:*:*:*:*:*:*:*', versionEndExcluding: '1.5.0' }] }] },
        ],
      },
    },
  ],
};
const kev = {
  catalogVersion: '2026.12.19',
  vulnerabilities: [
    { cveID: 'CVE-2024-4242', vendorProject: 'Ubiquiti', product: 'UniFi Dream Router', dateAdded: '2024-05-02', dueDate: '2024-05-23' },
  ],
};

http
  .createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const send = (obj) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(obj));
      };
      if (req.url?.startsWith('/rest/json/cpes/2.0')) return send(cpes);
      if (req.url?.startsWith('/rest/json/cves/2.0') && req.url.includes('virtualMatchString')) return send(routerCVEs);
      if (req.url?.startsWith('/rest/json/cves/2.0')) return send(nvd);
      if (req.url?.startsWith('/kev.json')) return send(kev);
      if (req.url?.startsWith('/v1/messages') && req.method === 'POST') {
        const msg = JSON.parse(body || '{}');
        const c = msg.messages?.[0]?.content ?? '';
        const text = Array.isArray(c) ? c.map((b) => b.text ?? '').join('\n') : String(c);
        const ids = [...new Set(text.toUpperCase().match(/CVE-\d{4}-\d{4,}/g) ?? [])];
        const answer = {
          summary: 'Uma falha grave conhecida se aplica a este computador; a outra é de outro componente.',
          findings: ids.map((id, i) => ({
            cve_id: id,
            applies: i === 0 ? 'sim' : 'improvavel',
            reason: i === 0 ? 'O serviço de compartilhamento está aberto (porta 445).' : 'O aparelho não mostra esse componente.',
            plain_explanation: i === 0 ? 'Alguém na mesma rede pode tomar o computador sem senha.' : 'Não se aplica.',
            recommendation: i === 0 ? 'Atualize o sistema e desligue o compartilhamento se não usar.' : 'Nada a fazer.',
          })),
          general_recommendations: ['Desligue o compartilhamento de arquivos se ninguém usa.'],
          not_verified: ['Versão do sistema operacional.'],
        };
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            id: 'msg_e2e',
            type: 'message',
            role: 'assistant',
            model: msg.model,
            stop_reason: 'end_turn',
            content: [{ type: 'text', text: JSON.stringify(answer) }],
            usage: { input_tokens: 10, output_tokens: 10 },
          }),
        );
        return;
      }
      req.socket.destroy();
    });
  })
  .listen(port, '127.0.0.1');
