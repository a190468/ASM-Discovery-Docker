// Servidor falso do NVD e da API da Anthropic para o E2E (nada sai para a rede).
// GET /rest/json/cves/2.0 devolve duas CVEs; POST /v1/messages responde no
// esquema da análise, julgando a primeira CVE do texto como "sim".
// GET /v1/models derruba a conexão: o teste da chave segue em "Sem conexão".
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

http
  .createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      if (req.url?.startsWith('/rest/json/cves/2.0')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(nvd));
        return;
      }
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
