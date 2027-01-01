import { defineConfig, devices } from '@playwright/test';

/**
 * E2E mínimo da Definition of Done: login e lista de aparelhos contra o
 * asm-server de verdade (SPA embutida via embed.FS, banco SQLite de
 * demonstração gravado por asm-devseed). Ver e2e/start-server.sh.
 *
 *   npm run e2e
 *
 * PW_CHROMIUM_PATH aponta para um Chromium já instalado (ex.: sandbox sem
 * download de navegador); sem ela, use `npx playwright install chromium`.
 */
const port = Number(process.env.E2E_PORT ?? 18080);
const executablePath = process.env.PW_CHROMIUM_PATH || undefined;

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    // A interface só responde em HTTPS; o certificado é o autoassinado.
    baseURL: `https://127.0.0.1:${port}`,
    ignoreHTTPSErrors: true,
    trace: 'retain-on-failure',
  },
  projects: [
    { name: 'chromium', testIgnore: /(firmware|prioridades)\.spec\.ts/, use: { ...devices['Desktop Chrome'], launchOptions: { executablePath } } },
    // A busca de falhas do firmware abre achados no roteador, que mudam os
    // indicadores e a caixa Firmware do banco de demonstração: roda por último.
    {
      name: 'chromium-firmware',
      testMatch: /(firmware|prioridades)\.spec\.ts/,
      dependencies: ['chromium'],
      use: { ...devices['Desktop Chrome'], launchOptions: { executablePath }, deviceScaleFactor: process.env.E2E_SHOTS ? 2 : 1 },
    },
  ],
  webServer: {
    command: `bash e2e/start-server.sh ${port}`,
    url: `https://127.0.0.1:${port}/healthz`,
    ignoreHTTPSErrors: true,
    timeout: 240_000,
    reuseExistingServer: !process.env.CI,
    stdout: 'pipe',
    stderr: 'pipe',
  },
});
