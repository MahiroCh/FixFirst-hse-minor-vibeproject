// Сквозная проверка интерфейса: импорт учебного набора → очередь → карточка →
// смена состояния → экспорт. Фиксирует все запросы браузера к хостам, кроме 127.0.0.1.
// Запуск: node tests/e2e/ui_smoke.cjs http://127.0.0.1:8599 <каталог для скриншотов>
const { chromium } = require('playwright');
const path = require('path');

const base = process.argv[2] || 'http://127.0.0.1:8599';
const outDir = process.argv[3] || '.';

(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1400, height: 1000 }, deviceScaleFactor: 1 });
  const external = [];
  page.on('request', (r) => {
    const u = new URL(r.url());
    if (!['127.0.0.1', 'localhost'].includes(u.hostname) && !u.protocol.startsWith('data') && !u.protocol.startsWith('blob')) {
      external.push(r.url());
    }
  });
  const fail = (m) => { console.error('FAIL: ' + m); process.exitCode = 1; };

  await page.goto(base, { waitUntil: 'networkidle' });
  await page.getByText('FixFirst').first().waitFor();
  await page.getByText('Не проверяет системы и не устанавливает обновления').first().waitFor();

  // Импорт учебного набора
  await page.getByText('Учебный набор (синтетический)').click();
  await page.getByRole('button', { name: 'Проверить данные' }).click();
  await page.getByText('Ошибок нет. Можно сохранить импорт.').waitFor({ timeout: 20000 });
  await page.getByRole('button', { name: 'Сохранить импорт' }).click();
  await page.getByText('Импорт сохранён').waitFor({ timeout: 20000 });

  // Очередь
  await page.getByRole('tab', { name: '2. Очередь' }).click();
  await page.getByText('Карточка находки').waitFor({ timeout: 20000 });
  await page.getByText('Почему такая срочность').waitFor();
  const body = await page.locator('body').innerText();
  for (const s of ['P0: немедленно', 'правило R0', 'Подтверждённый KEV', 'Справочник синтетический']) {
    if (!body.includes(s)) fail('нет текста: ' + s);
  }
  await page.screenshot({ path: path.join(outDir, 'queue.png'), fullPage: true });

  // Смена состояния первой находки → «В работе»
  const stateForm = page.locator('[data-testid="stForm"]').first();
  const combo = stateForm.getByRole('combobox');
  await combo.click();
  await combo.fill('В работе');
  await page.getByRole('option', { name: 'В работе' }).waitFor();
  await page.keyboard.press('Enter');
  await stateForm.getByRole('button', { name: 'Изменить состояние' }).click();
  await page.getByText('state_changed').first().waitFor({ state: 'attached', timeout: 20000 });

  // Экспорт
  await page.getByRole('tab', { name: '4. Экспорт' }).click();
  const [dl] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: 'Скачать план (CSV)' }).click(),
  ]);
  const csvPath = path.join(outDir, 'export.csv');
  await dl.saveAs(csvPath);
  const csv = require('fs').readFileSync(csvPath, 'utf8');
  if (!csv.includes('CVE-2077-0101')) fail('экспорт CSV не содержит ожидаемой находки');

  await page.getByRole('tab', { name: '5. Журнал' }).click();
  await page.getByText('Импорты').waitFor();
  await page.screenshot({ path: path.join(outDir, 'journal.png'), fullPage: true });

  console.log(JSON.stringify({ external_requests: external, csv_lines: csv.trim().split(/\r?\n/).length }));
  if (external.length) fail('внешние запросы браузера: ' + external.length);
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
