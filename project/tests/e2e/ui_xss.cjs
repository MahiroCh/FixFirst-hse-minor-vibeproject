// Проверка интерфейса на вредоносных строках (сценарий s10): загрузка своих файлов
// в отдельный проект «xss», сохранение, очередь и карточка. Любой диалог alert()
// или внедрённый <script>/<img onerror> считается провалом.
// Запуск: node tests/e2e/ui_xss.cjs http://127.0.0.1:8599 <каталог для скриншота>
const { chromium } = require('playwright');
const path = require('path');

const base = process.argv[2] || 'http://127.0.0.1:8599';
const outDir = process.argv[3] || '.';
const scen = path.join(__dirname, '..', '..', 'data', 'scenarios', 's10_malicious_strings');

(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1400, height: 1100 } });
  const dialogs = [];
  const external = [];
  page.on('dialog', async (d) => { dialogs.push(d.message()); await d.dismiss(); });
  page.on('request', (r) => {
    const u = new URL(r.url());
    if (!['127.0.0.1', 'localhost'].includes(u.hostname) && u.protocol.startsWith('http')) external.push(r.url());
  });
  const fail = (m) => { console.error('FAIL: ' + m); process.exitCode = 1; };

  await page.goto(base, { waitUntil: 'networkidle' });
  const proj = page.locator('[data-testid="stSidebar"] input[type="text"]').first();
  await proj.fill('xss');
  await proj.press('Enter');
  await page.waitForTimeout(1500);

  const inputs = page.locator('input[type="file"]');
  // паузы между загрузками: каждая перерисовывает страницу (предпросмотр таблиц)
  await inputs.nth(0).setInputFiles(path.join(scen, 'assets.csv'));
  await page.waitForTimeout(1000);
  await inputs.nth(1).setInputFiles(path.join(scen, 'findings.csv'));
  await page.waitForTimeout(1000);
  await inputs.nth(2).setInputFiles(path.join(scen, 'reference.json'));
  await page.waitForTimeout(1000);
  await page.getByRole('button', { name: 'Проверить данные' }).click();
  await page.getByText('Ошибок нет. Можно сохранить импорт.').waitFor({ timeout: 20000 });
  await page.getByRole('button', { name: 'Сохранить импорт' }).click();
  await page.getByText('Импорт сохранён').waitFor({ timeout: 20000 });

  await page.getByRole('tab', { name: '2. Очередь' }).click();
  await page.getByText('Карточка находки').waitFor({ timeout: 20000 });
  await page.waitForTimeout(1500);

  const injected = await page.evaluate(() => ({
    scripts: [...document.querySelectorAll('script')].filter((s) => s.textContent.includes('alert(1)')).length,
    imgs: document.querySelectorAll('img[onerror]').length,
    jsLinks: document.querySelectorAll('a[href^="javascript:"]').length,
  }));
  const text = await page.locator('body').innerText();
  const cells = (await page.locator('[role="gridcell"]').allTextContents()).join('\n');
  const all = text + '\n' + cells;
  if (!all.includes('<script>alert(1)</script>')) fail('вредоносная строка не показана как текст');
  if (!all.includes("'; DROP TABLE findings; --")) fail('SQL-подобная строка не показана как текст');
  if (injected.scripts || injected.imgs || injected.jsLinks) fail('внедрённые элементы: ' + JSON.stringify(injected));
  if (dialogs.length) fail('сработал диалог: ' + dialogs.join('; '));
  if (external.length) fail('внешние запросы: ' + external.join(', '));
  await page.screenshot({ path: path.join(outDir, 'xss.png'), fullPage: true });
  console.log(JSON.stringify({ dialogs, injected, external_requests: external }));
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
