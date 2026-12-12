// One page load in the Chromium that Playwright drives. Usage: node chromium_client.js <headless|headed-new> <url>.
const { chromium } = require("playwright");

(async () => {
  const [mode, url] = process.argv.slice(2);
  const browser = await chromium.launch(mode === "chrome-new-headless" ? { channel: "chromium" } : {});
  const page = await (await browser.newContext({ ignoreHTTPSErrors: true })).newPage();
  await page.goto(url).catch(() => {});
  console.log(JSON.stringify({ chromium: browser.version(), tls_library: `BoringSSL (Chromium ${browser.version()})` }));
  await browser.close();
})();
