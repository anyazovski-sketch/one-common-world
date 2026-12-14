import { chromium } from "playwright";

const target = process.argv[2] || "http://127.0.0.1:4173/";
const browser = await chromium.launch({ headless: true });
const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
const failures = [];
page.on("pageerror", error => failures.push("pageerror: " + error.message));
page.on("requestfailed", request => failures.push("requestfailed: " + request.url() + " " + (request.failure()?.errorText || "")));
try {
  const response = await page.goto(target, { waitUntil: "networkidle", timeout: 45000 });
  if (!response || !response.ok()) throw new Error("Homepage HTTP status: " + (response?.status() ?? "no response"));
  await page.waitForSelector("#view-home.view.active", { state: "visible", timeout: 10000 });
  await page.waitForFunction(() => !!window.OCWMessengerCrypto, { timeout: 10000 });
  const cryptoVector = await page.evaluate(async () => {
    const crypto = window.OCWMessengerCrypto;
    await crypto.sodiumReady();
    const decode = crypto.b64d;
    return crypto.b64e(await crypto.x25519(
      decode("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"),
      decode("WGmv9FBUlzLLqu1eXfmzCm2jHLDldCutWtShp2jxpns")
    ));
  });
  if (cryptoVector !== "qE3Hw8jwWLGy3EzR6bXcCnmH-ItqlWTN4zkfxCEVnnc") {
    throw new Error("Published libsodium X25519 runtime vector mismatch: " + cryptoVector);
  }
  await page.waitForSelector(".welcome-row h1", { state: "visible", timeout: 10000 });
  const title = await page.title();
  if (!title.includes("ONE COMMON WORLD")) throw new Error("Unexpected document title: " + title);
  const logo = page.locator(".hero-emblem");
  if (await logo.count()) {
    await logo.waitFor({ state: "visible", timeout: 10000 });
    const logoState = await logo.evaluate(img => ({ complete: img.complete, width: img.naturalWidth, height: img.naturalHeight, src: img.currentSrc }));
    if (!logoState.complete || logoState.width < 1 || logoState.height < 1) throw new Error("Homepage logo failed to load: " + JSON.stringify(logoState));
  }
  await page.locator('[data-view="feed"]').first().click();
  await page.waitForSelector("#view-feed.view.active", { state: "visible", timeout: 5000 });
  await page.locator('[data-view="messenger"]').first().click();
  await page.waitForSelector("#view-messenger.view.active", { state: "visible", timeout: 5000 });
  await page.waitForSelector("#messenger-search-form", { state: "visible", timeout: 5000 });
  if (!(await page.locator("#messenger-message-input").isDisabled())) {
    throw new Error("Messenger composer must remain disabled until browser E2EE is qualified");
  }
  await page.locator("#messenger-search-one-id").fill("not-a-one-id");
  await page.locator("#messenger-search-form button[type=submit]").click();
  const searchStatus = await page.locator("#messenger-search-status").textContent();
  if (!searchStatus.includes("Введите полный ONE ID")) {
    throw new Error("Messenger exact ONE ID validation did not run: " + searchStatus);
  }
  await page.locator('[data-view="home"]').first().click();
  await page.waitForSelector("#view-home.view.active", { state: "visible", timeout: 5000 });
  if (failures.length) throw new Error(failures.join("\n"));
  console.log("DEPLOYED SITE SMOKE TEST PASSED: " + target);
} catch (error) {
  console.error("DEPLOYED SITE SMOKE TEST FAILED: " + error.stack);
  if (failures.length) console.error(failures.join("\n"));
  process.exitCode = 1;
} finally {
  await browser.close();
}
