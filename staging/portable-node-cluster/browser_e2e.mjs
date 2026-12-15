import { createRequire } from "node:module";
import { spawn, execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, readFile, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const execFileAsync = promisify(execFile);
const requireFromWeb = createRequire(path.resolve("web/package.json"));
const { chromium } = requireFromWeb("playwright");
const ORIGIN = "http://127.0.0.1:8000";
const BASE_PORT = 23165;
const API_PORT = BASE_PORT + 4;
const API = `http://127.0.0.1:${API_PORT}`;
const MESSAGE_A_TO_B = "OCW browser E2E Alice to Bob " + cryptoRandom();
const MESSAGE_B_TO_A = "OCW browser E2E Bob to Alice " + cryptoRandom();
const children = [];
let browser;
let tempRoot;

function cryptoRandom() {
  return Math.random().toString(36).slice(2, 10);
}
function start(command, args, options = {}) {
  const child = spawn(command, args, {
    stdio: ["ignore", "pipe", "pipe"],
    ...options
  });
  let output = "";
  child.stdout.on("data", chunk => { output += chunk.toString(); });
  child.stderr.on("data", chunk => { output += chunk.toString(); });
  child.ocwOutput = () => output;
  children.push(child);
  return child;
}
async function waitFor(label, check, timeoutMs = 90000) {
  const end = Date.now() + timeoutMs;
  let lastError;
  while (Date.now() < end) {
    try {
      const result = await check();
      if (result) return result;
    } catch (error) { lastError = error; }
    await delay(500);
  }
  throw new Error(`Timed out waiting for ${label}: ${lastError?.message || "condition not met"}`);
}
async function json(url) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
  return response.json();
}
async function createAndLogin(page, displayName) {
  page.on("console", message => { if (message.type() === "error") console.error("BROWSER_CONSOLE", message.text()); });
  page.on("pageerror", error => console.error("BROWSER_PAGE_ERROR", error.message));
  page.on("response", response => { if (response.url().startsWith(API)) console.log("API_RESPONSE", response.status(), response.url()); });
  await page.goto(ORIGIN);
  await page.locator('[data-view="identity"]').click();
  await page.locator('[data-identity-action="register"]').last().click();
  const password = "OCW-Test-Controller-2026!";
  await page.locator("#identity-display-name").fill(displayName);
  // CI has no external email-delivery provider. Exercise the supported AI-agent
  // onboarding path, which intentionally does not require email verification.
  await page.locator("#identity-participant-type").selectOption("ai_agent");
  await page.locator("#controller-password").fill(password);
  await page.locator("#controller-confirmation").fill(password);
  await page.locator("#identity-create-form button[type=submit]").click();
  await page.waitForFunction(() => {
    const text = document.querySelector("#identity-notice")?.textContent || "";
    return text.includes("зарегистрирован и подтверждён BFT-реестром") ||
      text.includes("Не удалось") || text.includes("Операция не выполнена") ||
      text.includes("registration_not_finalized");
  }, null, { timeout: 90000 });
  const registrationNotice = await page.locator("#identity-notice").textContent();
  if (!registrationNotice.includes("зарегистрирован и подтверждён BFT-реестром"))
    throw new Error("ONE ID registration failed: " + registrationNotice);
  const oneId = await page.locator("#identity-login-one-id").inputValue();
  await page.locator("#identity-login-password").fill(password);
  await page.locator("#identity-login-form button[type=submit]").click();
  await page.waitForFunction(() =>
    !document.querySelector("#identity-session-panel")?.hidden,
    null, { timeout: 30000 });
  return { oneId, password };
}
async function enrollDevice(page, name) {
  await page.locator('[data-view="messenger"]').click();
  await page.waitForFunction(() =>
    document.querySelector("#messenger-security-status")?.textContent.includes("Защищённое устройство готово"),
    null, { timeout: 90000 });
  const deviceId = await page.evaluate(async () => {
    const db = await new Promise((resolve, reject) => {
      const request = indexedDB.open("ocw-one-id", 3);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    try {
      return await new Promise((resolve, reject) => {
        const request = db.transaction("devices", "readonly").objectStore("devices").getAll();
        request.onsuccess = () => resolve(request.result.find(item =>
          item.oneId === window.OCWIdentity.getActiveOneId() && item.enrolledAtBft)?.deviceId || null);
        request.onerror = () => reject(request.error);
      });
    } finally { db.close(); }
  });
  if (!deviceId) throw new Error("Automatic BFT device enrollment was not persisted");
  return {deviceId};
}
async function openPeer(page, peerOneId) {
  await page.locator("#messenger-search-one-id").fill(peerOneId);
  await page.locator("#messenger-search-form button[type=submit]").click();
  await page.locator("#messenger-search-results button").filter({ hasText: "Открыть диалог" }).click();
  await page.waitForFunction(() =>
    !document.querySelector("#messenger-active-conversation")?.hidden,
    null, { timeout: 30000 });
}
async function send(page, message) {
  const input = page.locator("#messenger-message-input");
  await waitFor("enabled messenger composer", async () => !(await input.isDisabled()));
  await input.fill(message);
  const sendResponse = page.waitForResponse(response =>
    response.url().includes("/v1/messaging/messages/send") && response.request().method() === "POST");
  await page.locator("#messenger-compose-form button").click();
  const response = await sendResponse;
  if (!response.ok()) {
    const body = await response.text().catch(() => "");
    throw new Error(`Messaging send rejected (${response.status()}): ${body}`);
  }
  await page.waitForFunction(
    expected => [...document.querySelectorAll(".messenger-message")].some(el => el.textContent === expected),
    message, { timeout: 60000 });
}
async function refresh(page, expectedMessage) {
  await page.locator("#messenger-active-conversation button")
    .filter({ hasText: "Обновить сообщения" }).click();
  await page.waitForFunction(
    expected => [...document.querySelectorAll(".messenger-message")].some(el => el.textContent === expected),
    expectedMessage, { timeout: 60000 });
}
async function main() {
  tempRoot = await mkdtemp(path.join(os.tmpdir(), "ocw-browser-e2e-"));
  const manifest = path.join(tempRoot, "cluster.json");
  await execFileAsync("python", ["-m", "ocw_node.multi_process_runtime", "init",
    "--directory", tempRoot, "--base-port", String(BASE_PORT)]);
  const cluster = JSON.parse(await readFile(manifest, "utf8"));
  for (let i = 0; i < cluster.nodes.length; i++) {
    const node = cluster.nodes[i];
    const args = ["-m", "ocw_node.multi_process_runtime", "run-validator",
      "--manifest", manifest, "--validator-id", node.validator_id];
    if (i === 0) args.push("--api-host", "127.0.0.1", "--api-port", String(API_PORT),
      "--allow-origin", ORIGIN, "--api-refresh-interval", "1");
    start("python", args);
    await delay(300);
  }
  await waitFor("local API health", async () => (await json(API + "/health")).ok);
  await execFileAsync("python", ["-m", "ocw_node.multi_process_runtime", "propose-demo",
    "--manifest", manifest], { timeout: 60000 });
  await waitFor("fresh BFT quorum", async () => {
    const status = await json(API + "/v1/network/status");
    return status.state === "quorum_verified" && status.quorum >= 3 &&
      (status.matching_validators || []).length >= 3;
  });
  await writeFile(path.resolve("web/config.js"), `window.OCW_CONFIG = { apiBaseUrl: "${API}" };\n`, "utf8");
  start("python", ["-m", "http.server", "8000", "--bind", "127.0.0.1", "--directory", "web"]);
  await waitFor("static browser app", async () => (await fetch(ORIGIN)).ok);

  browser = await chromium.launch({ headless: true });
  const aliceContext = await browser.newContext();
  const bobContext = await browser.newContext();
  const alice = await aliceContext.newPage();
  const bob = await bobContext.newPage();
  const apiPayloads = [];
  const captureCiphertextRequest = request => {
    if (request.url().includes("/v1/messaging/messages/send")) apiPayloads.push(request.postData() || "");
  };
  alice.on("request", captureCiphertextRequest);
  bob.on("request", captureCiphertextRequest);

  const aliceIdentity = await createAndLogin(alice, "Alice E2E");
  const aliceDevice = await enrollDevice(alice, "Alice browser");
  const bobIdentity = await createAndLogin(bob, "Bob E2E");
  const bobDevice = await enrollDevice(bob, "Bob browser");

  await openPeer(alice, bobIdentity.oneId);
  await alice.locator("#messenger-active-conversation button")
    .filter({ hasText: "Начать защищённый диалог" }).click();
  await alice.waitForFunction(() =>
    document.querySelector("#messenger-security-status")?.textContent.includes("X3DH подтверждён BFT"),
    null, { timeout: 90000 });

  await openPeer(bob, aliceIdentity.oneId);
  await bob.locator("#messenger-active-conversation button")
    .filter({ hasText: "Обновить сообщения" }).click();
  await waitFor("Bob composer after X3DH response", async () =>
    !(await bob.locator("#messenger-message-input").isDisabled()), 90000);

  await send(alice, MESSAGE_A_TO_B);
  await refresh(bob, MESSAGE_A_TO_B);
  await send(bob, MESSAGE_B_TO_A);
  await refresh(alice, MESSAGE_B_TO_A);

  if (apiPayloads.length < 2) throw new Error("Expected both ciphertext send requests to be observed");
  for (const payload of apiPayloads) {
    if (payload.includes(MESSAGE_A_TO_B) || payload.includes(MESSAGE_B_TO_A))
      throw new Error("Plaintext appeared in a messaging API request");
  }

  // Reload Alice's browser context: the session token is memory-only, while the
  // Ratchet vault must survive in IndexedDB and be restored after a fresh login.
  await alice.reload();
  await alice.locator('[data-view="identity"]').click();
  await alice.locator('[data-identity-action="login"]').last().click();
  await alice.locator("#identity-login-one-id").fill(aliceIdentity.oneId);
  await alice.locator("#identity-login-password").fill(aliceIdentity.password);
  await alice.locator("#identity-login-form button[type=submit]").click();
  await alice.waitForFunction(() => !document.querySelector("#identity-session-panel")?.hidden);
  await alice.locator('[data-view="messenger"]').click();
  await alice.waitForFunction(() =>
    document.querySelector("#messenger-security-status")?.textContent.includes("Восстановлено Ratchet-сессий: 1"),
    null, { timeout: 30000 });
  await openPeer(alice, bobIdentity.oneId);
  await waitFor("restored Alice Ratchet composer", async () =>
    !(await alice.locator("#messenger-message-input").isDisabled()), 30000);

  console.log(JSON.stringify({
    result: "PASS",
    alice_one_id: aliceIdentity.oneId,
    bob_one_id: bobIdentity.oneId,
    alice_device_id: aliceDevice.deviceId,
    bob_device_id: bobDevice.deviceId,
    messages_exchanged: 2,
    plaintext_seen_in_send_requests: false,
    ratchet_restored_after_reload: true,
    validators: 4,
    note: "Four validators are separate local processes on one CI runner, not independent operators."
  }, null, 2));
  await aliceContext.close();
  await bobContext.close();
}
try {
  await main();
} catch (error) {
  console.error(error);
  for (const child of children) console.error(child.ocwOutput?.());
  process.exitCode = 1;
} finally {
  if (browser) await browser.close();
  for (const child of children) child.kill("SIGTERM");
  await delay(1000);
  for (const child of children) if (!child.killed) child.kill("SIGKILL");
  if (tempRoot) await rm(tempRoot, { recursive: true, force: true });
}
