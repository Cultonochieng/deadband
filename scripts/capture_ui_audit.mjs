#!/usr/bin/env node
/**
 * Capture 1920x1080 headless screenshots of the live Deadband console
 * (Paper mode, Carbon mode, active Zero-BNB Claim + Clearnet Guard probe)
 * for visual pixel audit.
 */

import { existsSync, mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { homedir } from 'node:os';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const pwPath = process.env.PLAYWRIGHT_MODULE_PATH || 'playwright-core';
const { chromium } = require(pwPath);

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const URL = process.env.DEADBAND_URL || 'http://127.0.0.1:4173/';
const OUT_DIR = resolve(ROOT, 'audit_screens');
const CHROME_CANDIDATES = [
  process.env.PLAYWRIGHT_CHROME_PATH,
  resolve(homedir(), '.cache/ms-playwright/chromium-1200/chrome-linux64/chrome'),
  resolve(
    homedir(),
    '.cache/ms-playwright/chromium_headless_shell-1200/chrome-headless-shell-linux64/chrome-headless-shell',
  ),
].filter(Boolean);
const EXECUTABLE_PATH = CHROME_CANDIDATES.find((p) => existsSync(p));
mkdirSync(OUT_DIR, { recursive: true });

async function main() {
  const browser = await chromium.launch({
    headless: true,
    ...(EXECUTABLE_PATH ? { executablePath: EXECUTABLE_PATH } : {}),
    args: ['--no-sandbox', '--disable-gpu'],
  });
  const page = await browser.newPage({ viewport: { width: 1920, height: 1080 } });
  const consoleErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  page.on('pageerror', (err) => consoleErrors.push(String(err)));

  await page.goto(URL, { waitUntil: 'networkidle' });
  await page.waitForSelector('.wordmark', { timeout: 10000 });
  await page.waitForTimeout(800);

  // 1. Default Swiss Archival Paper Sheet
  await page.screenshot({ path: resolve(OUT_DIR, '01_paper_initial.png'), fullPage: true });

  // 2. Active flow: Scan 64 announcements -> Relay Claim (0 BNB) -> Probe Clearnet Guard
  await page.getByRole('button', { name: 'Scan 64 Announcements (Wasm)' }).click();
  await page.waitForTimeout(400);
  await page.getByRole('button', { name: 'Relay Claim (0 BNB)' }).first().click();
  await page.waitForTimeout(500);
  await page.getByRole('button', { name: 'Probe Clearnet Guard' }).click();
  await page.waitForTimeout(400);
  await page.screenshot({ path: resolve(OUT_DIR, '02_paper_active_claim.png'), fullPage: true });

  // 3. Carbon Night Sheet + Selective Auditor Disclosure drawer open
  await page.getByRole('button', { name: 'Carbon' }).click();
  await page.getByText('Selective Auditor Disclosure').click();
  await page.waitForTimeout(400);
  await page.screenshot({ path: resolve(OUT_DIR, '03_carbon_auditor.png'), fullPage: true });

  await browser.close();
  console.log('CAPTURED 3 SCREENSHOTS IN', OUT_DIR);
  if (consoleErrors.length > 0) {
    console.error('CONSOLE ERRORS:', consoleErrors);
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
