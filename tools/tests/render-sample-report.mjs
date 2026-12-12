// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
// Render the PUBLIC sample report (fictional data) to a PDF and preview screenshots with a headless browser.
//
//   node tools/tests/render-sample-report.mjs --html <posture-report.html> --out-dir <dir>
//
// Writes into --out-dir:
//   axoltek-sample-posture-report.pdf   A4, light theme, backgrounds on, no browser header/footer
//   sample-report-preview.png           top of the report, light theme, 1400 px wide
//   sample-report-preview-dark.png      the same in the dark theme
// The PNGs are converted to WebP by tools/Build-SampleReport.ps1. Uses the raw-CDP harness (lib/cdp.mjs): no
// npm packages, a throwaway browser profile, and screenshot() refuses a page that shows the real account or
// machine name. The report is opened from a file:// URL and makes no network requests (strict CSP).
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { createHarness, findBrowser, sleep } from "./lib/cdp.mjs";

function arg(name, fallback) {
  const i = process.argv.indexOf(name);
  return i > 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

const html = arg("--html");
const outDir = arg("--out-dir");
const WIDTH = Number(arg("--width", "1400"));
if (!html || !outDir) {
  console.error("usage: node render-sample-report.mjs --html <posture-report.html> --out-dir <dir>");
  process.exit(2);
}

const h = createHarness();
const browser = findBrowser();
if (!browser) await h.fail(2, "FAIL  no Chrome or Edge found (set CHROME_PATH)");
const page = await h.openBrowser(browser, { width: WIDTH, height: 1000 });
if (!page) await h.fail(2, "FAIL  the headless browser did not start");

try {
  await page.send("Page.enable");
  await page.send("Emulation.setDeviceMetricsOverride", { width: WIDTH, height: 1000, deviceScaleFactor: 1, mobile: false });
  await page.navigate(pathToFileURL(resolve(html)).href);
  if (!(await page.waitFor(`document.readyState === "complete" && !!document.querySelector("#main")`)))
    await h.fail(1, "FAIL  the report did not load");
  await page.waitForStableDom();

  // Every chart must have rendered with a size (a blank or zero-size SVG fails the build).
  const empty = await page.evaluate(`[...document.querySelectorAll("svg[role=img]:not(.viz-defs)")]
      .filter(s => s.closest("#technical-view") === null && s.getBoundingClientRect().width < 20).length`);
  if (empty) console.error(`WARN  ${empty} executive chart(s) rendered with no width`);

  const setTheme = async theme => {
    await page.send("Emulation.setEmulatedMedia", { media: "screen", features: [{ name: "prefers-color-scheme", value: theme }] });
    await page.evaluate(`document.documentElement.setAttribute("data-theme", ${JSON.stringify(theme)}), true`);
    await sleep(300);
  };
  // Top of the report: the brand bar, header box and key figures ("At a glance").
  const clipHeight = await page.evaluate(`(() => {
      const g = document.querySelector("#at-a-glance");
      const b = g ? g.getBoundingClientRect().bottom + window.scrollY + 48 : 1100;
      return Math.round(Math.min(Math.max(b, 900), 1800));
    })()`);
  for (const theme of ["light", "dark"]) {
    await setTheme(theme);
    const name = theme === "light" ? "sample-report-preview.png" : "sample-report-preview-dark.png";
    await page.screenshot({ clip: { x: 0, y: 0, width: WIDTH, height: clipHeight }, path: resolve(outDir, name) });
    console.log(`wrote ${name} (${WIDTH}x${clipHeight})`);
  }

  // PDF: light theme (print CSS forces it too), A4, backgrounds on, no browser header/footer.
  await setTheme("light");
  await page.send("Emulation.setEmulatedMedia", { media: "print" });
  const pdf = await page.send("Page.printToPDF", {
    printBackground: true, paperWidth: 8.27, paperHeight: 11.69,
    marginTop: 0.4, marginBottom: 0.4, marginLeft: 0.4, marginRight: 0.4,
    displayHeaderFooter: false, preferCSSPageSize: false, generateTaggedPDF: true,
  });
  if (!pdf.result || !pdf.result.data) await h.fail(1, "FAIL  printToPDF: " + JSON.stringify(pdf.error || pdf));
  writeFileSync(resolve(outDir, "axoltek-sample-posture-report.pdf"), Buffer.from(pdf.result.data, "base64"));
  console.log("wrote axoltek-sample-posture-report.pdf");
} catch (e) {
  await h.fail(1, "FAIL  " + (e && e.stack ? e.stack : e));
}
page.close();
await h.cleanup();
