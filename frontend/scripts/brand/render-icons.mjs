// Render the PNG icons from the SVG logo (run from the repo root: node frontend/scripts/brand/render-icons.mjs).
// Needs Playwright with Chromium on the machine that runs it; the PNGs are committed, so builds do not.
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import path from "node:path";

const { chromium } = createRequire(import.meta.url)("playwright"); // a global install is fine (NODE_PATH)
const pub = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../public");
const logo = readFileSync(path.join(pub, "logo.svg"), "utf8");
const targets = [
  // [file, size, background, padding as share of the size]
  ["favicon-32.png", 32, "transparent", 0],
  ["icon-192.png", 192, "transparent", 0.04],
  ["icon-512.png", 512, "transparent", 0.04],
  ["apple-touch-icon.png", 180, "#ffffff", 0.12], // iOS shows transparency as black: use a white tile
];

const browser = await chromium.launch();
const page = await browser.newPage({ deviceScaleFactor: 1 });
for (const [file, size, bg, pad] of targets) {
  const inner = Math.round(size * (1 - 2 * pad));
  await page.setViewportSize({ width: size, height: size });
  await page.setContent(`<html><body style="margin:0;background:${bg}">
    <div style="width:${size}px;height:${size}px;display:flex;align-items:center;justify-content:center">
    <div style="width:${inner}px;height:${inner}px">${logo.replace("<svg ", '<svg width="100%" height="100%" ')}</div></div></body></html>`);
  await page.screenshot({ path: path.join(pub, file), omitBackground: bg === "transparent" });
  console.log("wrote", file);
}
await browser.close();
