// WCAG 2.x contrast check of the colour tokens in src/styles.css, light and dark.
// Run: node frontend/scripts/check-contrast.mjs   (exit code 1 when a pair fails)
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const css = readFileSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src/styles.css"), "utf8");

function block(selector) {
  const start = css.indexOf(selector + " {");
  if (start < 0) throw new Error(`selector not found: ${selector}`);
  const body = css.slice(css.indexOf("{", start) + 1, css.indexOf("}", start));
  return Object.fromEntries([...body.matchAll(/--([\w-]+):\s*(#[0-9a-fA-F]{6})/g)].map((m) => [m[1], m[2]]));
}

const light = block(":root");
// The dark theme is declared twice (OS preference and explicit choice): both must be identical.
const mediaStart = css.indexOf(':root:not([data-theme="light"]) {');
const mediaDark = Object.fromEntries([...css.slice(mediaStart, css.indexOf("}", mediaStart))
  .matchAll(/--([\w-]+):\s*(#[0-9a-fA-F]{6})/g)].map((m) => [m[1], m[2]]));
const explicitDark = block(':root[data-theme="dark"]');
const drift = Object.keys({ ...mediaDark, ...explicitDark }).filter((k) => mediaDark[k] !== explicitDark[k]);
if (drift.length) { console.log(`dark theme blocks differ: ${drift.join(", ")}`); process.exitCode = 1; }
const dark = { ...light, ...block(':root[data-theme="dark"]') };

const lum = (hex) => {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };

// [foreground, background, minimum, what]
const pairs = [
  ["text", "bg", 4.5, "body text"], ["text", "surface", 4.5, "text on cards"], ["text", "surface-2", 4.5, "text on hover rows"],
  ["text-2", "bg", 4.5, "secondary text"], ["text-2", "surface", 4.5, "secondary text on cards"],
  ["link", "surface", 4.5, "links"], ["link", "bg", 4.5, "links on page background"],
  ["accent-ink", "accent", 4.5, "primary button"], ["info-ink", "tint-info", 4.5, "active navigation"],
  ["good-ink", "tint-good", 4.5, "status good"], ["warning-ink", "tint-warning", 4.5, "status warning"],
  ["serious-ink", "tint-serious", 4.5, "status serious"], ["critical-ink", "tint-critical", 4.5, "status critical"],
  ["critical-ink", "tint-warning", 4.5, "danger button on a warning notice"],
  ["brand-ink", "surface", 4.5, "brand text"], ["brand-ink", "brand-tint", 4.5, "brand text on brand tint"],
  ["text", "brand-tint", 4.5, "text on brand tint"], ["brand-emboss", "brand-wax", 3, "logo: S on wax (graphic)"],
  ["brand-wax", "surface", 3, "logo against card (graphic)"], ["brand-wax", "bg", 3, "logo against page (graphic)"],
];

let failed = 0;
for (const [theme, t] of [["light", light], ["dark", dark]]) {
  console.log(`\n${theme}`);
  for (const [fg, bg, min, what] of pairs) {
    if (!t[fg] || !t[bg]) { console.log(`  MISSING ${fg} / ${bg}`); failed++; continue; }
    const r = ratio(t[fg], t[bg]);
    const ok = r >= min;
    if (!ok) failed++;
    console.log(`  ${ok ? "ok  " : "FAIL"} ${r.toFixed(2).padStart(5)} (min ${min})  ${what}: --${fg} ${t[fg]} on --${bg} ${t[bg]}`);
  }
}
console.log(failed ? `\n${failed} pair(s) fail` : "\nall pairs pass WCAG AA");
process.exit(failed || process.exitCode ? 1 : 0);
