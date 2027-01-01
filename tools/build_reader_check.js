#!/usr/bin/env node
/* build_reader_check.js - does the page actually meet the build record?

Copied from ganana's tools/build_reader_check.js, with one adaptation for this repository:
loghawk's page has no app.js, so the check runs the inline scripts in index.html that read
build.json rather than a single file. The standard it implements is the same and is not this
lane's to restate - see soc-suite docs/land-gate-handoff.md at 54ba4f7.

Original header follows.

does the page actually meet the build record?

build_info.py --check proves the files on disk match the commit build.json names.
It cannot see the page, so it passes while the page renders "build  generated
undefined, undefined files hashed": the writer and the reader disagreed on key
names and nothing in the pipeline read what a person meets.

This loads app.js in a stub DOM with a fetch that serves the repository's own
files, lets every promise settle, and then checks the rendered text:

  1. no field renders "undefined", "NaN" or "[object Object]";
  2. when build.json names a commit, that commit's short sha appears on the page;
  3. the page did not throw.

    node tools/build_reader_check.js              check the repository this file lives in
    node tools/build_reader_check.js <repo-dir>   check another checkout
    node tools/build_reader_check.js --verbose    also print the rendered text

Exit 0 clean, 1 defect, 3 nothing to check (no app.js or no build.json).
*/
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const dirArg = process.argv.slice(2).find((a) => !a.startsWith("--"));
const ROOT = dirArg ? path.resolve(dirArg) : path.join(__dirname, "..");
const VERBOSE = process.argv.includes("--verbose");
const sink = [];
const listeners = {};

function makeEl(name) {
  const t = { __n: name, textContent: "", innerHTML: "", innerText: "", value: "", children: [] };
  return new Proxy(t, {
    get(o, p) {
      if (p in o) {
        if (p === "style") return o.style || (o.style = makeEl(name + ".style"));
        if (p === "classList") return o.classList || (o.classList = makeEl(name + ".classList"));
        if (p === "dataset") return o.dataset || (o.dataset = makeEl(name + ".dataset"));
        return o[p];
      }
      if (typeof p === "symbol") return undefined;
      if (p === "toString" || p === Symbol.toPrimitive) return () => "";
      if (p === "querySelectorAll" || p === "getElementsByTagName" || p === "getElementsByClassName") return () => [];
      if (p === "getBoundingClientRect") return () => ({ width: 800, height: 600, top: 0, left: 0 });
      if (p === "appendChild") return (c) => { o.children.push(c); return c; };
      if (p === "insertAdjacentHTML") return (pos, html) => sink.push(String(html));
      if (p === "addEventListener") return (k, fn) => (listeners[k] = listeners[k] || []).push(fn);
      if (p === "removeEventListener" || p === "setAttribute" || p === "focus" || p === "remove") return () => {};
      if (p === "querySelector") return (sel) => makeEl(name + " " + sel);
      return () => makeEl(name + "." + String(p));
    },
    set(o, p, v) {
      o[p] = v;
      if (p === "textContent" || p === "innerHTML" || p === "innerText" || p === "value") sink.push(String(v));
      return true;
    },
  });
}

const ids = new Map();
const document = {
  getElementById(id) { if (!ids.has(id)) ids.set(id, makeEl("#" + id)); return ids.get(id); },
  querySelector(sel) { if (!ids.has(sel)) ids.set(sel, makeEl(sel)); return ids.get(sel); },
  querySelectorAll: () => [],
  getElementsByTagName: () => [],
  getElementsByClassName: () => [],
  createElement: (t) => makeEl(t),
  createTextNode: () => makeEl("text"),
  addEventListener: (k, fn) => (listeners[k] = listeners[k] || []).push(fn),
  body: makeEl("body"), head: makeEl("head"), documentElement: makeEl("html"),
};

let pending = 0;
let lastFetchAt = 0;
const missing = [];
function localFetch(url) {
  pending++;
  lastFetchAt = Date.now();
  const rel = String(url).split("?")[0].replace(/^\.?\//, "");
  const full = path.join(ROOT, rel);
  let body = null;
  try { body = fs.readFileSync(full, "utf8"); } catch (e) { missing.push(rel); }
  return new Promise((resolve) => {
    setImmediate(() => {
      pending--;
      resolve({
        ok: body !== null,
        status: body === null ? 404 : 200,
        json: () => Promise.resolve(JSON.parse(body)),
        text: () => Promise.resolve(body),
      });
    });
  });
}

const sandbox = {
  console: { log() {}, warn() {}, error() {} },
  document, fetch: localFetch,
  location: { href: "http://localhost/", hostname: "localhost", pathname: "/", search: "" },
  navigator: { userAgent: "build-reader-check" },
  localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
  sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  requestAnimationFrame: (f) => setTimeout(f, 0),
  setTimeout, clearTimeout, setInterval: () => 0, clearInterval() {},
  URL, URLSearchParams, TextEncoder, TextDecoder, Intl, Date, Math, JSON, Promise, Error, Object, Array, String, Number,
  crypto: require("crypto").webcrypto,
  performance: { now: () => Date.now() },
  // A stub exists to answer what a real browser answers. Without these, a page that uses the
  // window the ordinary way threw here and worked in Chrome - which is a check failing for the
  // instrument, and the wrong reason to change a page. The listener is recorded, not fired: this
  // check is about the build line, not about whether a scroll listener does anything.
  addEventListener: (k, fn) => (listeners[k] = listeners[k] || []).push(fn),
  removeEventListener: () => {},
  scrollY: 0, scrollX: 0, innerHeight: 900, innerWidth: 1440, devicePixelRatio: 1,
  scrollTo: () => {},
  getComputedStyle: () => ({ getPropertyValue: () => "" }),
};
sandbox.window = sandbox; sandbox.globalThis = sandbox; sandbox.self = sandbox;

const pagePath = path.join(ROOT, "index.html");
const buildPath = path.join(ROOT, "build.json");
if (!fs.existsSync(pagePath)) { console.error("NOTHING TO CHECK: there is no index.html in this repository"); process.exit(3); }
if (!fs.existsSync(buildPath)) { console.error("NOTHING TO CHECK: there is no build.json, so the page cannot be meeting a build record"); process.exit(3); }
const build = JSON.parse(fs.readFileSync(buildPath, "utf8"));
const sha = String(build.sha || build.commit || "");
const generated = String(build.generated || "");
const short = String(build.short || sha.slice(0, 7));

// Every inline script in the page that reads build.json. A <script src> is not run: this
// check is about the build line, and the page's libraries are not what renders it.
const page = fs.readFileSync(pagePath, "utf8");
const inline = [];
const re = /<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g;
let match;
while ((match = re.exec(page)) !== null) {
  if (match[1].includes("build.json")) inline.push(match[1]);
}
if (!inline.length) { console.error("NOTHING TO CHECK: no inline script in index.html reads build.json, so there is no build line to check"); process.exit(3); }

let thrown = null;
for (const [index, body] of inline.entries()) {
  try {
    vm.runInNewContext(body, sandbox, { filename: "index.html[inline " + index + "]", timeout: 20000 });
  } catch (e) { thrown = thrown || e; }
}
["DOMContentLoaded", "load"].forEach((k) => (listeners[k] || []).forEach((fn) => { try { fn({}); } catch (e) { thrown = thrown || e; } }));

const started = Date.now();
(function wait() {
  const quiet = Date.now() - lastFetchAt > 400;
  if ((pending > 0 || !quiet) && Date.now() - started < 20000) return setTimeout(wait, 60);
  setTimeout(judge, 250);
})();

function judge() {
  const text = sink.join(" \u00b7 ");
  const problems = [];
  if (thrown) problems.push("the page's build script threw: " + String(thrown.message || thrown));
  ["undefined", "NaN", "[object Object]"].forEach((tok) => {
    const lit = tok.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    if (new RegExp("(^|[^A-Za-z0-9])" + lit + "($|[^A-Za-z0-9])").test(text)) {
      const i = text.indexOf(tok);
      problems.push('a field rendered "' + tok + '": ...' + text.slice(Math.max(0, i - 70), i + 70).replace(/\s+/g, " ") + "...");
    }
  });
  if (short && !text.includes(short) && !text.toUpperCase().includes(short.toUpperCase())) {
    problems.push("build.json names commit " + short + " and the page never shows it");
  }
  if (VERBOSE) console.log("rendered: " + text.slice(0, 2000));
  if (problems.length) {
    problems.forEach((p) => console.error("READER: " + p));
    console.error("READER: the page and build.json disagree, so a reader meets a broken build line");
    process.exit(1);
  }
  console.log("the page shows build " + short + " generated " + generated + " and renders no undefined, NaN or [object Object] field");
  process.exit(0);
}
