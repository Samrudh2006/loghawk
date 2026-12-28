# Lighthouse scores

Measured on the landing page with Lighthouse 12, headless Chrome, one cold run per
page per preset. A single sample, not an average.

```bash
npx --yes lighthouse@12 https://samrudh2006.github.io/loghawk/ \
  --only-categories=performance,accessibility,best-practices,seo \
  --output=json --output-path=lh.json --chrome-flags="--headless=new --no-sandbox" --quiet
# add --preset=desktop for the desktop run
```

## Run of 29 December 2026

Mobile emulation (Lighthouse default: Moto G, 4x CPU throttle, simulated slow 4G):

| | performance | accessibility | best practices | SEO | LCP | TBT | CLS |
|---|---|---|---|---|---|---|---|
| before this pass | 100 | 94 | 100 | 100 | 1.1 s | 20 ms | 0 |
| after this pass | 100 | 100 | 100 | 100 | 1.2 s | 0 ms | 0 |

Desktop preset on the same day: 100 / 100 / 100 / 100, LCP 0.3 s, TBT 0 ms,
CLS 0.006.

The earlier table on this page recorded 100 accessibility. That was true when it
was measured and stopped being true when the palette pass changed two things the
run caught:

* `.limits h3` drew 13px small-caps text in `--amber` (#c79a2e) on the paper
  ground (#faf7f0) - a contrast ratio of 2.43:1 where 4.5:1 is required. Small
  accent-coloured text now uses `--accent-ink` (#7a5c00), 5.84:1 on the same
  ground. The accent itself is unchanged; only the small text that has to be read
  uses the darker ink.
* The mechanisms list started at an `h3` with no `h2` above it, so the heading
  order jumped. The section now opens with a visually hidden `h2`; the visible
  kicker is unchanged and marked `aria-hidden`.

## The console, measured the same day

`console.html` is a different page and had never been measured. Run of 29 December
2026, mobile emulation, same command with the console's URL:

| | performance | accessibility | best practices | SEO |
|---|---|---|---|---|
| console, first run | 69 | 90 | 82 | 90 |
| console, after this pass | 69 | 100 | 82 | 100 |

Four things the run found, all fixed:

* **No meta description** on a page a search engine can index. Added.
* **The first heading was an `h3`** inside the input panel, with no `h2` above it.
  The page now opens with a visually hidden `h2`, as the landing page does.
* **Two selects had no name** (`#format`, `#labPick`) and a third (`#speed`, in the
  replay bar) only appears after a run. All three carry an `aria-label`.
* **The P2 priority chip was 1.46:1** - `#ffb173` on the `rgba(242,116,11,.18)`
  ground. It is `#8a4b00` now, 5.56:1 on the same ground. This one only exists after
  a run, which is why measuring the console at `?run=1` matters: the page a visitor
  reaches from the call to action is not the page that loads with no query.

The engine load was also moved off the critical path: Pyodide is ten megabytes of
WebAssembly, and `boot()` used to start on the same tick as the first paint. It now
starts on `requestIdleCallback` unless the URL asks for work (`?run=1`, `?sample=`,
`?open=`), which still start immediately.

Two numbers stay where they are, and both are honest:

* **Performance 69.** That is the engine: Pyodide, the bundle and the runner are
  what the page is for, and deferring the load did not move the score in a
  Lighthouse run (69 before, 69 after), because the idle callback still fires
  inside the measured window. A page that runs Python in the browser is not a page
  that scores 100 for performance, and publishing 69 with that reason is better
  than loading a smaller lie.
* **Best practices 82, from one deprecation.** Chrome warns that
  `SharedArrayBuffer` will require cross-origin isolation; the warning comes from
  `pyodide.asm.js` on the jsDelivr CDN, not from this page's code. Fixing it means
  sending `Cross-Origin-Opener-Policy` and `Cross-Origin-Embedder-Policy` headers,
  which GitHub Pages does not let this repository set.

## What these numbers do not claim

* A single cold run. Re-running moves each score by a point or two; treat a
  one-point difference as noise, not a change.
* Mobile emulation is the default here and is what the table's first column
  reports; the desktop preset is faster and is reported separately.
* Lighthouse measures the page, not the tool. A 100 here says the page loads fast
  and is marked up correctly. It says nothing about whether the analyser behind it
  is right, which is what the measured tables on the page are for.
* No guard runs this. It needs a browser and a network, so it is a dated manual
  measurement and the date above is the only thing that keeps it honest.
