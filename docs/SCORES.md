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
