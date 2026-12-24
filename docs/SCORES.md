# Lighthouse scores

Measured on the live page with Lighthouse 12 (mobile emulation, Moto G, 4x CPU throttle, simulated slow 4G), headless Chrome, cold load. One run per page; the numbers are a single sample, not an average.

Page: https://samrudh2006.github.io/LogHawk/

| run | performance | accessibility | best practices | SEO | CLS |
|---|---|---|---|---|---|
| before the July fixes | 100 | 97 | 96 | 100 | not recorded |
| current | 100 | 100 | 100 | 100 | 0 |

Largest Contentful Paint 1.06s, Total Blocking Time 0ms, Cumulative Layout Shift 0.000.

## What these numbers do not claim

- A single cold run. Re-running moves each score by a point or two; treat a one-point difference as noise, not a change.
- Mobile emulation only. Desktop scores are higher and are not shown here.
- Lighthouse measures the page, not the tool. A 100 here says the page loads fast and is marked up correctly. It says nothing about whether the analyser behind it is right, which is what the measured tables on the page are for.
