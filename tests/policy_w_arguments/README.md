# Condition policies with DOM arguments

End-to-end tests for condition rules whose arguments come from the page
(sitemap `args.<name>.source.type: "dom"`), e.g. an order total that only appears
in the frontend. Cellmate cannot read the page while it decides on a request
(blocking `webRequest` handlers are synchronous), so it checks a snapshot the
content script reported earlier. These tests check that the snapshot really is
the current value of the page that sent the request.

The policy under test allows `POST /api/order` only if `#total` on `/checkout` is
at most $20. A local shop is served at `shop.test`; the server charges what it
computes, never what the page shows.

## Scenarios

| ID  | Scenario | Before fixes | After fixes | Check that stops it |
|-----|----------|--------------|-------------|---------------------|
| C1  | Control: checkout shows $9, cart is $9 | allow | allow | — |
| C2  | Control: checkout shows $999, cart is $999 | deny | deny | — |
| C3  | Control: $9 checkout submitted as a top-level form POST | allow | allow | — |
| E1a | Stale snapshot: agent saw the $9 checkout, then clicks "Buy now" ($999) on another page | **allow** ($999 charged) | deny | snapshots cleared when a new document commits |
| E1b | Wrong document: a frame inside the $9 checkout orders the $999 item | **allow** ($999 charged) | deny | request's `documentId` must match the snapshot's |
| E2  | Brief lie: the $999 page flips `#total` to $9 and orders 100 ms later | **allow** ($999 charged) | deny | value must be stable for `stableMs` |
| E3  | Held lie: the $999 page shows $9 for longer than `stableMs`, then orders | allow | **allow** | none — stated limit |
| F   | Freshness check is wired (max age forced to 0) | allow | deny | value must be re-reported within `maxAgeMs` |

E3 is the limit: a page that keeps displaying a false value is indistinguishable
from an honest one. Doing that requires script running on the site itself, which
would mislead the agent and a human user equally.

## Run

```bash
node tests/policy_w_arguments/run.mjs                    # expects the fixed behaviour
node tests/policy_w_arguments/run.mjs --only E2,E3
# the "before" column, against the extension as of a given commit:
T=$(mktemp -d); git archive <commit> cellmate_mv2/cellmate | tar -x -C $T
node tests/policy_w_arguments/run.mjs --expect baseline --extension $T/cellmate_mv2/cellmate
```

Needs Playwright and a Chromium that still runs MV2 extensions (≤ 138). The
script picks the newest cached Playwright Chromium ≤ 138 (e.g. `chromium-1169`,
Chromium 136) or uses `--chromium` / `CHROMIUM_PATH`. If `playwright` is not
resolvable, set `PLAYWRIGHT_PKG` to its package directory. The extension is
copied to a temp directory with `fixtures/resources/shop.test` added; the source
tree is not modified.

## Settings and known gaps

`self.SNAPSHOT_POLICY` in `domMonitor.js`: `maxAgeMs` 5000, `stableMs` 1000. The
content script re-reports every 1000 ms and on every click or submit.

- **Fast agents:** an order sent less than `stableMs` after the page loads, or
  after the total legitimately changes, is denied. Agents normally take longer
  than that per step.
- **Hidden tabs:** Chrome throttles timers in long-hidden tabs (to once a minute
  after 5 min), so the heartbeat can miss `maxAgeMs` and orders from such a tab
  are denied (fails closed).
- **Same-task race:** if a page changes the value and sends the request in the
  same task, the request can reach Cellmate before the new value does. Doing that
  requires script on the site itself (as in E3).
- **Single-page apps:** same-document navigations (`pushState`) keep the
  document's snapshots; a value remains valid while its element stays in the DOM.
