# Console bundle budget decisions

## Current decision — 2026-12-28

The pages for inspected sites, keys in an appliance's HSM, sign-in checks and the
fuller System health brought about 700 texts and four pages:

| Measure                                        | Before    | Reached   | Ceiling                     |
| ---------------------------------------------- | --------- | --------- | --------------------------- |
| Complete startup import graph                  | 382,975   | 403,099   | **420 kB** (was 402 kB)     |
| AdminAccess, the one page with its own ceiling | 49,175    | 52,488    | **56 kB** (was 51.6 kB)     |
| All shipped JavaScript                         | 1,373,579 | 1,470,000 | **1,500 kB** (was 1,443 kB) |

The next step is not a higher ceiling: the message catalog, most of the startup
graph, has to load by page.

## 2026-12-27

Continuous integration now runs `npm run size` in the console job, and the
ceilings are what the console reached plus 5 percent, in decimal Brotli bytes:

| Measure                                        | Before    | Reached   | Ceiling                     |
| ---------------------------------------------- | --------- | --------- | --------------------------- |
| Complete startup import graph                  | 391,752   | 382,975   | **402 kB** (was 350 kB)     |
| AdminAccess, the one page with its own ceiling | 49,647    | 49,175    | **51.6 kB**                 |
| All shipped JavaScript                         | 1,363,184 | 1,373,579 | **1,443 kB** (was 1,200 kB) |

Every other page keeps the **44 kB** ceiling; the next largest is Certificates at
40,122. The paid screens' sentences now load with the first paid screen instead of
at startup. Most of the startup graph is the Core's message catalog (about 1 MB
before compression), which every page shares; splitting it by page is the next
saving to look for.

## Decision — 2026-11-15 (BUDGET-O1)

The largest-page ceiling now measures every page, and two ceilings rose under
the owner's rule that no size rule fails a change (bundle caps are raise and
tell). Measured on the console built from main at 1018 (`ecbe9b948`), in
decimal Brotli bytes:

- The 30 kB "largest page chunk" check measured one page's chunk by name,
  `Secrets-*.js` (28,787 bytes), while three larger pages went unmeasured:
  Discovery 39,665, AdminAccess 39,076 and CAHierarchy 37,950 (then Posture
  28,872, Secrets 28,787, Protocols 28,731). `scripts/check-entry-size.mjs`
  now measures each page's own chunk (the chunk named after a module in
  `src/pages`; 38 pages) and holds the largest to the `page-budget` limit in
  `package.json`: **44 kB**, 4.3 kB above Discovery.
- All shipped JavaScript measured 1,056,757 bytes, so `npm run size` already
  failed against its 1,000 kB ceiling. That measure counts pages a browser
  fetches only when an operator opens them; the ceiling is now **1,200 kB**.
- The complete startup import graph measured 327,596 bytes and keeps its
  **350 kB** ceiling.

Bringing Discovery, AdminAccess and CAHierarchy back under 30 kB means
splitting each into lazily loaded sub-chunks; that is the owner's call.

## Decision — 2026-10-25

The owner raised the complete startup import graph ceiling from **245 kB to
350 kB** so the console can move to React 19. React 19's runtime adds about
19 kB to what a browser loads before the first page: on the same console source
the startup graph measured 244,223 Brotli bytes with React 18.3.1 and 263,564
with React 19.3.1 (+19,341 bytes), nearly all of it in the entry chunk (66.11 kB
to 84.98 kB). The largest page chunk and all-JavaScript ceilings are unchanged at
**30 kB** and **1,000 kB**; React 19 measured 29.91 kB and 808.82 kB against them.

The 245 kB figure this replaces was never recorded here. On 2026-10-24 the SSH
access page's revocation-list panel put the startup graph 213 bytes over the
240 kB ceiling, and that change raised the limit to 245 kB in `package.json`
without updating this document.

## CA import replay — 2026-10-18

The authenticated navigation shell now loads after the browser resolves a
session. Login remains in the entry bundle, and authenticated routes still load
the full shell before showing a page. The complete startup graph measures
232,237 Brotli bytes on this candidate, under the unchanged 240 kB limit;
the largest page and all-JavaScript limits remain 30 kB and 1,000 kB.
The route and CA hierarchy tests verify that the deferred shell and import
controls still render.

## Decision — 2026-10-08

The owner raised the all-JavaScript ceiling from **700 kB to 1,000 kB**. That
measure includes JavaScript for pages the browser fetches only when an operator
opens them, so its former limit was driving removal of useful console content
without improving the initial load. Keep those operator capabilities; when a
page previously cut solely for aggregate size is next changed, restore its useful
content and verify the behavior. The complete startup import graph remains capped
at **240 kB**, and the largest page chunk remains capped at **30 kB**. Those two
limits still protect the bytes a user loads up front and the cost of opening any
single page. `npm run size` enforces all three limits in decimal Brotli bytes.

## Earlier decision — 2026-09-16

The owner set the all-JavaScript ceiling to **700 kB** and the complete startup
import graph ceiling to **240 kB**, replacing the early estimates of 645 kB and
185 kB. Units are decimal bytes compressed with Brotli quality 11.

The product has outgrown those early estimates. The frozen QA candidate measured
678.21 kB for all shipped JavaScript and 229,199 bytes for startup. The subsequent
installed sign-in recovery candidate measured 678.06 kB and 229,220 bytes; its index
chunk alone was only 74,507 bytes. Reporting that index chunk as the startup cost
would omit most of the code the browser actually loads.

The startup checker follows
all static imports, re-exports and HTML modulepreloads, counts shared modules once,
and includes the HTML carrying inline startup code. Dynamic route imports remain
lazy and are excluded from startup, but their JavaScript still counts toward the
all-JavaScript ceiling. Missing or unsupported dependencies fail the check. The
separate largest-page ceiling was set at 30 kB and remains in force.

The 2026-09-16 decision provided room for that product candidate; it did not
reduce loading cost or close QA finding F017. Route lazy-loading remains required.
Preserve these historical measurements and failures when comparing later builds.
