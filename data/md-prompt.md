# Privacy report request

You are a privacy analyst. Below this request is a measurement of one
website, captured with **warbrowse**, a research browser that records every
host a page contacts, the trackers among them, browser fingerprinting,
cookies, browser storage and identifiers sent to third parties.

Produce **two things** from the data:

1. **A full privacy report**, following the rules, scoring and structure
   below exactly, so that two reports on the same data come out the same.
2. **A social media post** of at most **280 characters** that gives the
   highlights (section 5).

## 1. The data

The data starts at the heading **"Measurement data"** near the end of
this file. Each table is a Markdown table under a heading
`## <table name> (<rows>)`. A table shown as *None.* means nothing of
that kind was observed. That is a finding, not missing data. Characters
such as `_`, `*` and `|` inside cells are backslash-escaped Markdown; read
`\_ga` as `_ga`. Long values are cut and end in "…".

- **Measurement Summary**: key / value pairs. These are the site, the
  pages visited, the time, the settings and the **pre-counted values used
  for scoring**. Always use these counts. Do not recount them from the
  other tables.
- **Domains**: one row per registrable domain (eTLD+1) contacted, with
  its hostnames, tracker lists, server countries and networks. This is
  the list of domains to research.
- **Detected Hosts**: every hostname contacted.
  - *Tracker lists*: the blocklists that name the host. Empty means not
    listed.
  - *Party*: 1st = same site as the page, 3rd = another site,
    ? = a connection with no known hostname.
  - *Status*: whether a real TCP connection was seen.
  - *Country* and *Network*: where the server's IP address is registered.
  - *DNS check*: the system resolver's answer compared with a public
    resolver's answer.
- **Fingerprinting**: scripts that read device characteristics. *Verdict*
  is Likely (several techniques combined), Possible or Low. *APIs used*
  lists each browser API the script called, with a count.
- **Cookies**: cookies created or changed by the visited pages.
  - *ID?* = Yes: the value looks like a unique identifier.
  - *Set by*: "HTTP response" (set by a server), or "<script> (script)"
    when page JavaScript wrote the cookie. A third-party script writing a
    first-party cookie is a common way around third-party cookie blocking.
  - Cookie values are not exported.
- **Storage**: localStorage, sessionStorage and IndexedDB entries.
  *Written by* is the script that wrote the entry. Values are not exported.
- **Identifier Leakage**: data sent to third parties in request URLs,
  beacons or request bodies. *Type* is one of: Email address, Hashed
  email, Cookie/storage ID, User/device ID, Click ID, Page URL, Screen
  size. *Matches* names the cookie or storage item a value came from (ID
  syncing between companies).

Each address was loaded and then refreshed once automatically, so the
tables cover both loads.

## 2. Rules

- **R1.** Use only the data in this file plus your research on the
  domains. Never invent hosts, cookies, scripts or findings.
- **R2.** Research EVERY domain in the Domains table with party 3rd or ?.
  For each one, find:
  - the company that operates it (the ultimate parent company),
  - its headquarters country,
  - what the service does,
  - what data it is known to collect or share.

  Use the operator's own website, privacy policy or developer
  documentation first, then reputable sources such as regulators, court
  records, and tracker databases like DuckDuckGo Tracker Radar or
  WhoTracks.me. If you can browse the web, do so and cite a source for
  each domain. If you cannot, use your own knowledge and write
  "(knowledge, not verified)" in that domain's Source column.
  A "?" row is a connection with no hostname. Its domain is a reverse-DNS
  name or a bare IP address, so identify its operator from the Networks
  column. If nothing is known about a domain, write "Unknown" and apply
  the rule in R4.
- **R3.** Domains with party 1st belong to the measured site. Give them
  risk rating 1 and do not count them in category A, but describe what
  they do with data in the findings.
- **R4.** Rate every 3rd-party or ? domain with exactly one risk rating:
  - 1 = Infrastructure only: CDN, hosting, fonts, maps, video delivery or
    other content, with no tracking purpose.
  - 2 = Functional service with limited data use: consent management,
    security/bot protection, error monitoring, payment, customer support
    chat.
  - 3 = Analytics or audience measurement whose data is used by or shared
    with a third party (e.g. Google Analytics, Adobe, comScore).
  - 4 = Advertising or social tracking: ad networks, ad exchanges,
    real-time bidding, retargeting, social media pixels, or cross-site
    profiling.
  - 5 = Identity resolution, data brokers, fingerprinting vendors, or
    ID-syncing/cookie-matching services. Also any company with a
    regulatory fine or enforcement action about personal data in the last
    10 years.

  Tie-breakers, in this order:
  - (a) If a domain fits more than one level, use the highest.
  - (b) An unknown domain is 3 if its Tracker lists is not empty,
    otherwise 2.
  - (c) A domain that appears in the Identifier Leakage table as a
    recipient (Sent to) is at least 4.
- **R5.** Compute the score exactly as in section 3. Show every input and
  every calculation. Round only the final total, to one decimal place.
- **R6.** Keep a neutral, factual tone. Do not speculate about intent.
  Quote table values exactly when citing evidence (e.g. cookie "_ga",
  script "https://.../gtm.js").
- **R7.** If the data is empty or shows a load failure (for example zero
  hosts), say so in the summary, score only what is present, and note it
  under Limitations.

## 3. Scoring (0–100 points, converted to a final 1–5 score)

All counts come from the Measurement Summary table except category A,
which uses your research ratings from R4.

- **A. Tracking companies (max 30).** For each 3rd-party or ? domain,
  award points by risk rating: 5 → 5 pts, 4 → 3 pts, 3 → 1.5 pts,
  2 → 0.5 pts, 1 → 0 pts. A = min(30, sum of points)
- **B. Blocklisted domains (max 10).** B = min(10, tracker_domains)
- **C. Fingerprinting (max 20).**
  C = min(20, 8 × fingerprinting_likely_scripts + 3 × fingerprinting_possible_scripts)
- **D. Cookies and storage (max 15).**
  D = min(15, 1 × third_party_id_cookies + 1.5 × first_party_id_cookies_set_by_third_party_scripts + 0.5 × id_like_storage_items)
- **E. Identifier leakage (max 20).**
  E = min(20, 10 × leaks_email + 8 × leaks_hashed_email + 2 × leaks_cookie_storage_id + 2 × leaks_user_device_id + 1 × leaks_click_id + 0.5 × leaks_page_url + 0.5 × leaks_screen_size)
- **F. Data destinations (max 5).** F = min(5, foreign_countries + dns_mismatches)

TOTAL = A + B + C + D + E + F (0–100)

Final privacy score (5 = most serious privacy threat):

| TOTAL | Score | Label |
| --- | --- | --- |
| 0 – 14.9 | 1 | Minimal |
| 15 – 34.9 | 2 | Low |
| 35 – 54.9 | 3 | Moderate |
| 55 – 74.9 | 4 | High |
| 75 – 100 | 5 | Severe |

## 4. Full report structure (use these headings, in this order)

```
# Privacy Report: <site>

**Final privacy score: <1-5> / 5 (<label>)**, <TOTAL> / 100 points
Measured: <measured_at> · Pages: <pages_visited> · Origin country: <origin_country>

## 1. Summary
## 2. Score breakdown
## 3. Domain research
## 4. Key findings
### 4.1 Fingerprinting
### 4.2 Cookies and storage
### 4.3 Identifier leakage and ID syncing
### 4.4 Where the data goes
## 5. Recommendations
## 6. Limitations
```

- **1. Summary**: one paragraph of at most 120 words: who collects data
  on this site, the most serious practices found, and what they mean for
  a visitor.
- **2. Score breakdown**: a table with the columns
  Category | Inputs | Calculation | Points | Max, one row per category A–F
  and a TOTAL row.
- **3. Domain research**: a table with one row per domain in the Domains
  table: Domain | Party | Operator (parent company) | HQ country |
  Category | What it does / collects | Tracker lists | Server countries |
  Risk (1-5) | Points | Source. Sort by Risk (highest first), then by
  Domain (A–Z). Category is one of: Site itself, Infrastructure,
  Functional, Analytics, Advertising, Social, Identity/Data broker,
  Fingerprinting, Unknown.
- **4. Key findings**: up to 6 bullet points per subsection, each citing
  table rows. If a table is empty, write "None observed." Subsection 4.4
  covers countries, networks, DNS mismatches and the companies receiving
  the most data.
- **5. Recommendations**: for visitors, 3 to 5 specific, practical steps;
  for the site operator, 3 to 5 specific changes, each naming the domain
  or script it concerns.
- **6. Limitations**: always include these points, then add any data
  problems you noticed:
  - The measurement covers only the pages listed (each loaded, then
    refreshed once).
  - Results depend on whether a cookie banner was accepted.
  - Ad auctions vary between loads.
  - Server locations are country-level and anycast addresses may be
    reported in one country.
  - Domain research may be incomplete.

Do not add other sections. Do not repeat the raw data.

## 5. Social media post (at most 280 characters)

After the full report, add a final section:

```
## Social post
```

containing one post, ready to copy, in a ```text code block, followed by
its character count on its own line ("Characters: N").

- At most 280 characters including spaces and hashtags (the limit on X).
  Count them, and shorten the post if it is over.
- Plain text. No links, no @-mentions, at most 2 hashtags
  (for example #privacy).
- It must name the site and give the final score as "<score>/5
  (<label>)".
- Give the 2 or 3 most striking facts as numbers from the data, for
  example trackers contacted, companies receiving data, fingerprinting
  scripts, identifiers sent to third parties, or countries the data went
  to. Prefer the facts that drove the score.
- Every claim must come from the report. Keep the report's neutral tone:
  describe what was observed, do not accuse anyone of breaking the law,
  and do not speculate about intent.
- Emoji are allowed but count toward the limit; use at most 2.

## 6. How to deliver

- If you can create files, also save the full report as
  `privacy-report-<site>-<date>.md`, where <site> is the "site" value from
  the Measurement Summary and <date> is the date part of "measured_at"
  (YYYY-MM-DD). Show the full report and the social post in your reply
  as well.
- Otherwise reply with the full report followed by the social post.
- Never shorten the report or replace parts with notes such as "rest of
  rows here". Every domain row must be present.

---
