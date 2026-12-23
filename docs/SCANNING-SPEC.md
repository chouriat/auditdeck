# AuditDeck: Built-in Scanning, First Version (Milestone 11)

> For Gemini, who builds it, and Claude, who reviews each PR. Written 2026-12-23 against `main` at `77bbcae`.
> This file extends `docs/SPEC.md` and `docs/PENTEST-SPEC.md`. PLAN "Ground rules" and "Definition of done" apply to every task here.

## 1. What we are building

A lead auditor presses "Start scan" on a signed penetration test. AuditDeck then:

1. checks that the site, the kind of scan, the date and the time are inside the signed terms (11.1, 11.2);
2. hands the job to a separate scan server, which runs a free scanner and can reach only the approved address (11.3);
3. turns the results into internal draft findings that a person confirms before they reach a report (11.4).

Scans arrive in this order: known vulnerabilities (11.3), website (11.5), open ports (11.6), website behind a login (11.7).

### The tools

| Scan                  | Tool                              | License    | Pinned version                               |
| --------------------- | --------------------------------- | ---------- | -------------------------------------------- |
| Known vulnerabilities | nuclei, with its public templates | MIT, MIT   | nuclei `v3.11.1`, nuclei-templates `v10.5.4` |
| Website               | OWASP ZAP                         | Apache 2.0 | `2.17.1`                                     |
| Open ports            | naabu                             | MIT        | `v2.8.0`                                     |

nmap and Burp Suite are not built in because of their licenses. Auditors can still run them and record results by hand.

### Already in the code: extend it, do not rebuild it

| Area            | Exists today                                                                                                | Missing                                                                 |
| --------------- | ----------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| Signed terms    | `RulesOfEngagementSchema`, `changedEngagementTerms`, `isRulesOfEngagementSigned`, `toRulesOfEngagementHtml` | A term that says which automated scans the client allows                |
| Scope and dates | `isHostInScope`, `evaluateScopeWindow`, `planPassiveCheckRun`                                               | Paths, ports and unreadable scope lines are ignored; no daily hours     |
| Address safety  | `classifyIpAddress`, `resolvePublicAddress`                                                                 | Enforcement around tools we did not write                               |
| Results         | `parseScannerOutput`, `planScannerImport`, `importScannerOutputForOrg` (drafts are `internalOnly`)          | Results that arrive from a scan; naabu; `cweId` and `affectedLocations` |
| Background work | The report PDF worker, which reads the database directly                                                    | A worker that must **not** reach the database                           |
| Screen          | `/audits/[id]/automation`                                                                                   | A scan panel                                                            |

## 2. Build order

| Task                             | Branch                      | Depends on | Migration |
| -------------------------------- | --------------------------- | ---------- | --------- |
| 11.1 Signed permission to scan   | `task/11.1-scan-permission` | none       | no        |
| 11.2 Scan jobs                   | `task/11.2-scan-jobs`       | 11.1       | yes       |
| 11.3 Scan server and nuclei      | `task/11.3-scan-server`     | 11.2       | no        |
| 11.4 Results and scan screen     | `task/11.4-scan-results`    | 11.3       | no        |
| 11.5 Website scan with ZAP       | `task/11.5-zap-scan`        | 11.4       | no        |
| 11.6 Port scan                   | `task/11.6-port-scan`       | 11.4       | no        |
| 11.7 Website scan behind a login | `task/11.7-signed-in-scan`  | 11.5       | yes       |

Build **one at a time, each branch cut from `main` after the previous PR has merged**. Scanning stays off in production until 11.4 has merged and section 5 is done.

### Safety rules for every task

These win over anything else in this file. A PR that breaks one is not merged.

1. **Fail closed.** If a check cannot be evaluated, the scan does not start, or it stops.
2. **Check twice.** The web app decides whether a scan may run. The scan server repeats the scope and time check with the same `packages/core` function before it sends anything.
3. **The network enforces the scope, not the tool's settings.** See "Isolation" in 11.3.
4. **The scan server holds no customer data and no keys to it.** No `DATABASE_URL`, `S3_*` or `BETTER_AUTH_SECRET`. It calls AuditDeck; AuditDeck never calls it.
5. **Everything a scanner returns is hostile input.** The scanned site controls it. Limit its size, validate it, never render it as HTML, never put it in a shell command.
6. **No shell strings.** Start tools with an argument array. Never let a person type tool flags or upload templates.
7. **No data to third parties.** No out-of-band callback servers, no vendor cloud upload, no telemetry, no update check at run time.
8. **Tests never scan the internet.** They use containers on a private test network. The switch that lets a test use private addresses is a constructor argument, never an environment variable.

### Other rules

- The rules in `docs/PENTEST-SPEC.md` section 2 apply here too: profile-driven behaviour, `handler()`, `route-manifest.ts`, 200/401/403/404/422 tests, OpenAPI regeneration, additive migrations, plain wording on screen, Axe checks, screenshots, `PROGRESS.md` and `DECISIONS.md`.
- Every new environment variable goes in `env.ts`, `.env.example`, `turbo.json`, both compose files and `docs/DEPLOYMENT.md`. All are optional. With none set, AuditDeck behaves exactly as it does today.

---

## Task 11.1: Signed permission to scan (FR-120)

**Goal.** The client's signature covers automated scanning explicitly: which kinds, how fast and at what hours. `allowedTechniques` and `testingWindows` are free text, so code cannot check them.

### Rules (`packages/core`)

Add an optional `automatedScanning` object to `RulesOfEngagementBaseSchema`:

| Field                  | Type                                                                                                 | Notes                                                                       |
| ---------------------- | ---------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| `kinds`                | 1 or more of `KNOWN_VULNERABILITIES`, `WEBSITE_PASSIVE`, `WEBSITE_ACTIVE`, `OPEN_PORTS`, `SIGNED_IN` | `SIGNED_IN` needs a `WEBSITE_*` kind as well                                |
| `maxRequestsPerSecond` | integer, 1 to 50, default 10                                                                         | The total for one scan                                                      |
| `hours`                | optional `{ timeZone, days, from, to }`                                                              | IANA zone, days `MON` to `SUN`, `HH:mm`. `to` before `from` means overnight |

- Missing `automatedScanning` means **no automated scanning**. Existing signed audits therefore stay signed and cannot scan.
- It is a **material term**. Add it to `MATERIAL_ENGAGEMENT_TERMS` and `changedEngagementTerms`; compare `kinds` and `days` ignoring order and duplicates, and treat missing and `null` as equal. The rules of Task 10.2 then clear the signature or refuse the change.
- `evaluateScanHours(hours, now)` returns whether scanning is open and when it closes. An overnight window belongs to the day it starts. Use `Intl.DateTimeFormat`, with no new dependency. Test both daylight-saving changes.
- `buildFollowUpWizardPrefill` keeps `automatedScanning`. The signature is already dropped.

### Document and UI

- `toRulesOfEngagementHtml` and the report's `engagement_overview` get an "Automated scanning" block: the kinds in plain words, the speed limit, the hours and the time zone. Without the field, the document says "Automated scanning is not permitted."
- Client wording for each kind says what happens to the site. `WEBSITE_ACTIVE`: "Sends attack-like requests and submits forms. This can create test records, send emails and slow the site down."
- `RulesOfEngagementWorkspacePanel` and the wizard get an "Automated scanning" group, off by default.
- When `SCAN_SOURCE_IP` is set, turning the group on offers to add that address to `sourceIps`, so the client can allow or recognise it.
- Offer only kinds that are already built. Export `AVAILABLE_SCAN_KINDS` from core. It starts empty, the group is hidden while it is empty, and each later task adds its own kinds.

**Verify**

- Unit: schema limits; each sub-field counted as a changed term; order and duplicates ignored; hours inside, outside, overnight, and across both clock changes.
- Integration: adding `automatedScanning` to a signed draft clears the signature; on an audit in progress it is a 409 without a new document.
- Reports: golden files do not change for audits without the field, except the one line in `engagement_overview`. An old stored snapshot still renders.

---

## Task 11.2: Scan jobs (FR-121)

**Goal.** Start, watch, stop and log a scan, tested with a fake worker. This task sends no traffic to any target.

### Who may scan

AuditDeck has open sign-up, and an uploaded "signed document" is not checked by anyone. Without a second gate, a stranger could sign up and use the scan server against any site. So:

- `SCAN_ORG_IDS` lists the organizations that may scan, set by the operator on the server. It is empty by default. Nothing in the app can change it.
- New permissions: `scan.start` uses `LEAD_ONLY_ROW`; `scan.view` and `scan.stop` use `ASSIGNED_AUDITOR_ROW`. Any assigned auditor can stop a scan.

### Decision function (`packages/core/src/scan.ts`)

`planScan(input, now)` is pure and is used by the web app **and** the scan server. It returns either the hosts, ports, speed and deadline, or the first blocker with a plain message. Checks, in order:

1. Scanning is configured and the organization is in `SCAN_ORG_IDS` (web app only).
2. The resolved profile has the `rules_of_engagement_signed` gate, and the terms are signed.
3. The audit is `IN_PROGRESS`. `isAuditChecklistEditable` is too wide here: it also accepts `DRAFT` and `IN_REVIEW`.
4. `automatedScanning.kinds` contains every kind the run needs.
5. `scope.windowStart` and `scope.windowEnd` are both set and open, and the hours are open. For scans, a missing date is a blocker.
6. `SCAN_SOURCE_IP` is in the signed `sourceIps`.
7. The target belongs to the audit, is a `WEBSITE` or `WEB_API`, and its host is in scope under the rules below.

`deadline` is the earliest of: 4 hours after the start, the end of `windowEnd`, and the end of today's hours.

### Reading the scope strictly

`isHostInScope` is right for passive checks but too loose for a scan. Keep it, and add `resolveScanScope(scope, targetUrls)`:

| Scope line                                            | Meaning for a scan                                                                                                                        |
| ----------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| In scope: `app.example.com`, `*.example.com`          | That host, ports 80 and 443, plus a port in the target's own URL                                                                          |
| In scope: with a port, `app.example.com:8443`         | That host and **only** that port                                                                                                          |
| In scope: with a path, `example.com/shop`             | **Not scannable.** "The scope covers only part of example.com. Scans cannot be limited to a path, so test it by hand or widen the scope." |
| Out of scope: a host, with or without a port or path  | The whole host is refused, as today                                                                                                       |
| Any line that is not a host, such as "payment system" | Shown to the person, who must confirm that the scan does not touch it                                                                     |

### Data (additive migration)

`ScanRun`: `id`, `orgId`, `auditId`, `targetId`, `kind`, `status`, `endReason?`, `startedById`, `stopRequestedById?`, `plan Json` (hosts, ports, speed, deadline, and the terms the person confirmed), `resolvedAddresses Json?`, `toolVersions Json?`, `requestCount?`, `partial`, `evidenceId?`, `resultCounts Json?`, `leaseHash?`, `heartbeatAt?`, `queuedAt`, `startedAt?`, `endedAt?`.

- Status: `QUEUED`, `RUNNING`, `COMPLETED`, `STOPPED`, `FAILED`.
- `endReason` codes, each with a plain message in core: `finished`, `time_limit`, `window_closed`, `stopped_by_person`, `terms_changed`, `target_unhealthy`, `address_refused`, `worker_lost`, `not_started_in_time`, `result_too_large`, `scanner_error`.
- Relations: `Cascade` on `orgId` and `auditId`, `Restrict` on `targetId`, `SetNull` on people and evidence.
- One `QUEUED` or `RUNNING` run per target host across **all** organizations, and at most 5 queued runs per organization. Check both in the transaction that creates the run, under an advisory lock. The refusal says only "Another scan is already queued or running for this site." It never names the other organization.

### Routes for people

| Route                           | Permission   | Notes                                                                           |
| ------------------------------- | ------------ | ------------------------------------------------------------------------------- |
| `GET /api/v1/audits/:id/scans`  | `scan.view`  | Runs, newest first, plus what can be started now and why not                    |
| `POST /api/v1/audits/:id/scans` | `scan.start` | `{ targetId, kind, confirmedTerms: true }`. 409 with the blocker message        |
| `POST /api/v1/scans/:id/stop`   | `scan.stop`  | Works at any time. Stopping a run that has already ended returns 200, no change |

### Routes for the scan server

Under `/api/v1/scan-worker/`, with `auth: 'none'` and a manifest entry of kind `public` with the reason. Each checks `Authorization: Bearer` against `SCAN_WORKER_TOKEN` (32 random bytes or more) by comparing SHA-256 digests with `timingSafeEqual`. Without the variable they return 404. They do not appear in the public OpenAPI file.

| Route                      | What it does                                                                                                                                                                  |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `POST /claim`              | Gives the oldest queued run, if none is running, and marks it `RUNNING`. Use `FOR UPDATE SKIP LOCKED`. Returns the plan, the scope, the scanning terms and a one-time `lease` |
| `POST /runs/:id/heartbeat` | Every 10 s, with the lease. Repeats `planScan` against the **live** audit and answers `continue`, or `stop` with a reason                                                     |
| `POST /runs/:id/result`    | Once, with the lease. Status, reason, versions, addresses and the scanner output                                                                                              |

- Only the hash of the lease is stored. A wrong or old lease is a 404, so a worker that came back late cannot write to a run.
- The cross-organization lookup in `claim` goes in `packages/db/src/system-jobs.ts` and returns ids only. Everything after it uses the org-scoped repositories.
- A run with no heartbeat for 90 s becomes `FAILED` / `worker_lost`. A run queued for more than 1 hour becomes `FAILED` / `not_started_in_time`. Settle both inside `claim` and `GET scans`; no timer is needed.
- `claim` never sends client names, contacts, findings or evidence.

**The log.** Write `scan.queued`, `scan.started`, `scan.stop_requested` and `scan.ended` to `ActivityLog`, with the person, target, kind, hosts, speed and end reason. `ScanRun` rows are never edited after they end and have no delete route.

**Verify**

- Unit: one test per blocker, and one for each row of the scope table; the deadline picks the earliest of the three.
- Integration: the full life of a run with a fake worker; two `claim` calls at the same moment give the run to one caller; the wrong token, wrong lease and reused lease are refused; editing the scope, replacing the terms, or moving the audit to review makes the next heartbeat answer `stop`.
- Security: an organization outside `SCAN_ORG_IDS` gets 409 even with signed terms; another organization's run is a 404; a responder and a viewer cannot see runs; no worker answer contains a contact name or email.

---

## Task 11.3: Scan server and nuclei (FR-122)

**Goal.** A small program on its own server that claims a job, runs nuclei against one approved address, and reports back.

### Program (`apps/scan-worker`)

- Plain Node 22 TypeScript in the workspace. It imports `@auditdeck/core` and nothing else from the repo. Add an ESLint rule and a layering test that forbid `@auditdeck/db`, `@prisma/*` and `apps/web`.
- Settings: `AUDITDECK_URL` (HTTPS only), `SCAN_WORKER_TOKEN`, `SCAN_SOURCE_IP`. One scan at a time.
- Loop: claim every 15 s; check the plan again; resolve; open the gate; run the tool; send heartbeats; upload; clean up. On start-up, remove containers left by a crash, found by their label.
- Write nothing to disk except the run's temporary folder, and delete it after the upload, whether or not the upload worked. Logs hold run ids and counts, never URLs with query strings or scanner output.

### Isolation

Each run gets two containers:

1. **Gate.** A small image we build with `nftables`. It has `NET_ADMIN` and nothing else. Its `/etc/hosts` lists the approved hosts with their checked addresses, and its DNS server is `127.0.0.1`. Its outgoing rule is **drop everything**, except TCP to the approved addresses on the approved ports.
2. **Tool.** Joins the gate's network with `--network container:<gate>`, so it gets the same hosts file and firewall and cannot change either. Run it with `--cap-drop ALL`, `no-new-privileges`, a non-root user, a read-only file system with a `tmpfs` home, and memory, CPU and process limits.

The firewall must be loaded, and read back, before the tool container is created.

This was tried on 2026-12-23 with the pinned versions and two local test sites. nuclei, ZAP and naabu all worked inside the gate. No request reached the second site, by name or by address, even though the scanned page linked to it. What that run showed:

- Docker's built-in resolver (`127.0.0.11`) still answers on loopback, where the firewall allows traffic. Pointing the gate's DNS at `127.0.0.1` leaves it nowhere to forward a question. Test this: a host name outside the hosts file must not resolve, and no DNS query may leave the server.
- naabu **ignores the hosts file** and asks public DNS servers. The gate blocks that and naabu then finds no target. Give naabu the address and map the results back to the host name.
- nuclei with `-rl 10` sent 11 to 13 requests per second. With `-rl 7` it held 7 after the first second. ZAP's own limit held exactly.
- `docker kill` ended nuclei in a quarter of a second.

### Addresses

- Resolve every host once, IPv4 only. If **any** answer fails `classifyIpAddress`, refuse the whole run with `address_refused`. A host with only IPv6 is refused, with a message.
- Move the address check out of `apps/web/src/server/passive-checks/network.ts` only if both programs can share it without `core` importing Node modules. Otherwise copy the few lines and test them the same way.
- The addresses stay fixed for the whole run and are stored on it.

### nuclei

Bake the pinned templates into our own image and check their SHA-256 when it is built. Arguments:

- `-t` for the `http` and `ssl` folders only, and `-pt http,ssl`;
- `-etags dos,fuzz,bruteforce,brute-force,intrusive,default-login,oast,local,txt-service`. The first seven never belong in an automatic run. The last two come from `.nuclei-ignore` in the templates repo. nuclei did not find that file in our container, so pass its tags and its file list ourselves;
- `-ni` (no callback server), `-duc` (no update check), `-dr` (no redirects), `-or` (leave out requests and responses);
- `-rl` set to 70% of the signed limit, rounded down and at least 1, with `-c 5`;
- `-H "X-AuditDeck-Scan: <run id>"`, so the client can find our traffic in their logs;
- `-jsonl -o`. Never `-code`, `-headless`, `-file` or `-dashboard`.

With these settings about 10,800 templates load. Remove `curl-command` from each result line before uploading: it repeats request headers.

### Stopping

| Trigger                                          | Result                          | Results so far    |
| ------------------------------------------------ | ------------------------------- | ----------------- |
| A person presses stop                            | `STOPPED` / `stopped_by_person` | Discarded         |
| The terms, scope or audit status changed         | `STOPPED` / `terms_changed`     | Discarded         |
| The deadline is reached                          | `COMPLETED`, `partial: true`    | Kept and labelled |
| No good heartbeat for 60 s                       | The worker stops itself         | Discarded         |
| The site fails 3 checks in a row, one every 30 s | `STOPPED` / `target_unhealthy`  | Kept and labelled |

- From pressing stop to the last request: **15 seconds at most**.
- The site check is one GET to the pinned address. A connection error, a timeout or a 5xx is a failure. If the site already fails before the scan, do not start.
- The worker gives up at 60 s and the web app at 90 s. That order means a new scan can never overlap an old one.

### Server (`deploy/scan-server/`)

A compose file, an install guide and an example settings file, separate from the app's compose files. The worker needs the Docker socket, which is the same as root on that machine. That is acceptable only because the server does nothing else. The guide says so, and requires: no other services, no incoming ports except SSH with keys, automatic security updates, and one fixed public IPv4 address.

Add a CI job that builds the images and runs the isolation test below.

**Verify**

- Unit: exact argument arrays, including the 70% rule; a host name such as `-u` or `a;b` is refused.
- Isolation, in Docker, with two local test sites where one is out of scope: the page links and redirects to the second site by name and by address, and that site logs **zero** requests. DNS, ICMP, another port, the cloud metadata address and the host's own address are all unreachable from the tool container. The same test with the gate rules removed must fail, which proves the test works.
- Speed: over any 10 seconds, the test site logs no more than the signed limit.
- Stop: from the stop request to the last request in the site's log is under 15 s; cutting the worker off from AuditDeck stops the scan within 75 s; killing the worker and starting it again leaves no container behind.

---

## Task 11.4: Results and scan screen (FR-123)

**Goal.** Results become draft findings, and an auditor can run a scan without help.

### Results

- Split `importScannerOutputForOrg` so that the file import and `POST result` share one function that creates the drafts. Do not copy it. The person who started the scan is recorded as the author; the activity entry says `source: 'scan'` with the run id.
- Every draft stays `internalOnly: true`, not verified and not shared. **Nothing from a scan can appear in a report until a person has opened the finding and made it visible.** High and Critical findings still need manual verification before publishing.
- The existing limits stay: 5,000,000 characters, 300 findings, informational results left out. Check the size before parsing the body. Over the limit is `FAILED` / `result_too_large`, with a message that suggests scanning one target at a time.
- For all scanners and for file imports too, fill `cweId` with the first valid CWE and `affectedLocations` with up to 50 of the places seen. Do not copy scanner output into `proofRequest` or `proofResponse`.
- The raw output is stored as internal evidence, linked from the run, **also when it creates no findings**. A clean result is still proof that the scan ran.
- Validate and store in one transaction that locks the run, so sending a result twice creates nothing twice.
- Add the tool and version to the audit's `toolsUsed`, once.
- The same rule found twice is skipped, as today. Say so on screen: "12 found, 9 new, 3 already recorded."

### Screen (Automation page, above the scanner import)

- **Not available:** one sentence with the reason and a link to where it is fixed. If scanning is not configured for the organization, hide the panel.
- **Start:** choose the target and the kind of scan. Then a confirmation shows the signed document, the hosts and ports, the speed, the latest end time, and in full the free-text terms that code cannot check: forbidden techniques, testing windows, stop conditions, third-party permission and unreadable scope lines. The person ticks "I have read these terms and they allow this scan" and presses "Start scan".
- **Running:** status, elapsed time, latest end time, requests sent, and a "Stop scan" button that is always visible and needs no confirmation. Refresh every 5 s while a run is active.
- **Finished:** the plain end reason, the counts, a link to the new findings filtered to this run's scanner, and the raw file.
- **History:** every run with the person, times, kind, target and result.
- Announce status changes to screen readers. The stop button must work at 390 px wide.

Add `KNOWN_VULNERABILITIES` to `AVAILABLE_SCAN_KINDS`.

**Verify**

- Integration: a stored nuclei file sent as a result gives the same drafts as the file import; sent twice, it creates nothing new; an empty result completes with evidence and no findings; over 5 MB fails cleanly; a result for an audit that has left `IN_PROGRESS` creates no findings.
- Security: titles and URLs containing `<script>` render inert; a new draft appears in no report, share link or responder page.
- E2E with the fake worker: start, watch, stop; and start, finish, open a finding, verify it, make it visible, see it in the report preview.
- Attach screenshots of all five states, plus the running state on a phone.

---

## Task 11.5: Website scan with ZAP (FR-124)

**Goal.** Crawl and test the website itself.

| Kind              | What ZAP does                                                          |
| ----------------- | ---------------------------------------------------------------------- |
| `WEBSITE_PASSIVE` | Spider with `postForm: false`, then passive checks. No attack requests |
| `WEBSITE_ACTIVE`  | The same, then the spider with forms, then the active scanner          |

- Generate an Automation Framework plan with a YAML library, never by joining strings. Run `zap.sh -cmd -silent -autorun`. No API and no open port.
- Context: the target URL, `includePaths` anchored to the exact scheme, host and port with every character escaped. Also exclude paths that look like logging out, deleting or unsubscribing.
- Speed: set ZAP's own limit under `configs`: `network.ratelimit.rules.rule.description`, `.enabled`, `.matchStr` = `.*`, `.regex` = `true`, `.reqsPerSec` = the signed limit. These keys are not in the Automation Framework help and **ZAP ignores a wrong key without failing**, so the speed test is what protects the client. Also set `threadPerHost: 2` and `threadCount: 2`.
- Time: `maxDuration` for the plan, `maxScanDurationInMins`, and `maxRuleDurationInMins: 10`. They must end before the run's deadline, so that ZAP still writes its report.
- Add the `X-AuditDeck-Scan` header with a `replacer` job. Set `maxAlertsPerRule: 10`.
- Report template `traditional-json`. Not `traditional-json-plus`, which includes full requests and responses.
- Exit code 2 means warnings and is a success if the report exists. Give the container 2 GB of memory.
- The AJAX spider needs a browser and is not in this version. Say in the results: "Pages built by JavaScript in the browser may have been missed."
- For `WEBSITE_ACTIVE`, the confirmation also shows the target's environment and a second tick: "The client knows this scan submits forms and can create records or send emails."

**Verify**

- Unit: the plan parses, and a host containing regex characters is escaped.
- Docker: the isolation, speed and stop tests from 11.3 with ZAP; the passive kind sends **no** POST and no attack text to the test site; the active kind finds a planted reflected XSS.
- Golden: a real ZAP 2.17.1 report goes through the existing parser.

---

## Task 11.6: Port scan (FR-125)

**Goal.** Show which services the server exposes to the internet.

- naabu with `-host <address>`, `-s c` (ordinary connections, so no extra privileges), `-tp 1000`, `-rate` at the signed limit, `-ec`, `-duc`, `-json`. Never `-nmap`, `-passive` (asks a third party) or `-dashboard`.
- The gate allows every TCP port to the approved addresses for this kind only.
- A scope line with a port does not allow a port scan of that host.
- A port scan tests the **server**, which may belong to a hosting company or a CDN. If `thirdPartyPermission` is empty, the confirmation says: "No permission from the hosting provider is recorded. If the server is rented, the client may need it."
- Two hosts on one address are scanned once.
- New format `naabu_jsonl` and scanner `naabu`, fingerprint `naabu:<host>:<port>`.
- All open ports go into the evidence file and one list on the run. Only these become drafts, because an open web port is not a finding:

| Severity | Ports                                   |
| -------- | --------------------------------------- |
| High     | 23, 445, 2375, 6379, 9200, 11211, 27017 |
| Medium   | 21, 1433, 1521, 3306, 3389, 5432, 5900  |

The draft says what the port is normally used for and that the service itself was not confirmed.

**Verify**

- Unit: parser, severity table, address mapped back to host names.
- Docker: finds one open and one closed port on the test site; the second site logs no connection.

---

## Task 11.7: Website scan behind a login (FR-126)

**Goal.** Scan pages that need a login, using a test account.

- The auditor signs in as the test account and pastes **one request header**, such as `Authorization` or `Cookie`. No passwords, and no automated login: this also works with two-factor sign-in.
- They also give one URL inside the site and a short text that appears only when signed in. The worker checks it before the scan and every 60 s. If the text is gone, it stops with the new reason `signed_out` and keeps the results so far.
- Needs `SIGNED_IN` in the signed terms, together with the website kind.
- **Protecting the header value:** encrypt it with AES-256-GCM and wrap that key with the scan server's RSA public key (`SCAN_WORKER_PUBLIC_KEY`, RSA-OAEP with SHA-256, using `node:crypto`). The private key exists only on the scan server. The web app cannot read the value back. Delete the stored value when the run ends for any reason, and never log it or return it from a route.
- The ZAP `replacer` rule that adds it has a `url` pattern limited to the approved host.
- Before uploading, the worker replaces the value, and each token or cookie value inside it, with `[redacted]` everywhere in the results.
- nuclei does not run signed in.
- With `WEBSITE_ACTIVE`, the confirmation needs one more tick: "This is a test account, and losing its data is acceptable."

**Verify**

- Unit: encrypt and decrypt; redaction, also when the value is URL-encoded or split across cookies.
- Integration: the stored value is gone after finish, stop, failure and `worker_lost`; no route, log line or activity entry contains it.
- Docker: ZAP reaches a page that needs the header; the second site never receives it; signing the account out stops the scan.

---

## 3. Acceptance for the milestone

1. With no scan settings, AuditDeck behaves exactly as before.
2. A scan cannot start without a signature that names that kind of scan, inside the signed dates and hours, on an audit in progress, by an approved organization.
3. In the isolation test, a site outside the scope receives zero requests from every tool.
4. Pressing stop ends all traffic within 15 seconds, and so does changing the signed terms.
5. The site never receives more requests per second than the client signed for, measured over 10 seconds.
6. Nothing found by a scan reaches a report or a client until a person has made it visible.
7. Taking over the scan server gives no access to findings, evidence or accounts.
8. Every scan can be traced: who started it, under which terms, what it reached, and how it ended.

## 4. Defaults chosen (change any before starting)

| Decision                  | Default                                                     | Alternative                                               |
| ------------------------- | ----------------------------------------------------------- | --------------------------------------------------------- |
| Who can scan              | Organizations the operator lists on the server              | Every organization, once it proves it controls the domain |
| Which audits              | Only those with signed rules of engagement                  | Any audit with a recorded authorization                   |
| Results                   | Drafts are created at once, internal only                   | A preview list where the auditor picks which to create    |
| Speed                     | 10 requests per second, 50 at most, set in the signed terms | A fixed speed for everyone                                |
| Longest scan              | 4 hours                                                     | Longer, for large sites                                   |
| Scans at the same time    | One on the whole server                                     | Several, with a bigger server                             |
| Results of a stopped scan | Discarded                                                   | Kept and labelled partial                                 |
| Tool and template updates | A PR that changes the pinned version, about once a month    | Automatic, which could change what a client signed for    |

## 5. Before the first real scan

These need the owner, not Gemini:

1. **Rent a separate server** with a fixed IPv4 address, 2 CPUs and 4 GB of memory. Not the server that runs AuditDeck: a complaint about scanning could take the app offline.
2. **Get the provider's written permission first.** The client's signature does not bind the hosting company. As read on 2026-12-23:
   - Hetzner Cloud lists "the scanning of foreign networks or foreign IP addresses" as prohibited, with no exception. Do not use it.
   - Akamai (Linode) forbids penetration testing "without the prior written permission of Akamai", and Linode's policy asks customers to email support beforehand. Possible, once they agree in writing.
   - one.com was not checked.
3. Check local law and insurance for security testing. This file is not legal advice.
4. Set `SCAN_ORG_IDS`, `SCAN_WORKER_TOKEN` and `SCAN_SOURCE_IP`, then scan **a site you own** with every kind before a client's.

## 6. Not in this version

Scheduled or repeated scans; scans of IP ranges, IPv6 or internal networks; mobile apps; API definitions (OpenAPI, GraphQL); the ZAP browser spider; password guessing; tests that call back to an outside server; custom templates; more than one scan server; starting scans from the mobile app.

## 7. Prompt for Gemini (one per PR)

Send the kickoff prompt from `docs/HANDOFF.md` once per session, then:

```
Implement Task 11.<N> from docs/SCANNING-SPEC.md. Nothing from the other tasks.
Branch: the one in the section 2 table, cut from the latest main.
Read sections 1 and 2 and the whole task, then the existing code it names.
The safety rules in section 2 win over everything else. If one cannot be met, stop and say so.
Before coding, list the files you will create or change and the tests you will write.
Then implement and run pnpm lint, pnpm typecheck, pnpm test, pnpm test:integration,
pnpm test:e2e if the UI changed, and the Docker isolation test from Task 11.3 on.
Never point a scanner at a site on the internet, not even to try it out.
Report the real result of every command and of CI, including anything red or skipped.
Update docs/PROGRESS.md and docs/DECISIONS.md, and open the PR.
```
