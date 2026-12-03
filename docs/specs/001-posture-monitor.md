---
title: "SPEC-001 Security posture monitor"
status: accepted
created: 2026-11-03
updated: 2026-11-03
description: Scheduled read-only check of the bookchaowalit.com edge (DNS, TLS, Access, zone settings, Workers) that alerts only on changes.
---

# SPEC-001 Security posture monitor

## Problem

The network review of 2026-11-02 (architecture-docs `systems/architecture/network-architecture.md`,
findings NET-01…NET-12) was done by hand. Nine hostnames had served expired certificates
for months (NET-02) and three tunnel hostnames had no Cloudflare Access (NET-01); nothing
noticed. A manual review is a snapshot: the next stale record or unprotected host appears
silently again.

Owner decision 2026-11-03: build the monitor as a running system, not another document.

## Outcome

Every 6 hours a job rebuilds the edge inventory from the live providers, evaluates fixed
rules, compares the result with the previous run and sends a Telegram message only when a
finding opens or resolves. A missed run alerts through the uptime Worker heartbeat.

## Scope (v1)

| Rule | Severity | Fires when |
|---|---|---|
| `tunnel-no-access` | high | a DNS record points to `*.cfargotunnel.com` and no Cloudflare Access app covers the hostname |
| `dangling-target` | high | a CNAME target is NXDOMAIN (subdomain takeover risk); a resolver error fails the run, and an unreachable web host keeps its previous probe findings |
| `tls-invalid` | medium | the HTTPS certificate fails verification (expired, wrong name, untrusted) |
| `tls-expiring` | medium | the certificate is valid but expires in fewer than 21 days (providers renew at 30, so renewal is failing) |
| `deployment-missing` | medium | Vercel answers `DEPLOYMENT_NOT_FOUND`, or Railway answers "Application not found" |
| `deployment-paused` | low | Vercel answers `DEPLOYMENT_PAUSED` |
| `vercel-ai-crawlers-open` | medium | a host served by Vercel (`x-vercel-id` header) answers below 400 to a normal GET but does not answer 403 to the same GET with a `GPTBot` user agent: the project has no Vercel Firewall AI Crawlers rule (anti-scraping plan L2, owner decision D-1 2026-11-29) |
| `vercel-crawler-bypass-spoofable` | medium | a Vercel host blocks `GPTBot` but serves the page to a `GPTBot` user agent that also claims `Applebot`: the firewall bypass trusts the user agent alone (anti-scraping security review 2026-11-29) |
| `zone-ssl` | high | SSL mode is not `strict` |
| `zone-min-tls` | medium | minimum TLS version is below 1.2 |
| `zone-https` | medium | Always Use HTTPS is off |
| `zone-hsts` | low | zone HSTS is off |
| `zone-dnssec` | low | DNSSEC is not active |
| `zone-caa` | low | the apex has no CAA record |
| `workers-dev` | low | a Worker script has its `workers.dev` route enabled |
| `r2-class-b` | low | R2 Class B requests over the last 30 days exceed 3 M (ADR-0013 §7: write the compaction job) |
| `r2-class-a` | low | R2 Class A requests over the last 30 days exceed 300 k (ADR-0013 §7: batch writes) |
| `r2-storage` | low | newest R2 storage across all buckets exceeds 10 GB (ADR-0013 §7: run the IA cost comparison) |

Out of scope for v1: Neon IP allowlists (the only Neon credential is account-wide with
write rights, too broad for a public-repo job; NET-05 is an owner decision), response
security headers (NET-07, provider-wide) and Railway/Vercel project settings.

**Audit trail (added 2026-11-03).** Each opened or resolved finding is appended to
`security-api` `POST /v1/audit` (`action=posture.opened|posture.resolved`,
`target=<rule>.<subject>` or `<rule>.h<hash>` when the subject does not fit the identifier
rule). The monitor is platform-identity service client `posture-monitor`
(`client_credentials` + `private_key_jwt`, audience `security-api`, scope `audit:write`,
system workspace). When the inventory records new events, the workflow saves the current
findings and the complete audit queue to the private R2 object before sending audit events or
Telegram messages. This checkpoint costs one additional R2 PUT on runs with new events.
Each write is conditional on the ETag from the last confirmed read or write. A first
write requires the state key to be absent. A rate-limited PUT gets one retry after a second.
The next run drains the queue in order using the original `Idempotency-Key` for each event,
including events the sink may already have accepted before an interruption. The final state
keeps all remaining audit events. A failed checkpoint stops delivery. A partial drain exits 2,
reports `audit_pending` in the counts-only summary, and sends a failed heartbeat.

## Requirements

- **R1 Read-only.** The job never changes provider state. Its Cloudflare token holds only
  read permissions plus object write on one R2 bucket (`posture-monitor`) for its state.
- **R2 Public log stays quiet.** The repository is public, so the job log and step
  summary print only counts per severity and the exit status — never hostnames, rule
  hits or provider errors. Details go only to Telegram.
- **R3 Alert on change.** A finding has a stable id `<rule>:<subject>`. The message lists
  opened findings (highest severity first) and resolved findings. No message when nothing
  changed. The first run (no state) sends one baseline message.
- **R4 Fail loudly.** An inventory failure leaves the previous findings in place. A failed
  audit drain keeps its unsent events in state. Both cases exit non-zero and send a heartbeat
  with `ok: false`. A missed run alerts after 13 hours (uptime Worker `posture-monitor`).
- **R5 Bounded.** Eight workers run HTTPS probes in parallel with a 10 s timeout per probe.
  The inventory targets completion within 5 minutes for ~150 hostnames. An audit drain attempts
  at most 500 events. It stops starting requests when there is less than one request timeout left
  in its two-minute window or before minute six of the monitor CLI, whichever comes first.
- **R6 No third-party runtime dependencies.** Standard library only, so the job has no
  supply-chain surface beyond Python itself.

## Acceptance criteria

- AC1 Given a tunnel CNAME without an Access app, a `tunnel-no-access` high finding is produced;
  with an Access app for the exact host (or a matching `*.` wildcard app) none is.
- AC2 Given probe results, certificate failures, expiry under 21 days and the Vercel/Railway
  error markers map to the rules above; a healthy 2xx/3xx with a valid certificate maps to none.
- AC3 Zone settings outside the expected values each produce their rule; expected values produce none.
- AC4 Diffing previous and current findings yields exactly the opened and resolved sets; an
  unchanged set yields no message.
- AC5 An inventory error leaves the state file untouched and exits with code 2.
- AC6 The public summary contains no hostname.
- AC7 R2 usage above an ADR-0013 §7 threshold produces its `r2-*` rule (strictly greater than);
  at or below every threshold none does. Unknown R2 action types count as Class A; a GraphQL
  error fails the run like any provider error.
- AC8 Given a reachable Vercel probe with status below 400, a `GPTBot` probe status other than 403 produces a
  `vercel-ai-crawlers-open` medium finding; 403, a non-Vercel host, a host that already answers 400 or more, or no
  `GPTBot` probe produces none. A `GPTBot` answer that redirects to another host (a Vercel domain redirect, which runs
  before the firewall) gives no verdict, because the target host is probed on its own; a redirect inside the same host
  still counts. An unreachable host keeps its previous finding like the other probe rules.
- AC9 Given a Vercel host whose plain `GPTBot` probe got 403, a second probe whose user agent claims both `GPTBot` and
  `Applebot` that reaches the page (status below 400) produces a `vercel-crawler-bypass-spoofable` medium finding: the
  firewall bypass trusts the Applebot user agent without Apple's published ranges (anti-scraping security review
  2026-11-29). 403, 429, 5xx or no answer produce none; the plain probe is never sent with the Applebot claim.
- AC10 A failed state checkpoint causes no audit or Telegram delivery. A queue of more than
  500 events survives an outage, an interrupted replay, and subsequent drains in order with
  stable keys. A stale ETag prevents a state write from replacing a newer checkpoint.

## Later

- Neon allowlist rule with a read-only credential.
- Registry drift: hostnames in DNS with no system in `online-systems.yaml`.
