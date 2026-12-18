# 20 — Observability

ไม่มี PostHog / metrics; Sentry เปิดได้เมื่อตั้ง `SENTRY_DSN` (ADR-0006, แทน ADR-0005) สัญญาณที่มีจริง

```mermaid
flowchart LR
  RUN["posture_monitor run"] -->|"stdout counts-only JSON"| SUM["GITHUB_STEP_SUMMARY and public log"]
  RUN -->|"stderr detail"| ERR["RUNNER_TEMP/stderr.log, private, discarded with the runner"]
  RUN -->|"exception ends the run, SENTRY_DSN set"| SEN["Sentry project platform-posture-monitor"]
  SEN --> OWNER
  RUN -->|"opened and resolved"| TG["Telegram owner chat"]
  RUN -->|"posture.opened and posture.resolved"| SEC["security-api audit log"]
  WF["posture.yml Heartbeat step"] -->|"ok true or false"| UP["uptime Worker heartbeat posture-monitor"]
  UP -->|"ok false or no report in 13 h"| ALERT["Alert to owner"]
  GHA["GitHub Actions run history"] --> OWNER["Owner"]
  TG --> OWNER
  ALERT --> OWNER
```

Sources: `posture_monitor/run.py` (`public_summary` output, status fields, `cli`), `posture_monitor/sentry.py`, `posture_monitor/report.py`, `posture_monitor/audit.py`, `.github/workflows/posture.yml`, `PRODUCT.md` (Sentry, Measures), `README.md`

| Signal | Content | Watched by |
|---|---|---|
| Step summary JSON | `high`, `medium`, `low`, `opened`, `resolved`, `status` (`provider_failed` / `audit_failed` / `notify_failed`), `audit_pending`, `alerts_pending` | owner in Actions UI |
| Telegram | baseline / changes message, highest severity first, ≤ 40 lines, ≤ 4000 chars | owner |
| security-api audit | one event per change | query in security-api (consumer not in this repo) |
| Sentry (ADR-0006, when `SENTRY_DSN` is set) | exception that ends the run: type, sanitized message, frames (file, function, line); no credential, host name or finding | Sentry project `platform-posture-monitor` (org `personal-yu0`) |
| Heartbeat `posture-monitor` | `{"ok":true,"failed":[]}` or `{"ok":false,"failed":["posture-monitor"]}` | uptime Worker, 13 h window |

Measures (`PRODUCT.md`): heartbeat `ok: true` อย่างน้อยทุก 13 ชั่วโมง; จำนวน findings ที่เปิดอยู่ (baseline 2026-11-03: 10 low — ops record: posture-monitor (2026-11-03) ระบุ NET-06, NET-08, NET-10)

## Open questions

- ไม่มี dashboard ของจำนวน findings ตามเวลา; ต้องการหรือไม่ (ข้อมูลมีใน security-api)
- run duration (R5 < 5 นาที) ไม่ได้ถูกวัดหรือ alert
