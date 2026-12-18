# ADR-0006 — Optional Sentry error reporting with a stdlib sender

- Status: accepted (2026-12-18, `feat/sentry-optional` PR)
- Supersedes: [ADR-0005](ADR-0005-heartbeat-instead-of-sentry.md)

## Context

ADR-0005 ไม่ใส่ error reporter: heartbeat บอกได้แค่ว่า run ล้ม แต่ stack trace อยู่ใน `stderr.log` บน runner ที่หายไปหลัง job จบ; owner agent ขอ error tracking ใน Sentry (org `personal-yu0`, project `platform-posture-monitor` มีอยู่แล้ว) ADR-0002 (stdlib only) และ log ที่เป็น public ยังต้องคงไว้

## Decision

- ไม่ใส่ `sentry-sdk` (ADR-0002): `posture_monitor/sentry.py` parse `SENTRY_DSN` แล้ว POST envelope หนึ่งอันไป `https://<host>/api/<project_id>/envelope/` ด้วย `urllib` (`X-Sentry-Auth: Sentry sentry_version=7, sentry_key=<public key>, sentry_client=platform-posture-monitor/1.0`), timeout 2 s
- `python -m posture_monitor` เรียก `run.cli()`: ส่งเฉพาะ exception ที่หลุดจาก `main()` จนจบ run แล้ว raise ต่อ (run ยังล้มเหมือนเดิม); exit code 2/3 ที่จัดการแล้วไม่ส่ง (heartbeat ดูแลอยู่)
- ไม่มี `SENTRY_DSN` (secret ว่าง) = ปิด; มี = log `sentry: enabled for platform-posture-monitor` ครั้งเดียวไป stderr (log ส่วนตัวบน runner, ไม่ใช่ step summary ที่เป็น public); ส่งไม่สำเร็จ = log `sentry: send failed (<type>)` ครั้งเดียวแล้วทิ้ง ไม่ raise
- เนื้อ event: exception type, message ที่ sanitize แล้ว (URL, path, query, ค่าใน quote, email, host name, คำที่ปนตัวอักษรกับตัวเลข, ตัวเลข 4 หลักขึ้นไป, `key=`/`token=` ถูกแทน), stack frame แค่ filename/function/lineno (ไม่มี local variable, ไม่มี source line), level, `platform: python`, environment (`SENTRY_ENVIRONMENT` หรือ `production` บน Actions), release (`GITHUB_SHA`); ไม่มี credential, hostname, finding หรือ response ของ provider
- `posture.yml` step "Check posture" ได้ `SENTRY_DSN: ${{ secrets.SENTRY_DSN }}`; heartbeat (ADR-0005) ยังอยู่เหมือนเดิม

```mermaid
flowchart LR
  RUN["python -m posture_monitor, run.cli"] -->|"exception ends the run, SENTRY_DSN set"| SEN["Sentry project platform-posture-monitor"]
  RUN -->|"exit_code"| HB["Heartbeat step, if always"]
  HB -->|"POST /heartbeat/posture-monitor"| UP["Uptime Worker"]
```

## Consequences

- ต้องตั้ง Actions secret `SENTRY_DSN` (และ Infisical `/posture-monitor`) หลัง merge; ไม่ตั้ง = พฤติกรรมเดิม
- message ที่ sanitize เป็น best effort: คำที่เป็นตัวอักษรล้วนนอก quote/URL อาจหลุดได้; ไม่ใช่ log public จึงรับได้
- traffic ออกใหม่หนึ่งปลายทาง (Sentry ingest) จาก runner

Evidence / Sources: `posture_monitor/sentry.py`, `posture_monitor/run.py` (`cli`), `posture_monitor/__main__.py`, `.github/workflows/posture.yml`, `tests/test_sentry.py` (fake opener, ไม่มี network: envelope, auth header, sanitize, ส่งล้ม log ครั้งเดียว, `cli` ส่งแล้ว raise ต่อ, exit code ไม่ส่ง)
