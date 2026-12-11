# ADR-0003 — State in private R2; a failed inventory never replaces it

- Status: accepted (retro-documented, 2026-11-03)

## Context

ต้องรู้ว่า finding ไหน "เปิด/ปิด" ระหว่าง run บน runner ที่ไม่มี disk ถาวร และ repo เป็น public (เก็บ state ใน repo ไม่ได้) และ provider ที่ล่มต้องไม่ทำให้ finding ถูก resolve ผิด ๆ (R4)

## Decision

- `state.json` (version 3) อยู่ใน R2 bucket `posture-monitor` และ workflow อ่านและเขียนผ่าน `python -m posture_monitor --r2-state-key state.json`
- เมื่อ R2 ตอบว่าไม่พบไฟล์ ให้เริ่มแบบ baseline ถ้าไฟล์ที่อ่านกลับมาว่างหรือเปิดอ่านสถานะไม่ได้ ให้รายงาน `state_failed` และ exit 2 ก่อนอ่าน inventory หรือเขียน `current.json`
- `ProviderError` ใด ๆ ใน inventory → exit 2, ไม่เขียน `current.json` จึงไม่ put
- host ที่ unreachable คง probe finding เดิม (`carry_forward`)
- หลัง inventory สมบูรณ์และพบ audit events ใหม่ บันทึก findings และคิวทั้งหมดลง R2 ก่อนส่ง audit หรือ Telegram ถ้าบันทึกไม่สำเร็จ ให้หยุดส่งและรายงาน `state_failed`
- หลังส่งแล้ว workflow บันทึก state พร้อมรายการที่ยังค้าง คิว audit เก็บทุกรายการ และ `pending_messages` จำกัดที่ 5 ข้อความ
- ถ้า state มีอยู่ การเขียนใช้ ETag ล่าสุดที่ยืนยันกับ R2 ถ้ายังไม่มี state ให้เขียนแบบสร้างเมื่อ key ยังว่าง การเขียนที่ได้ 429 ลองใหม่หนึ่งครั้งหลังหนึ่งวินาที ถ้า ETag เปลี่ยนให้หยุดรอบและอ่าน state ล่าสุดในรอบถัดไป [Cloudflare R2 conditional writes](https://developers.cloudflare.com/r2/api/s3/conditional-operations/) · [R2 request limits](https://developers.cloudflare.com/r2/platform/limits/)

```mermaid
flowchart TD
  STATE{"State readable or absent?"} -->|"no"| KEEP["Keep old state.json, exit 2"]
  STATE -->|"yes"| INV{"Inventory complete?"}
  INV -->|"no"| KEEP
  INV -->|"yes"| NEW{"New audit events?"}
  NEW -->|"yes"| SAVE["Save findings and complete queue in R2"]
  SAVE -->|"success"| DRAIN["Deliver a bounded audit batch and send Telegram"]
  SAVE -->|"failure"| STOP["Report state_failed, exit 2"]
  NEW -->|"no"| DRAIN
  DRAIN --> PUT["Save the remaining queues in R2"]
```

## Consequences

- state ไม่มี versioning/backup แยก (ดู 14-backup-dr)
- generation และ epoch ที่บันทึกกับแต่ละรายการทำให้ idempotency key คงเดิมเมื่อรอบถัดไปส่งซ้ำ หาก state หลังส่งไม่ถูกบันทึก เหตุการณ์ที่ยังอยู่ใน checkpoint จะถูกส่งซ้ำด้วย key เดิม
- ถ้า Telegram รับข้อความแล้วแต่ state หลังส่งบันทึกไม่ได้ รอบถัดไปอาจส่งข้อความเดิมซ้ำ ถ้า audit sink ปฏิเสธรายการเดิมทุกครั้ง heartbeat จะยังล้มเหลวและรายงานจำนวนรายการค้างเพื่อให้เจ้าของตรวจสาเหตุ
- ก่อนย้อนใช้ writer รุ่นที่ตัดคิวที่ 500 รายการ ให้ระบายคิวจนเหลือไม่เกิน 500 หรือเก็บ R2 snapshot สำหรับกู้คืนก่อนเปิด workflow รุ่นนั้น

Evidence / Sources: `posture_monitor/run.py` (`run`, `carry_forward`), `posture_monitor/report.py` (`dump_state`, `load_meta`, `MAX_PENDING`), `posture_monitor/r2.py`, `.github/workflows/posture.yml`, `tests/test_run.py`, commits `93bd5fe`, `6d613f6`
