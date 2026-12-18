# Chain of custody report - Example Lab format

Log integrity: **INTACT** (2 entries)

Head hash: `0dddc3fe9e9bc73cdbfb7d41dbe2c581f48807dff0cd56b64262bf0a4472d283`

Format: Example Lab (profile sha256 `73b63e2dbc00fda9d6f318f415d790f6b3a640c482ba3cd927999eaa67ea1e41`)

## EV-001: sample-evidence.txt

- SHA-256: `fe68556f02bc13f3de9176eb483f30d4af0f3cd763b8e2c903da53b443f4f260`
- Size: 64 bytes
- Current holder: Lab analyst
- Exhibit head hash: `0dddc3fe9e9bc73cdbfb7d41dbe2c581f48807dff0cd56b64262bf0a4472d283`

| # | Time (UTC) | Action | From | To | Case number | Exhibit number | Investigating officer | Seal number | Reason |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 2026-12-10T07:38:30Z | add | - | Akshay (collector) | CR-12/2026 | P-1 | Inspector R. Rao |  | Collected from sample case |
| 2 | 2026-12-10T07:38:30Z | handover | Akshay (collector) | Lab analyst |  |  |  | SEAL-4471 | Handed over for analysis |

This report was generated from the log. It shows the log has not been edited since the head hash above was produced; it does not prove who the people named are.
