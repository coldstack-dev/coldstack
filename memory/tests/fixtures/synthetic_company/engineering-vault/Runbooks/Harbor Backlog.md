---
tags: [runbook, data]
---
# Harbor Backlog

Use this when consumers of [[Harbor]] fall more than five minutes behind.

- Pause the reporting consumer first. It can always catch up later.
- Never pause the temperature consumer. Its alerts protect medicine.
- Add consumers one at a time and wait two minutes between each.
