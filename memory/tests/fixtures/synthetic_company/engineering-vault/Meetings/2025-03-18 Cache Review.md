---
tags: [meeting, routing]
aliases: [Cache Outage in March]
---
# Cache Outage in March

The [[Travel Time Cache]] filled its disk because old map versions were never removed. [[Atlas]] used straight-line distances for forty minutes, and eleven deliveries were late.

## Actions

- Delete cached map versions after two days.
- Alert when the cache disk is seventy percent full.
