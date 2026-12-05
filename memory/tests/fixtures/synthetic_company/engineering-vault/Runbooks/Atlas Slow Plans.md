---
tags: [runbook, routing]
---
# Atlas Slow Plans

Use this when a planning run takes longer than one minute.

1. Open the Atlas dashboard and check the size of the order batch.
2. If it has more than four thousand stops, split it by depot with the `--by-depot` flag.
3. If the batch is normal, restart the planner. Then check the [[Travel Time Cache]] hit rate.
