---
tags: [decision, routing]
status: accepted
---
# Route Solver Choice

## Context

[[Atlas]] needed a solver that could respect clinic opening hours and refrigerated capacity together. We tried three approaches on a week of replayed orders.

## Decision

Use the large-neighbourhood search solver with a nine-second time limit. It stayed within two percent of the best known plan on every replay.

## Consequences

Plans are not always identical between runs. Support staff must compare route scores, not stop order.
