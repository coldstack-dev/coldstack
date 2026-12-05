---
tags: [decision, data]
status: accepted
---
# Event Schema Rules

## Decision

Event payloads use Protocol Buffers. Fields can be added but never renumbered or reused. A check in the [[Release Train]] blocks any schema change that breaks this.
