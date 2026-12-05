---
tags: [decision, data]
status: accepted
---
# Event Queue v2

## Context

Replaying a day of sensor readings took most of a night on the old broker, and mirrored queues stalled during network splits.

## Decision

Run the [[Harbor]] event queue on NATS JetStream with three replicas. Consumers can replay any stream from a timestamp.
