---
tags: [decision, mobile]
status: accepted
---
# Offline Sync

## Context

Two drivers can update the same stop while both are out of signal.

## Decision

Beacon stores every driver action in an append-only log on the phone and uploads it when signal returns. If two drivers act on one stop, the earliest scan wins and the other driver sees a warning.
