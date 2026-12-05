---
tags: [decision, mobile]
status: accepted
---
# Mobile Framework 2025

## Context

Background scanning and Bluetooth thermometers needed native code on both phone systems anyway.

## Decision

Build Beacon as two native apps, in Kotlin and Swift. They share one test suite of recorded driver journeys.
