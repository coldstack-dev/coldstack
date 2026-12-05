# ADR 4: Plan storage in PostgreSQL

Status: Accepted

## Context

Support needed to search for plans by clinic, driver and time together.

## Decision

Store finished plans in PostgreSQL, partitioned by week. Drop partitions after six months.
