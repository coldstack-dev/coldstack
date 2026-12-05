# ADR 1: Local database

Status: Accepted

## Decision

Both apps store the action log in SQLite. Realm was removed because its sync service could not be turned off.
