# Architecture

Orders arrive from Harbor and are grouped by depot. The planner makes one problem for each depot, solves it, and publishes the routes. Each depot is independent, so one slow depot never delays another.

## Modules

- `planner/solve.py` builds the problem and calls the solver.
- `planner/windows.py` handles clinic opening hours and public holidays.
- `planner/publish.py` sends finished routes to Beacon.

See [ADR 3](adr/0003-route-ids.md) for route identifiers.
