# ADR 2: Service language

Status: Accepted

## Decision

Write the planner in Python and keep the solver core in Rust. Planners change weekly, and the solver rarely changes.
