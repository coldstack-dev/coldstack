---
tags: [project, routing]
aliases: [route planner]
status: active
---
# Atlas

Atlas plans courier routes. It takes parcel orders, vehicle limits and clinic opening hours and returns one route per driver every fifteen minutes. The [[Routing Team]] owns it.

## Key decisions

- Solver choice is in [[Route Solver Choice]].
- Cached travel times are covered by [[Travel Time Cache]].

## Interfaces

Atlas reads orders from [[Harbor]] and pushes finished routes to [[Beacon]]. Nothing else writes route data.
