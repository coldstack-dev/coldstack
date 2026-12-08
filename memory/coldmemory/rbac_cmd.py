"""`coldmemory rbac show` and `coldmemory rbac check`: read the store's access policy and test one role."""

import json
import sys

from . import rbac


def _policy(args):
    return rbac.load_policy(rbac.policy_path(args.store, args.rbac))


def show(args):
    policy = _policy(args)
    rows = {}
    for role in policy["roles"]:
        read, write = rbac.allowed(policy, role)
        order = policy["scopes"]
        rows[role] = {"read": [s for s in order if s in read], "write": [s for s in order if s in write]}
    if args.json:
        print(json.dumps({"scopes": policy["scopes"], "roles": rows}))
        return 0
    print("scopes: " + ", ".join(policy["scopes"]))
    for role, row in rows.items():
        print(f"{role}: read {', '.join(row['read']) or '-'}; write {', '.join(row['write']) or '-'}")
    return 0


def check(args):
    policy = _policy(args)
    allowed = rbac.can_access(policy, args.role, args.scope, args.access)
    reason = ("" if allowed else "unknown role" if args.role not in policy["roles"]
              else "unknown scope" if args.scope not in policy["scopes"] else f"no {args.access} access")
    if args.json:
        print(json.dumps({"role": args.role, "scope": args.scope, "access": args.access, "allowed": allowed,
                          "reason": reason}))
    else:
        print("allowed" if allowed else "denied: " + reason)
    return 0 if allowed else 1


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(prog="coldmemory rbac", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, run in (("show", show), ("check", check)):
        sub = commands.add_parser(name)
        sub.set_defaults(run=run)
        sub.add_argument("--store", required=True)
        sub.add_argument("--rbac", metavar="POLICY", help="access policy file (default: STORE/_ledger/rbac.json)")
        sub.add_argument("--json", action="store_true")
        if name == "check":
            sub.add_argument("--role", required=True)
            sub.add_argument("--scope", required=True)
            sub.add_argument("--access", choices=rbac.ACCESS, default="read")
    try:
        args = parser.parse_args(argv)
    except SystemExit as error:
        return 2 if error.code else 0
    try:
        return args.run(args)
    except (OSError, rbac.AccessDeniedError) as error:
        sys.stderr.write(f"coldmemory: {error}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
