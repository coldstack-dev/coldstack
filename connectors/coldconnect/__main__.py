"""Convert a local export into quarantined JSONL on stdout."""

import argparse
import json
import sys

from . import CONNECTORS


def main(argv=None):
    parser = argparse.ArgumentParser(prog="coldconnect", description=__doc__)
    parser.add_argument("kind", choices=sorted(CONNECTORS))
    parser.add_argument("path", help="local export file or folder; read only")
    parser.add_argument("--field", default="text", help="jsonl only: the field that holds the text")
    parser.add_argument("--include-assistant", action="store_true",
                        help="chat-export only: also emit assistant turns (default: your own turns only)")
    args = parser.parse_args(argv)
    if args.kind == "jsonl":
        rows = CONNECTORS["jsonl"](args.path, args.field)
    elif args.kind == "chat-export":
        rows = CONNECTORS["chat-export"](args.path, ("user", "assistant") if args.include_assistant else ("user",))
    else:
        rows = CONNECTORS[args.kind](args.path)
    try:
        for row in rows:
            sys.stdout.write(json.dumps(row, ensure_ascii=False) + "\n")
    except (OSError, ValueError) as error:
        sys.exit(f"coldconnect: {error}")


if __name__ == "__main__":
    main()
