"""`coldmemory scorecard`: record team activity and print the owner's weekly hours-saved report."""

import json
import os
import stat
import sys
from pathlib import Path

from . import scorecard


def _record(args):
    row = scorecard.record_activity(
        scorecard.default_log_path(args.store), actor_id=scorecard.anonymize_actor(args.actor, args.actor_kind),
        actor_kind=args.actor_kind,
        department=args.department, vault=args.vault, task_type=args.task_type, count=args.count)
    if row is None:
        print('activity log is turned off (COLDMEMORY_NO_ACTIVITY_LOG=1); nothing recorded')
    elif args.json:
        print(json.dumps(row, sort_keys=True))
    else:
        print(f'recorded {row["count"]} {row["task_type"]} for {row["department"]}')
    return 0


def write_private(path, text):
    """Atomically replace `path` with a 0600 regular file; refuse to replace a symlink or special file."""
    path = Path(path).expanduser().absolute()
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            raise ValueError(f'refusing to overwrite {path.name}: not a regular file')
    except FileNotFoundError:
        pass
    tmp = path.with_name(f'.{path.name}.{os.getpid()}.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as out:
            out.write(text)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _weekly(args):
    card = scorecard.build_weekly_scorecard(scorecard.default_log_path(args.store), week_end=args.week_end,
                                            days=args.days, config=args.config, store=args.store)
    text = scorecard.RENDERERS[args.format](card)
    if args.out:
        write_private(args.out, text)
        print(f'wrote {args.out}')
    else:
        print(text, end='')
    return 0


def _clean_errors(action):
    def run(args):
        try:
            return action(args)
        except ValueError as error:
            print(f'coldmemory scorecard: {error}', file=sys.stderr)
            return 2
    return run


def register(commands):
    sub = commands.add_parser('scorecard', help="owner weekly report of hours saved and team usage")
    actions = sub.add_subparsers(dest='scorecard_action', required=True)
    record = actions.add_parser('record', help='record one piece of work (ids and labels only, never content)')
    record.add_argument('--store', required=True)
    record.add_argument('--actor', required=True,
                        help='who did the work; names and emails are stored only as a one-way hashed id')
    record.add_argument('--department', required=True, help='your own team or group label, such as sales or front-desk')
    record.add_argument('--actor-kind', required=True, choices=scorecard.ACTOR_KINDS)
    record.add_argument('--task-type', required=True)
    record.add_argument('--vault', default='default', help='your own client or workspace label (default: default)')
    record.add_argument('--count', type=int, default=1)
    record.add_argument('--json', action='store_true')
    record.set_defaults(run=_clean_errors(_record))
    weekly = actions.add_parser('weekly', help='print the weekly hours-saved report')
    weekly.add_argument('--store', required=True)
    weekly.add_argument('--days', type=int, default=7)
    weekly.add_argument('--week-end', help='ISO-8601 end of the week (default: now)')
    weekly.add_argument('--format', choices=sorted(scorecard.RENDERERS), default='md')
    weekly.add_argument('--config', help='JSON file with minutes saved per kind of work')
    weekly.add_argument('--out', help='write the report to this file (private, 0600)')
    weekly.set_defaults(run=_clean_errors(_weekly))
    return sub
