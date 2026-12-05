import argparse
import re
import shutil
import subprocess
import textwrap
from itertools import zip_longest
from pathlib import Path

from . import cli, serve


def parser():
    args = argparse.ArgumentParser(description="Compare stock and signed cartridge completions.")
    args.add_argument("bundle", type=Path)
    args.add_argument("--trust", type=Path, required=True)
    cli._add_base(args)
    args.add_argument("--brief", default="Write a short quickstart for a command-line word counter.")
    args.add_argument("--llama-cli")
    return args


def run(args):
    args.bundles = [args.bundle]
    with cli._workdir("cold-try-") as directory:
        (verified,), base = cli._verify_snapshots(args, directory)
        size = sum(path.stat().st_size for path in verified.path.iterdir())
        print(f"cold-verify PASS | bundle {size:,} bytes | base {base.stat().st_size:,} bytes", flush=True)
        exe = serve.find_executable("llama-cli", args.llama_cli or shutil.which("llama-completion"))
        columns = []
        for label, adapter in [("Stock", []), ("Cartridge", ["--lora", str(verified.adapter)])]:
            command = [exe, "-m", str(base), *adapter, "-ngl", "0", "-c", "2048", "-n", "128", "-s", "42",
                       "--temp", "0", "--no-display-prompt", "-p", args.brief]
            result = subprocess.run(command, capture_output=True, text=True, stdin=subprocess.DEVNULL,
                                    env=serve.child_env())
            if result.returncode:
                raise ValueError(result.stderr[-2000:])
            speed = re.search(r"(?<!prompt )eval time\s*=.*?,\s*([\d.]+) tokens per second", result.stderr)
            if not speed:
                raise ValueError("Runtime did not report generation speed")
            lines = [f"{label} ({speed[1]} tok/s)"]
            for line in result.stdout.strip().splitlines():
                lines.extend(textwrap.wrap(line, width=45) or [""])
            columns.append(lines)
        for left, right in zip_longest(*columns, fillvalue=""):
            print(f"{left:<45} | {right}")


main = cli._main(parser, run)
