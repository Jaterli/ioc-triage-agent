"""CLI local: uv run ioc-triage-agent 8.8.8.8"""

from __future__ import annotations

import json
import sys


def main() -> None:
    if len(sys.argv) != 2:
        print("Uso: ioc-triage-agent <indicador>", file=sys.stderr)
        raise SystemExit(2)

    from .handler import lambda_handler

    resp = lambda_handler({"body": json.dumps({"indicator": sys.argv[1]})}, None)
    print(resp["statusCode"])
    print(json.dumps(json.loads(resp["body"]), indent=2, ensure_ascii=False))
    raise SystemExit(0 if resp["statusCode"] == 200 else 1)
