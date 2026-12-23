#!/usr/bin/env python3
"""Zero-dependency maintainer triage CLI for EyeEh Public Breach Intake (intake.eyeeh.ca).

Reads EYEEH_INTAKE_ADMIN_TOKEN from the environment (never written to disk).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_ORIGIN = "https://intake.eyeeh.ca"
VALID_STATUSES = ("staged", "reviewing", "verified", "duplicate", "rejected", "published")


def _check_origin(origin: str) -> str:
    parsed = urllib.parse.urlparse(origin)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise ValueError(f"Intake origin must be an HTTPS URL without credentials: {origin!r}")
    return origin.rstrip("/")


def _request(
    origin: str,
    method: str,
    path: str,
    token: str,
    body: dict | None = None,
    timeout: int = 15,
) -> dict:
    url = f"{_check_origin(origin)}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "User-Agent": "EyeEh-BreachTriage/1.0",
            **({"Content-Type": "application/json"} if data is not None else {}),
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code}: {detail}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Triage quarantined EyeEh public breach tips.")
    parser.add_argument("--origin", default=os.environ.get("EYEEH_INTAKE_ORIGIN", DEFAULT_ORIGIN))
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("stats", help="Show aggregate tip counts by status, channel, sector, and PT.")

    list_p = sub.add_parser("list", help="List quarantined breach tips.")
    list_p.add_argument("--channel", choices=("private_triage", "private_sensitive"))
    list_p.add_argument("--status", choices=VALID_STATUSES)
    list_p.add_argument("--sector")
    list_p.add_argument("--jurisdiction")
    list_p.add_argument("--limit", type=int, default=25)

    show_p = sub.add_parser("show", help="Show full details and corroborations for a tip ID.")
    show_p.add_argument("tip_id")

    upd_p = sub.add_parser("update", help="Update triage status for a tip ID.")
    upd_p.add_argument("tip_id")
    upd_p.add_argument("--status", required=True, choices=VALID_STATUSES)

    args = parser.parse_args(argv)
    token = os.environ.get("EYEEH_INTAKE_ADMIN_TOKEN", "").strip()
    if len(token) < 24:
        print(
            "ERROR: Set EYEEH_INTAKE_ADMIN_TOKEN (>= 24 chars) in the environment.",
            file=sys.stderr,
        )
        return 1

    try:
        if args.command == "stats":
            res = _request(args.origin, "GET", "/v1/admin/stats", token)
        elif args.command == "list":
            params = {
                k: v
                for k, v in {
                    "channel": args.channel,
                    "status": args.status,
                    "sector": args.sector,
                    "jurisdiction": args.jurisdiction,
                    "limit": str(args.limit),
                }.items()
                if v is not None
            }
            qs = urllib.parse.urlencode(params)
            res = _request(args.origin, "GET", f"/v1/admin/tips?{qs}", token)
        elif args.command == "show":
            tip_id = urllib.parse.quote(args.tip_id, safe="")
            res = _request(args.origin, "GET", f"/v1/admin/tips/{tip_id}", token)
        else:
            tip_id = urllib.parse.quote(args.tip_id, safe="")
            res = _request(
                args.origin,
                "PATCH",
                f"/v1/admin/tips/{tip_id}",
                token,
                body={"status": args.status},
            )
    except (ValueError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
