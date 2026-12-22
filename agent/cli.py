import argparse
import getpass
import json
import logging
import platform
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from threading import Event

from agent import __version__
from agent.collectors import collect
from agent.secure_store import config_path, load as load_config, save as save_config
from agent import service

log = logging.getLogger("cloudsentinel.agent")


def validate_server(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    local = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    if not parsed.hostname or parsed.username or parsed.password:
        raise SystemExit("Invalid server URL.")
    if parsed.scheme != "https" and not (parsed.scheme == "http" and local):
        raise SystemExit("Server URL must use https (http is allowed only for localhost).")
    return url.rstrip("/")


class ApiError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(f"HTTP {status}: {detail}")
        self.status = status


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def post(server: str, path: str, body: dict, secret: str | None = None) -> dict:
    headers = {"Content-Type": "application/json", "User-Agent": f"cloudsentinel-agent/{__version__}"}
    if secret:
        headers["Authorization"] = f"Bearer {secret}"
    req = urllib.request.Request(f"{server}/api{path}", json.dumps(body).encode(), headers, method="POST")
    try:
        with urllib.request.build_opener(NoRedirect).open(req, timeout=15) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raise ApiError(exc.code, "Request rejected") from exc
    except OSError as exc:
        raise ApiError(0, "Connection failed") from exc


def cmd_enroll(args: argparse.Namespace) -> int:
    server = validate_server(args.server)
    if not args.token:
        if config_path().exists():
            raise SystemExit("An enrollment already exists. Use a fresh test device.")
        args.token = getpass.getpass("Single-use enrollment token: ").strip()
        if not args.token:
            raise SystemExit("An enrollment token is required.")
    host = platform.node() or "unknown-host"
    result = post(
        server,
        "/agent/enroll",
        {
            "token": args.token,
            "device_name": args.name or host,
            "hostname": host,
            "platform": {"Darwin": "macOS"}.get(platform.system(), platform.system()),
            "platform_version": platform.platform()[:120],
            "agent_version": __version__,
        },
    )
    save_config({"server": server, "device_id": result["device_id"], "device_secret": result["device_secret"]})
    if not args.quiet:
        print(f"Enrolled as {result['device_id']}. Credentials saved to {config_path()}")
    return 0


def cmd_pair(args: argparse.Namespace) -> int:
    cfg = load_config()
    reply = post(validate_server(cfg["server"]), "/agent/pair", {}, cfg["device_secret"])
    print("Gateway pairing code (valid for 2 minutes, keep private):", reply["code"])
    return 0


def cmd_once(args: argparse.Namespace) -> int:
    print(json.dumps(collect(), indent=2))
    return 0


def cmd_run(args: argparse.Namespace, stop_event=None, *, config=None) -> int:
    stop = stop_event or Event()
    cfg = load_config() if config is None else config
    server, secret = validate_server(cfg["server"]), cfg["device_secret"]
    interval, last_posture, failures, loops = 30, 0.0, 0, 0
    while not stop.is_set():
        try:
            hb = post(server, "/agent/heartbeat", {"agent_version": __version__}, secret)
            interval = max(10, int(hb.get("next_heartbeat_seconds", 30)))
            if stop.is_set():
                break
            if time.monotonic() - last_posture >= args.posture_interval or last_posture == 0.0:
                signals = collect()
                if stop.is_set():
                    break
                post(server, "/agent/posture", signals, secret)
                last_posture = time.monotonic()
                log.info("Posture submitted")
            failures = 0
            delay = interval
        except ApiError as exc:
            if exc.status == 401:
                log.error("Credential rejected (revoked or invalid). Re-enroll. Exiting.")
                return 2
            failures += 1
            delay = min(300, interval * 2**min(failures, 4))
            log.warning("%s; retrying in %ss", exc, delay)
        loops += 1
        if args.max_loops and loops >= args.max_loops:
            return 0
        stop.wait(delay)
    return 0


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(prog="python -m agent")
    sub = parser.add_subparsers(dest="command", required=True)
    e = sub.add_parser("enroll")
    e.add_argument("--server", required=True)
    e.add_argument("--token", help="Omit to enter privately at the prompt")
    e.add_argument("--name")
    e.add_argument("--quiet", action="store_true")
    e.set_defaults(func=cmd_enroll)
    sub.add_parser("pair", help="Pair this device with a gateway login").set_defaults(func=cmd_pair)
    sub.add_parser("once", help="Print collected posture without sending").set_defaults(func=cmd_once)
    r = sub.add_parser("run")
    r.add_argument("--posture-interval", type=int, default=300)
    r.add_argument("--max-loops", type=int, default=0, help=argparse.SUPPRESS)
    r.set_defaults(func=cmd_run)
    svc = sub.add_parser("service")
    svc.add_argument("action", choices=["install", "uninstall", "start", "stop", "status"])
    svc.add_argument("--quiet", action="store_true")
    svc.set_defaults(func=service.manage)
    sub.add_parser("service-host").set_defaults(func=service.dispatch)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ApiError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
