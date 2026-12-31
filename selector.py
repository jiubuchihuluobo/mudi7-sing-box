"""Manage LA02 over a local SSH forward. Never accepts a remote API URL."""
import argparse
import http.client
import json
from pathlib import Path
import tarfile


def request(conn, key, choice=None):
    headers = {"Authorization": "Bearer " + key, "Content-Type": "application/json"}
    payload = json.dumps({"name": choice}) if choice else None
    conn.request("PUT" if choice else "GET", "/proxies/LA02", body=payload, headers=headers)
    res = conn.getresponse()
    data = res.read()
    if res.status not in (200, 204):
        raise ValueError(f"API returned {res.status}, check tunnel and bundle")
    return json.loads(data) if data else None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--choose")
    opts = parser.parse_args()
    with tarfile.open(opts.bundle, "r:gz") as archive:
        entry = archive.getmember("mudi-sb/config.json")
        if not entry.isfile() or entry.size > 1_000_000:
            raise ValueError("Invalid bundle")
        cfg = json.load(archive.extractfile(entry))
    token = cfg["experimental"]["clash_api"]["secret"]
    conn = http.client.HTTPConnection("127.0.0.1", 19090, timeout=5)
    try:
        state = request(conn, token)
        if opts.choose:
            if opts.choose not in state["all"]:
                raise ValueError("Unknown node")
            request(conn, token, opts.choose)
            state = request(conn, token)
            if state["now"] != opts.choose:
                raise ValueError("Selection was not retained")
        print("LA02", state["now"])
        print("Available", ", ".join(state["all"]))
    finally:
        conn.close()


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError, tarfile.TarError, http.client.HTTPException) as exc:
        raise SystemExit(f"Selector error: {exc}")
