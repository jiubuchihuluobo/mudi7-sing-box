"""Compare the four real outbounds, including connection setup, from a LAN host."""
import socket
import time
import direct_speed
import live


def measure(choose, original, expected):
    order = ["HY2-IPv6", "REALITY-IPv4", "HY2-IPv4", "REALITY-IPv6"]
    peer = socket.gethostbyname("speed.cloudflare.com")
    records = []
    try:
        for n in range(5):
            for tag in order[n % 4:] + order[:n % 4]:
                choose(tag)
                time.sleep(.35)
                record = {"round":n + 1, "tag":tag}
                try:
                    start = time.monotonic()
                    assert live.trace(4) == expected[4]
                    record["trace_ms"] = round((time.monotonic()-start)*1000)
                    speed,digest = direct_speed.transfer(peer, "speed.cloudflare.com",
                                                            "/__down?bytes=524288", 524288)
                    record["rate_mbps"] = speed
                    record["body_sha256_prefix"] = digest
                except Exception as e:
                    record["failure"] = type(e).__name__
                records.append(record)
                print(tag, n+1, record.get("trace_ms"), record.get("rate_mbps"), record.get("failure","ok"), flush=True)
    finally:
        choose(original)
    return records
