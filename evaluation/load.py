"""Steady-rate load check against a running stack, using invented content only.

    python -m evaluation.load --base http://127.0.0.1:8000 --origin http://localhost:8080 --minutes 15

Point it at the API rather than the edge: the edge limits submissions per address.
"""
import argparse
import logging
import random
import threading
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import httpx

from tests.support import SCAM, picture

MIX = {"text": 60, "url": 25, "image": 15}
TARGET = {"text": 5.0, "url": 15.0, "image": 15.0}
PER_SESSION = 9


class Sessions:
    """Hands out guest cookies, replacing each before it reaches its submission quota."""

    def __init__(self, client: httpx.Client, headers: dict[str, str]):
        self.client, self.headers, self.lock = client, headers, threading.Lock()
        self.cookie, self.left = "", 0

    def take(self) -> str:
        with self.lock:
            if not self.left:
                response = self.client.post("/v1/session", headers=self.headers)
                response.raise_for_status()
                self.cookie, self.left = response.headers["set-cookie"].split(";")[0], PER_SESSION
            self.left -= 1
            return self.cookie


def submit(client: httpx.Client, sessions: Sessions, origin: dict[str, str], kind: str, image: bytes) -> tuple:
    started = time.monotonic()
    try:
        headers = {**origin, "Cookie": sessions.take(), "Idempotency-Key": uuid4().hex}
        if kind == "image":
            form = {"locale": "en", "processing_consent": "true"}
            response = client.post("/v1/assessments", headers=headers, data=form,
                                   files={"image": ("picture.png", image, "image/png")})
        else:
            body = {"kind": kind, "processing_consent": True}
            body |= {"text": SCAM} if kind == "text" else {"url": f"https://example.com/{uuid4().hex}"}
            response = client.post("/v1/assessments", headers=headers, json=body)
        if response.status_code != 202:
            return kind, f"http_{response.status_code}", 0.0
        path = f"/v1/assessments/{response.json()['assessment_id']}"
        while time.monotonic() - started < 60:
            time.sleep(0.25)
            result = client.get(path, headers=headers)
            if result.status_code == 200 and result.json()["status"] in ("completed", "partial", "failed"):
                return kind, result.json()["status"], time.monotonic() - started
        return kind, "no_result", 60.0
    except httpx.HTTPError as exc:
        return kind, type(exc).__name__, 0.0


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:8000")
    parser.add_argument("--origin", default="http://localhost:8080")
    parser.add_argument("--rate", type=float, default=1.0)
    parser.add_argument("--minutes", type=float, default=15.0)
    args = parser.parse_args()
    logging.getLogger("httpx").setLevel("WARNING")
    origin, image, rng = {"Origin": args.origin}, picture(), random.Random(1)
    kinds = rng.choices(list(MIX), list(MIX.values()), k=round(args.rate * args.minutes * 60))
    begin = time.monotonic()
    # Requests start on schedule whether or not earlier ones finished.
    with httpx.Client(base_url=args.base, timeout=20) as client, ThreadPoolExecutor(64) as pool:
        sessions, pending = Sessions(client, origin), []
        for index, kind in enumerate(kinds):
            time.sleep(max(0.0, begin + index / args.rate - time.monotonic()))
            pending.append(pool.submit(submit, client, sessions, origin, kind, image))
        results = [p.result() for p in pending]
    times, outcomes = defaultdict(list), defaultdict(Counter)
    for kind, outcome, seconds in results:
        outcomes[kind][outcome] += 1
        if outcome in ("completed", "partial"):
            times[kind].append(seconds)
    passed = True
    for kind, limit in TARGET.items():
        ranked = sorted(times[kind])
        p95 = ranked[max(0, -(-len(ranked) * 95 // 100) - 1)] if ranked else float("inf")
        passed &= p95 <= limit and len(ranked) == sum(outcomes[kind].values())
        print(f"{kind}: p95 {p95:.2f}s (target {limit:.0f}s), {dict(outcomes[kind])}")
    print("pass" if passed else "fail")
    raise SystemExit(not passed)


if __name__ == "__main__":
    main()
