"""Redis carries job references only. Losing it delays work; PostgreSQL still knows every job."""

import os
from uuid import UUID

import redis

POOLS = {"text": "text", "url": "text", "image": "media"}


class Queue:
    def __init__(self, url: str | None = None, prefix: str = "proofsentry"):
        self.redis = redis.Redis.from_url(url or os.environ["REDIS_URL"], socket_timeout=10, socket_connect_timeout=3)
        self.prefix = prefix

    def publish(self, detector_key: str, job_id: UUID) -> None:
        self.redis.lpush(f"{self.prefix}:{POOLS[detector_key]}", str(job_id))

    def receive(self, pool: str, wait: float = 2) -> UUID | None:
        item = self.redis.brpop([f"{self.prefix}:{pool}"], timeout=wait)
        if item is None:
            return None
        try:
            return UUID(item[1].decode("ascii"))
        except ValueError:
            return None
