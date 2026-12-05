"""Tiny in-process publish/subscribe used for the dashboard's Server-Sent Events stream.
A slow or vanished browser can never block event capture: full queues drop messages."""
import json
import queue
import threading

_subscribers = set()
_lock = threading.Lock()
QUEUE_SIZE = 100
MAX_SUBSCRIBERS = 50


def subscribe():
    q = queue.Queue(maxsize=QUEUE_SIZE)
    with _lock:
        if len(_subscribers) >= MAX_SUBSCRIBERS:
            return None
        _subscribers.add(q)
    return q


def unsubscribe(q):
    with _lock:
        _subscribers.discard(q)


def publish(name, data):
    message = f"event: {name}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"
    with _lock:
        targets = list(_subscribers)
    for q in targets:
        try:
            q.put_nowait(message)
        except queue.Full:
            pass


def listen(q, heartbeat=15):
    """Generator of SSE frames; heartbeats let the server notice closed connections."""
    try:
        yield "retry: 3000\n\n"
        while True:
            try:
                yield q.get(timeout=heartbeat)
            except queue.Empty:
                yield ": ping\n\n"
    finally:
        unsubscribe(q)


def subscriber_count():
    with _lock:
        return len(_subscribers)
