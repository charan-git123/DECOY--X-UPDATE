import sqlite3
from pathlib import Path

from flask import current_app

from .util import now

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, source TEXT NOT NULL,
  asset TEXT NOT NULL, event_type TEXT NOT NULL, severity TEXT NOT NULL,
  score INTEGER NOT NULL, reason TEXT NOT NULL, factors TEXT NOT NULL,
  details TEXT NOT NULL, canary_id TEXT);
CREATE INDEX IF NOT EXISTS ix_events_source_ts ON events(source, ts);
CREATE INDEX IF NOT EXISTS ix_events_canary ON events(canary_id);
CREATE INDEX IF NOT EXISTS ix_events_type ON events(event_type);
CREATE TABLE IF NOT EXISTS recommendations(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, source TEXT NOT NULL,
  score INTEGER NOT NULL, reason TEXT NOT NULL, ufw TEXT NOT NULL, iptables TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', reviewed_ts TEXT, event_id INTEGER);
CREATE INDEX IF NOT EXISTS ix_recs_source_status ON recommendations(source, status);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, ref TEXT NOT NULL, action TEXT NOT NULL,
  note TEXT, actor TEXT);
CREATE INDEX IF NOT EXISTS ix_audit_ref ON audit(ref);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL,
  role TEXT NOT NULL, created_ts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS honey_users(
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, note TEXT, created_ts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS canary_tokens(
  id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT UNIQUE NOT NULL, kind TEXT NOT NULL,
  label TEXT NOT NULL, created_by TEXT, created_ts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS intel(ip TEXT PRIMARY KEY, data TEXT NOT NULL, fetched_ts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS decoys(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, seed TEXT NOT NULL, ip TEXT,
  status TEXT NOT NULL, created_ts TEXT NOT NULL, burned_ts TEXT, reason TEXT);
"""


def conn():
    c = sqlite3.connect(current_app.config["DB_PATH"], timeout=5)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c


def init_db():
    Path(current_app.config["DB_PATH"]).parent.mkdir(parents=True, exist_ok=True)
    c = conn()
    try:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(SCHEMA)
    finally:
        c.close()


def q(sql, args=()):
    c = conn()
    try:
        return [dict(r) for r in c.execute(sql, args).fetchall()]
    finally:
        c.close()


def x(sql, args=()):
    c = conn()
    try:
        with c:
            return c.execute(sql, args).lastrowid
    finally:
        c.close()


def audit(ref, action, note="", actor="system"):
    x("INSERT INTO audit(ts,ref,action,note,actor) VALUES(?,?,?,?,?)", (now(), ref, action, note, actor))
