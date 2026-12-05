"""Burn & rebuild. Uses the docker CLI via argv lists (never a shell). Backend 'noop' only records the action.
Run the monitor on the host (or a small host-side agent) for the docker backend: do NOT mount the docker
socket into an internet-adjacent container."""
import ipaddress
import re
import secrets
import subprocess
from datetime import datetime, timedelta, timezone

from . import db
from .util import now

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
PUBLISH_RE = re.compile(r"^((\d{1,3}\.){3}\d{1,3}:)?\d{1,5}:\d{1,5}$")
ENV_FILE_RE = re.compile(r"^[A-Za-z0-9_./][A-Za-z0-9_./-]{0,200}$")


def plan(cfg, seed, ip=None):
    name, nets = cfg["DECOY_NAME"], [n.strip() for n in cfg["DECOY_NETWORKS"].split(",") if n.strip()]
    if not nets:
        raise ValueError("DECOY_NETWORKS must name at least one network")
    for v in [name, cfg["DECOY_IMAGE"], *nets]:
        if not NAME_RE.match(v):
            raise ValueError(f"unsafe docker identifier: {v!r}")
    if not PUBLISH_RE.match(cfg["DECOY_PUBLISH"]):
        raise ValueError(f"unsafe port mapping: {cfg['DECOY_PUBLISH']!r}")
    if not ENV_FILE_RE.match(cfg["DECOY_ENV_FILE"]):
        raise ValueError(f"unsafe env file path: {cfg['DECOY_ENV_FILE']!r}")
    if not re.fullmatch(r"[A-Za-z0-9]{1,64}", seed):
        raise ValueError("seed must be alphanumeric")
    run = ["docker", "run", "-d", "--name", name, "--restart", "no", "--read-only", "--tmpfs", "/tmp",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--pids-limit", "64",
           "--memory", "128m", "--cpus", "0.5", "--network", nets[0]]
    if ip:
        run += ["--ip", str(ipaddress.ip_address(ip))]
    run += ["-p", cfg["DECOY_PUBLISH"], "--env-file", cfg["DECOY_ENV_FILE"], "-e", f"DECOY_SEED={seed}", cfg["DECOY_IMAGE"]]
    return [["docker", "rm", "-f", name], run] + [["docker", "network", "connect", n, name] for n in nets[1:]]


def _run(argv):
    subprocess.run(argv, check=True, capture_output=True, timeout=60)


def _next_ip(cfg, prev):
    pool = [p.strip() for p in cfg["DECOY_IP_POOL"].split(",") if p.strip()]
    pool = [p for p in pool if not prev or p != prev[0].get("ip")]
    return pool[0] if pool else None


def current():
    return db.q("SELECT * FROM decoys WHERE status='active' ORDER BY id DESC LIMIT 1")


def ensure_initial(cfg):
    """Record the decoy started by docker compose so idle sweeps work from the first session."""
    if not db.q("SELECT 1 FROM decoys LIMIT 1"):
        db.x("INSERT INTO decoys(name,seed,ip,status,created_ts) VALUES(?,?,?,?,?)",
             (cfg["DECOY_NAME"], "launch", None, "active", now()))


def burn_and_rebuild(cfg, reason, actor="system", runner=_run):
    prev = current()
    seed, ip = secrets.token_hex(8), _next_ip(cfg, prev)
    if cfg["LIFECYCLE_BACKEND"] == "docker":
        try:
            remove, *create = plan(cfg, seed, ip)
            try:
                runner(remove)
            except Exception:
                pass
            for argv in create:
                runner(argv)
        except Exception as e:
            db.audit("lifecycle", "rebuild_failed", str(e)[:200], actor)
            raise RuntimeError("docker rebuild failed; see audit log") from e
    if prev:
        db.x("UPDATE decoys SET status='burned', burned_ts=?, reason=? WHERE id=?", (now(), reason[:200], prev[0]["id"]))
    did = db.x("INSERT INTO decoys(name,seed,ip,status,created_ts) VALUES(?,?,?,?,?)",
               (cfg["DECOY_NAME"], seed, ip, "active", now()))
    db.audit(f"decoy:{did}", "burn_and_rebuild", f"{reason} (backend={cfg['LIFECYCLE_BACKEND']})", actor)
    return did


def on_block_approved(cfg, rid, actor):
    """Failures are already written to the audit log by burn_and_rebuild."""
    if not cfg.get("AUTO_BURN_ON_APPROVE"):
        return False
    try:
        burn_and_rebuild(cfg, f"block recommendation {rid} approved", actor)
        return True
    except RuntimeError:
        return False


def idle_sweep(cfg, runner=_run, clock=None):
    """Burn the decoy once a session has gone quiet for IDLE_BURN_MIN minutes."""
    cur = current()
    if not cur:
        return False
    last = db.q("SELECT MAX(ts) m FROM events WHERE ts>=? AND asset NOT LIKE 'Canary %'",
                (cur[0]["created_ts"],))[0]["m"]
    if not last:
        return False
    t = clock or datetime.now(timezone.utc)
    if t - datetime.fromisoformat(last) < timedelta(minutes=cfg["IDLE_BURN_MIN"]):
        return False
    burn_and_rebuild(cfg, "session idle, tainted decoy replaced", "system", runner)
    return True
