"""Analyse quotidienne : import, détection, purge."""
import hashlib
import logging
import msvcrt
from contextlib import contextmanager
from datetime import datetime, timezone

from . import storage
from .detection import behavior, scoring, signatures
from .detection.engine import SCRIPT_RE, open_context
from .sources import iis

log = logging.getLogger("watchtower")


@contextmanager
def lock(cfg):
    """Empêche deux analyses simultanées ; libéré par Windows même après un arrêt brutal."""
    cfg.data.mkdir(parents=True, exist_ok=True)
    with open(cfg.data / "run.lock", "a+") as f:
        f.seek(0)
        try:
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            raise SystemExit("Une analyse est déjà en cours.")
        try:
            yield
        finally:
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)


def pending(cfg, force_day=None):
    """Fichiers à importer : jours UTC terminés, dans la rétention, nouveaux ou modifiés."""
    today, start = datetime.now(timezone.utc).date().isoformat(), storage.retention_start(cfg)
    with storage.db(cfg) as con:
        done = {r["file"]: (r["size"], r["mtime"])
                for r in con.execute("SELECT * FROM imports WHERE status='ok'")}
    found = []
    for path in cfg.incoming.rglob("*.log"):
        day = iis.file_day(path)
        if not day or not start <= day < today:
            continue
        name, stat = path.relative_to(cfg.incoming).as_posix(), path.stat()
        if day == force_day or done.get(name) != (stat.st_size, stat.st_mtime_ns):
            found.append((day, name, path, stat))
    return sorted(found, key=lambda x: x[:2])


def parquet_path(cfg, day, name):
    return cfg.events / f"day={day}" / f"{hashlib.sha1(name.encode()).hexdigest()[:12]}.parquet"


def forget_moved(cfg, name, path, stat):
    """Si ce fichier était déjà importé sous un autre nom, supprime l'ancien import pour éviter les doublons."""
    with storage.db(cfg) as con:
        for old in con.execute("SELECT * FROM imports WHERE size=? AND mtime=? AND file<>?",
                               (stat.st_size, stat.st_mtime_ns, name)).fetchall():
            if old["file"].rpartition("/")[2] == path.name and not (cfg.incoming / old["file"]).exists():
                storage.move_file(cfg, con, old, name, parquet_path(cfg, old["day"], old["file"]))
                log.info("%s : déplacé vers %s", old["file"], name)


def import_file(cfg, day, name, path, stat) -> bool:
    target, site = parquet_path(cfg, day, name), storage.site_of(name)
    forget_moved(cfg, name, path, stat)
    try:
        res, status, error = iis.convert(path, target, site), "ok", None
        if not res["events"]:
            status, error = "erreur", "Aucun événement lisible"
    except Exception as e:
        log.exception("Import impossible : %s", name)
        res, status, error = {"lines": 0, "events": 0, "rejected": 0}, "erreur", f"{type(e).__name__}: {e}"
    with storage.db(cfg) as con:
        con.execute("INSERT OR REPLACE INTO imports(file, day, size, mtime, lines, events, rejected, "
                    "status, error, finished_at, site) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (name, day, stat.st_size, stat.st_mtime_ns, res["lines"], res["events"], res["rejected"],
                     status, error, storage.now(), site))
    log.info("%s : %s, %d événements, %d rejets", name, status, res["events"], res["rejected"])
    return status == "ok"


def detect(cfg, day):
    files = storage.day_files(cfg, [day])
    if not files:
        return
    scripts = storage.query_events(cfg, [day], f"""
        SELECT DISTINCT site, regexp_extract(lower(path), '{SCRIPT_RE}', 1) AS p FROM ev
        WHERE status BETWEEN 200 AND 299""")
    with storage.db(cfg) as con:
        con.executemany("INSERT INTO known_scripts VALUES(?,?) ON CONFLICT(path) DO UPDATE "
                        "SET first_seen=min(first_seen, excluded.first_seen)", [(s + p, day) for s, p in zip(scripts["site"], scripts["p"]) if p])
        new = [r["path"] for r in con.execute("SELECT path FROM known_scripts WHERE first_seen=?", (day,))]
        history_days = {r["site"]: r["n"] for r in con.execute(
            "SELECT site, count(DISTINCT day) AS n FROM imports WHERE status='ok' AND day<? GROUP BY site", (day,))}
        exceptions = storage.active_exceptions(con)
    history = storage.day_files(cfg, [d for d in storage.available_days(cfg) if d < day])
    ctx = open_context(cfg, day, files, exceptions, new, history_days, history)
    try:
        alerts = scoring.correlate(signatures.run(ctx) + behavior.run(ctx))
    finally:
        ctx.con.close()
    with storage.db(cfg) as con:
        storage.save_alerts(con, day, alerts)
    log.info("%s : %d alertes", day, len(alerts))


def run(cfg, force_day=None) -> bool:
    """Retourne False si au moins un import a échoué."""
    ok, days = True, set()
    if not cfg.incoming.is_dir():
        raise SystemExit(f"Répertoire introuvable : {cfg.incoming}")
    for site in cfg.sites:
        if not (cfg.incoming / site).is_dir():
            log.warning("Site configuré sans dossier correspondant : %s", site)
    for day, name, path, stat in pending(cfg, force_day):
        if import_file(cfg, day, name, path, stat):
            days.add(day)
        else:
            ok = False
    if force_day and storage.day_files(cfg, [force_day]):
        days.add(force_day)
    for day in sorted(days):
        detect(cfg, day)
    for day in storage.purge(cfg):
        log.info("%s : événements purgés", day)
    return ok
