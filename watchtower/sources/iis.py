"""Parseur des logs IIS au format W3C étendu vers Parquet.

L'ordre des colonnes vient de la ligne #Fields, qui peut changer en cours de fichier.
Les lignes illisibles sont comptées comme rejets, sans interrompre l'import."""
import os
import re
import time
from datetime import date
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote_plus

import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.parquet as pq

FILE_RE = re.compile(r"u_ex(\d{2})(\d{2})(\d{2})(?:_x)?\.log$", re.I)
UNICODE_RE = re.compile(r"%u([0-9a-f]{4})", re.I)
COMMENT_RE = re.compile(r"/\*.*?\*/")
# Lignes converties à la fois, pour limiter la mémoire utilisée.
BATCH = 100_000

# Champs IIS -> colonnes Parquet, par type.
TEXT = {
    "s-ip": "server_ip", "cs-method": "method", "cs-uri-stem": "path", "cs-uri-query": "query",
    "cs-username": "username", "c-ip": "ip", "cs(User-Agent)": "ua", "cs(Referer)": "referer",
    "cs-host": "host",
}
INTS = {
    "s-port": "port", "sc-status": "status", "sc-substatus": "substatus",
    "sc-win32-status": "win32", "sc-bytes": "sc_bytes", "cs-bytes": "cs_bytes",
    "time-taken": "time_taken",
}
# Sans ces champs, les lignes sont rejetées.
REQUIRED = {"date", "time", "c-ip", "cs-method", "cs-uri-stem", "sc-status"}
SCHEMA = pa.schema([("ts", pa.timestamp("s"))] + [(c, pa.string()) for c in TEXT.values()]
                   + [(c, pa.int64()) for c in INTS.values()]
                   + [("site", pa.string()), ("decoded", pa.string())])


def file_day(path: Path) -> str | None:
    """Jour d'un log d'après son nom (u_exAAMMJJ.log), ou None si le nom n'est pas reconnu."""
    m = FILE_RE.search(path.name)
    try:
        return date(2000 + int(m[1]), int(m[2]), int(m[3])).isoformat() if m else None
    except ValueError:
        return None


@lru_cache(maxsize=200_000)
def normalize(path: str, query: str | None) -> str:
    """URL en minuscules, décodée jusqu'à 3 fois, sans commentaires SQL."""
    s = f"{path}?{query}" if query else path
    for _ in range(3):
        if "%" not in s and "+" not in s:
            break
        decoded = unquote_plus(UNICODE_RE.sub(lambda m: chr(int(m[1], 16)), s), errors="replace")
        # Les surrogates isolés (%ud800) ne sont pas encodables en UTF-8.
        decoded = decoded.encode("utf-8", "replace").decode("utf-8")
        if decoded == s:
            break
        s = decoded
    return COMMENT_RE.sub(" ", s.replace("\x00", "")).lower()


def _table(rows, fields, site):
    """Convertit des lignes découpées en table ; écarte celles sans date ou statut valides."""
    cols = dict(zip(fields, zip(*rows)))
    n = len(rows)
    out = {"ts": pc.strptime(pa.array([f"{d} {t}" for d, t in zip(cols["date"], cols["time"])]),
                             format="%Y-%m-%d %H:%M:%S", unit="s", error_is_null=True)}
    for src, dst in TEXT.items():
        out[dst] = pa.array([None if v == "-" else v for v in cols[src]] if src in cols else [None] * n, pa.string())
    for src, dst in INTS.items():
        out[dst] = pa.array([int(v) if v.isascii() and v.isdigit() and len(v) < 19 else None for v in cols[src]]
                            if src in cols else [None] * n, pa.int64())
    queries = cols.get("cs-uri-query") or ["-"] * n
    out["decoded"] = pa.array([normalize(p, None if q == "-" else q)
                               for p, q in zip(cols["cs-uri-stem"], queries)], pa.string())
    out["site"] = pa.array([site] * n, pa.string())
    table = pa.table([out[f.name] for f in SCHEMA], schema=SCHEMA)
    return table.filter(pc.and_(pc.is_valid(table["ts"]), pc.is_valid(table["status"])))


def _replace(tmp: Path, target: Path):
    """Remplacement atomique ; réessaie si le dashboard lit le fichier (verrou Windows)."""
    for attempt in range(20):
        try:
            return os.replace(tmp, target)
        except PermissionError:
            if attempt == 19:
                raise
            time.sleep(0.5)


def convert(src: Path, target: Path, site: str = "") -> dict:
    """Convertit un fichier log. Retourne le nombre de lignes, d'événements et de rejets."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".tmp")
    lines = events = 0
    fields, rows = None, []
    try:
        with open(src, encoding="utf-8", errors="replace", newline="\n") as f, \
                pq.ParquetWriter(tmp, SCHEMA, compression="zstd") as writer:

            def flush():
                """Écrit les lignes en attente dans le fichier Parquet."""
                nonlocal events
                if rows:
                    table = _table(rows, fields, site)
                    writer.write_table(table)
                    events += table.num_rows
                    rows.clear()

            for line in f:
                line = line.rstrip("\r\n")
                if line.startswith("#"):
                    if line.startswith("#Fields:"):
                        flush()
                        fields = line[8:].split()
                        if not REQUIRED <= set(fields):
                            fields = None
                    continue
                if not line:
                    continue
                lines += 1
                if fields is None:
                    continue
                parts = line.split(" ")
                if len(parts) == len(fields):
                    rows.append(parts)
                    if len(rows) >= BATCH:
                        flush()
            flush()
        _replace(tmp, target)
    finally:
        tmp.unlink(missing_ok=True)
    return {"lines": lines, "events": events, "rejected": lines - events}
