"""Outils communs aux tests : génération de lignes de log IIS et environnement isolé (`env`)."""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from watchtower import config, pipeline, storage  # noqa: E402

FIELDS = ("date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) "
          "cs(Referer) sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken")


def day(ago=1):
    """Date UTC d'il y a `ago` jours, au format AAAA-MM-JJ."""
    return (datetime.now(timezone.utc).date() - timedelta(days=ago)).isoformat()


def line(d, sec=0, path="/default.aspx", query="-", method="GET", status=200, ip="198.51.100.1", user="-",
         sub=0, win32=0, ua="Mozilla/5.0", ref="https://example.test/", size=1000, taken=50, start="10:00:00"):
    """Une ligne de log IIS, dans l'ordre de FIELDS, `sec` secondes après `start`."""
    t = datetime.fromisoformat(f"{d} {start}") + timedelta(seconds=sec)
    return (f"{t:%Y-%m-%d %H:%M:%S} 192.0.2.1 {method} {path} {query} 443 {user} {ip} {ua} {ref} "
            f"{status} {sub} {win32} {size} 300 {taken}")


@pytest.fixture
def env(tmp_path):
    """Environnement isolé : run(lignes) écrit un log, l'analyse et renvoie {(règle, acteur): alerte}."""
    cfg = config.load(ROOT / "config.toml")
    cfg.incoming, cfg.data = tmp_path / "in", tmp_path / "data"
    cfg.incoming.mkdir()

    class Env:
        def __init__(self):
            self.cfg = cfg

        def write(self, d, lines, fields=FIELDS, site=""):
            (cfg.incoming / site).mkdir(parents=True, exist_ok=True)
            p = cfg.incoming / site / f"u_ex{d[2:4]}{d[5:7]}{d[8:10]}.log"
            p.write_text("\n".join(["#Version: 1.0", f"#Fields: {fields}", *lines]) + "\n", encoding="utf-8")
            return p

        def alerts(self):
            with storage.db(cfg) as con:
                return {(r["rule"], r["actor"]): dict(r) for r in con.execute("SELECT * FROM alerts")}

        def run(self, lines, d=None):
            self.write(d or day(), lines)
            assert pipeline.run(cfg)
            return self.alerts()

    return Env()
