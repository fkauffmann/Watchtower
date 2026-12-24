"""python -m watchtower run | reprocess AAAA-MM-JJ | purge"""
import argparse
import logging
import sys
from datetime import date

from . import config, pipeline, storage


def main() -> int:
    p = argparse.ArgumentParser(prog="watchtower")
    p.add_argument("--config", help="chemin de config.toml")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="importer et analyser les nouveaux jours")
    sub.add_parser("reprocess", help="réanalyser un jour").add_argument("day", type=date.fromisoformat)
    sub.add_parser("purge", help="supprimer les données expirées")
    args = p.parse_args()
    cfg = config.load(args.config)

    cfg.data.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", handlers=[
        logging.StreamHandler(), logging.FileHandler(cfg.data / "watchtower.log", encoding="utf-8")])
    log = logging.getLogger("watchtower")

    with pipeline.lock(cfg):
        if args.cmd == "purge":
            log.info("Jours purgés : %s", ", ".join(storage.purge(cfg)) or "aucun")
            return 0
        try:
            ok = pipeline.run(cfg, args.day.isoformat() if args.cmd == "reprocess" else None)
        except Exception:
            log.exception("Analyse interrompue")
            return 1
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
