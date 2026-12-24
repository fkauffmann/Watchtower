"""Règles par signature, définies dans rules/iis_signatures.yaml."""
import re

import yaml

from .engine import collect

TARGETS = {
    "url": "decoded",
    "ua": "lower(replace(coalesce(ua, ''), '+', ' '))",
    "headers": "lower(replace(concat_ws(chr(10), ua, referer), '+', ' '))",
    "all": "concat_ws(chr(10), decoded, lower(replace(concat_ws(chr(10), ua, referer), '+', ' ')))",
    "method": "lower(method)",
}


def load_rules(path) -> list[dict]:
    rules = yaml.safe_load(path.read_text(encoding="utf-8"))
    for r in rules:
        if not re.fullmatch(r"[a-z0-9_]+", r["id"]) or r["target"] not in TARGETS or r["severity"] not in (1, 2, 3, 4):
            raise ValueError(f"Règle invalide : {r['id']}")
    return rules


def run(ctx):
    alerts = []
    for r in load_rules(ctx.cfg.rules):
        alerts += collect(ctx, r["id"], r["family"], r["title"], r["severity"],
                          f"regexp_matches({TARGETS[r['target']]}, ?)",
                          ["|".join(f"(?:{p})" for p in r["patterns"])],
                          success_raises=r["success_raises"])
    return alerts
