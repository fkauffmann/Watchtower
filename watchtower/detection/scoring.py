"""Corrélation : une IP active dans plusieurs familles est plus suspecte."""
from collections import defaultdict


def correlate(alerts):
    """Augmente d'un niveau les alertes au moins moyennes des IP vues dans plusieurs familles."""
    families = defaultdict(set)
    for a in alerts:
        if a["actor_type"] == "IP" and a["severity"] >= 2:
            families[a["actor"]].add(a["family"])
    for a in alerts:
        seen = families.get(a["actor"], ())
        if a["actor_type"] == "IP" and a["severity"] >= 2 and len(seen) >= 2:
            a["severity"] = min(a["severity"] + 1, 4)
            a["explanation"] += f" IP active dans plusieurs familles : {', '.join(sorted(seen))}."
    return alerts
