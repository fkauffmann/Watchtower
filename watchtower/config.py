"""Chargement de config.toml, ou du fichier désigné par WATCHTOWER_CONFIG.

Les chemins de la section [paths] sont relatifs au fichier de configuration."""
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@dataclass
class Config:
    """Configuration chargée ; `sites` contient les réglages propres à certains sites."""

    incoming: Path
    data: Path
    rules: Path
    general: dict
    detection: dict
    sites: dict = field(default_factory=dict)

    def site(self, name: str) -> dict:
        """Réglages de détection d'un site : [detection] complété par [sites."nom"]."""
        return {**self.detection, **self.sites.get(name, {})}

    @property
    def events(self) -> Path:
        """Dossier des événements Parquet."""
        return self.data / "events"

    @property
    def db(self) -> Path:
        """Fichier SQLite."""
        return self.data / "watchtower.db"


def load(path=None) -> Config:
    """Charge `path`, sinon WATCHTOWER_CONFIG, sinon config.toml à la racine du projet."""
    path = Path(path or os.environ.get("WATCHTOWER_CONFIG") or ROOT / "config.toml")
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    base = path.resolve().parent
    return Config(
        **{k: base / raw["paths"][k] for k in ("incoming", "data", "rules")},
        general=raw["general"], detection=raw["detection"], sites=raw.get("sites", {}),
    )
