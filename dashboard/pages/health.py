import common as c
import pandas as pd
import streamlit as st

from watchtower import storage

st.title("Santé")
cfg = c.cfg()
health = storage.health(cfg)
for e in health["errors"]:
    st.error("Import en échec")
    st.text(f"{e['file']} : {e['error']}")
for s in health["sites"]:
    if s["missing"] or s["low"]:
        st.warning("Problème de collecte")
        st.text(c.site_label(s["site"])
                + (f"\nJours sans log : {', '.join(s['missing'])}" if s["missing"] else "")
                + (f"\nVolume inférieur à 30 % de la médiane : {', '.join(s['low'])}" if s["low"] else ""))
if health["ok"]:
    st.success("Collecte complète, aucun problème détecté.")

st.subheader("Sites")
st.dataframe(pd.DataFrame([{
    "Site": c.site_label(s["site"]), "Dernier jour reçu": s["last"], "Événements conservés": s["events"],
    "Jours manquants": len(s["missing"]), "Jours à volume bas": len(s["low"])} for s in health["sites"]]), hide_index=True)

with storage.db(cfg) as con:
    imports = pd.read_sql_query(
        """SELECT day AS "Jour", file AS "Fichier", round(size / 1e6, 1) AS "Mo", events AS "Événements",
           rejected AS "Rejets", status AS "Statut", finished_at AS "Terminé (UTC)" FROM imports
           ORDER BY day DESC, file""", con)
    exceptions = con.execute("SELECT * FROM exceptions ORDER BY id DESC").fetchall()
    active = {r["id"] for r in storage.active_exceptions(con)}
st.subheader("Imports")
st.dataframe(imports, hide_index=True)
st.caption(f"Événements conservés {cfg.general['event_retention_days']} jours. "
           "Watchtower ne supprime jamais les logs sources.")

st.subheader(f"Exceptions ({len(active)} active(s))")
if not exceptions:
    st.caption("Aucune. Une exception se crée depuis le détail d'une alerte.")
for e in exceptions:
    text, button = st.columns([6, 1])
    text.text(f"{'' if e['id'] in active else '[EXPIRÉE] '}Règle : {e['rule'] or 'toutes'} | IP : {e['ip'] or 'toutes'} | "
              f"URL : {e['path'] or 'toutes'} | site : {'tous' if e['site'] is None else c.site_label(e['site'])} | "
              f"expire : {e['expires'] or 'jamais'}\nMotif : {e['reason']}")
    if button.button("Supprimer", key=f"del_{e['id']}"):
        with storage.db(cfg) as con:
            con.execute("DELETE FROM exceptions WHERE id=?", (e["id"],))
        st.rerun()
