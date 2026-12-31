"""Page Santé : état de la collecte par site, historique des imports, purge et gestion des exceptions.

Signale les imports en échec, les jours sans log et les volumes anormalement bas."""
import common as c
import pandas as pd
import streamlit as st

from watchtower import pipeline, storage

st.title("Santé")
cfg = c.cfg()
health = storage.health(cfg)
# --- Problèmes de collecte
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

# --- Tableau par site
st.subheader("Sites")
st.dataframe(pd.DataFrame([{
    "Site": c.site_label(s["site"]), "Dernier jour reçu": s["last"], "Événements conservés": s["events"],
    "Jours manquants": len(s["missing"]), "Jours à volume bas": len(s["low"])} for s in health["sites"]]), hide_index=True)

# --- Imports et exceptions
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
           "L'analyse quotidienne ne supprime jamais les logs sources.")


@st.dialog("Purger les anciennes données")
def confirm_purge():
    """Montre ce qui sera supprimé et exige une confirmation explicite."""
    limit = pipeline.purge_limit()
    old = pipeline.old_data(cfg, limit)
    if not (old["logs"] or old["days"] or old["alerts"] or old["imports"]):
        st.info("Aucune donnée à supprimer.")
        return
    st.text(f"Seront supprimés, avant le {limit[8:]}/{limit[5:7]}/{limit[:4]} :\n"
            f"- {len(old['logs'])} log(s) IIS source(s), {old['size'] / 1e6:.1f} Mo\n"
            f"- {len(old['days'])} jour(s) d'événements\n"
            f"- {old['alerts']} alerte(s), avec leur suivi\n"
            f"- {old['imports']} import(s) dans l'historique")
    st.text(f"Dossier des logs IIS : {cfg.incoming}")
    st.warning("Suppression définitive : ces fichiers ne passent pas par la corbeille.")
    sure = st.checkbox("Je confirme la suppression définitive")
    if st.button("Supprimer définitivement", type="primary", disabled=not sure):
        try:
            with pipeline.lock(cfg):
                failed = pipeline.purge_old(cfg, limit)
        except SystemExit as e:  # une analyse est en cours
            st.error(str(e))
            return
        st.cache_data.clear()
        st.session_state["purge_failed"] = failed
        st.rerun()


# --- Purge manuelle
st.subheader("Purge")
st.caption(f"Supprime les données et les logs IIS sources de plus de {pipeline.PURGE_MONTHS} mois.")
if st.button("🗑️ Purger les anciennes données"):
    confirm_purge()
if "purge_failed" in st.session_state:
    failed = st.session_state.pop("purge_failed")
    if failed:
        st.error(f"Purge incomplète : {len(failed)} élément(s) impossible(s) à supprimer.")
        st.text("\n".join(failed))
    else:
        st.success("Purge terminée.")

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
