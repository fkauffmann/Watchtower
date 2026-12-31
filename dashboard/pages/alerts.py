"""Page Alertes : liste filtrable, détail d'une alerte, suivi et création d'exceptions.

Le détail s'affiche quand une ligne est sélectionnée. Il permet de changer le statut, de commenter,
d'investiguer ou de copier l'IP, et de créer une exception qui classe l'alerte en faux positif."""
import json
from datetime import date, timedelta

import common as c
import pandas as pd
import streamlit as st

from watchtower import storage

st.title("Alertes")
df = c.alerts()
if df.empty:
    st.info("Aucune alerte.")
    st.stop()

# --- Filtres ; par défaut, seules les alertes ouvertes sont affichées.
f1, f2, f3, f4, f5 = st.columns(5)
status = f1.multiselect("Statut", c.STATUSES, default=["nouvelle", "en cours"])
sev = f2.multiselect("Sévérité", [4, 3, 2, 1], default=[4, 3, 2, 1], format_func=c.ICONS.get)
family = f3.multiselect("Famille", sorted(df["family"].unique()), placeholder="Toutes")
days = f4.multiselect("Jour", sorted(df["day"].unique(), reverse=True), placeholder="Tous")
site = f5.multiselect("Site", c.sites(), format_func=c.site_label, placeholder="Tous")
view = c.on_sites(df, site)
view = view[view["status"].isin(status) & view["severity"].isin(sev)]
if family:
    view = view[view["family"].isin(family)]
if days:
    view = view[view["day"].isin(days)]
view = view.reset_index(drop=True)
st.caption(f"{len(view)} alerte(s) sur {len(df)}")

# --- Liste des alertes
table = pd.DataFrame({
    "Sévérité": view["severity"].map(c.ICONS), "Jour": view["day"], "Alerte": view["title"],
    "Source": view["actor"], "Type": view["actor_type"], "Sites": view["site_list"].map(c.site_text),
    "Requêtes": view["hits"],
    "Réponses 2xx": view["successes"], "Statut": view["status"], "Commentaire": view["comment"]})
event = st.dataframe(table, hide_index=True, on_select="rerun", selection_mode="single-row", height=320)
if not event.selection.rows or event.selection.rows[0] >= len(view):
    st.info("Sélectionnez une alerte pour voir son détail.")
    st.stop()

# --- Détail de l'alerte sélectionnée
a = view.iloc[event.selection.rows[0]]
alert_id = int(a["id"])
st.subheader(f"{c.ICONS[a['severity']]} · {a['title']}")
st.text(f"{a['actor_type']} : {a['actor']}")
st.text(f"Site(s) : {c.site_text(a['site_list'])}")
st.text(a["explanation"])
first, last = c.local(pd.Series([a["first_seen"], a["last_seen"]]))
st.text(f"De {first:%d/%m/%Y %H:%M:%S} à {last:%d/%m/%Y %H:%M:%S} (heure locale)")

# Les exemples sont effacés après la durée de rétention des événements.
samples = pd.DataFrame(json.loads(a["samples"]))
if samples.empty:
    st.caption("Requêtes exemples supprimées à la fin de la rétention.")
else:
    st.caption("Requêtes exemples (réponses 2xx en premier)")
    samples["ts"] = c.local(samples["ts"])
    st.dataframe(samples.rename(columns={
        "ts": "Heure", "site": "Site", "ip": "IP", "method": "Méthode", "path": "URL", "query": "Paramètres",
        "status": "Code", "username": "Utilisateur", "ua": "User-Agent"}), hide_index=True)
if a["actor_type"] == "IP":
    with st.container(horizontal=True):
        if st.button("🔎 Investiguer cette IP"):
            c.open_ip(a["actor"])
        c.copy_button("📋 Copier cette IP", a["actor"], key=f"copy_ip_{alert_id}")

# Un script est identifié par son site suivi de son URL.
script_site = a["site_list"][0] if a["actor_type"] == "Script" and a["site_list"] else None
script_path = a["actor"][len(script_site or ""):] if a["actor_type"] == "Script" else ""
# --- Suivi et exception
left, right = st.columns(2)
with left.form(f"status_{alert_id}"):
    st.markdown("**Suivi**")
    new_status = st.selectbox("Statut", c.STATUSES, index=c.STATUSES.index(a["status"]))
    comment = st.text_area("Commentaire", a["comment"])
    if st.form_submit_button("Enregistrer"):
        with storage.db(c.cfg()) as con:
            con.execute("UPDATE alerts SET status=?, comment=? WHERE id=?", (new_status, comment, alert_id))
        st.rerun()
with right.form(f"exception_{alert_id}"):
    st.markdown("**Créer une exception** et classer l'alerte en faux positif")
    ip = st.text_input("IP (`10.0.*` accepté, vide = toutes)", a["actor"] if a["actor_type"] == "IP" else "")
    path = st.text_input("URL (`/api/*` accepté, vide = toutes)", script_path)
    targets = [None, *c.sites()]
    site = st.selectbox("Site", targets, index=targets.index(script_site) if script_site in targets else 0,
                        format_func=lambda s: "Tous les sites" if s is None else c.site_label(s))
    every_rule = st.checkbox("Appliquer à toutes les règles")
    reason = st.text_input("Motif (obligatoire)")
    expires = st.date_input("Expire le (vide = jamais)", date.today() + timedelta(days=90), min_value=date.today())
    if st.form_submit_button("Créer l'exception"):
        if not (ip.strip() or path.strip()):
            st.error("Précisez une IP ou une URL : sinon la règle entière serait désactivée.")
        elif not reason.strip():
            st.error("Le motif est obligatoire.")
        else:
            with storage.db(c.cfg()) as con:
                storage.add_exception(con, None if every_rule else a["rule"], ip, path, reason,
                                      expires.isoformat() if expires else None, site)
                con.execute("UPDATE alerts SET status='faux positif', comment=? WHERE id=?",
                            (a["comment"] or reason, alert_id))
            st.rerun()
    st.caption("Prise en compte à la prochaine analyse, ou avec `python -m watchtower reprocess AAAA-MM-JJ`.")
