"""Page Investigation IP : toute l'activité d'une adresse sur la période choisie.

L'IP est saisie ici ou transmise par une autre page via common.open_ip(). Affiche les chiffres clés,
les alertes, la chronologie, les sites, les URL, les User-Agents et les dernières requêtes."""
import altair as alt
import common as c
import pandas as pd
import streamlit as st

st.title("Investigation IP")
ip = st.text_input("Adresse IP", st.session_state.get("ip", "")).strip()
if not ip:
    st.info("Saisissez une IP, ou ouvrez-la depuis une alerte.")
    st.stop()
st.session_state["ip"] = ip
days = c.period("ip_days")

# --- Chiffres clés
s = c.events(days, """SELECT count(*) AS n, count(DISTINCT path) AS paths, count(DISTINCT ua) AS uas,
    count(*) FILTER (status >= 400) AS errors, coalesce(sum(sc_bytes), 0) / 1e6 AS mb,
    count(DISTINCT username) AS users FROM ev WHERE ip = ?""", [ip]).iloc[0]
if not s["n"]:
    st.warning("Aucune requête de cette IP sur la période.")
    st.stop()
values = [("Requêtes", f"{int(s['n']):,}".replace(",", " ")), ("URL distinctes", int(s["paths"])),
          ("Erreurs 4xx/5xx", f"{s['errors'] / s['n']:.0%}"), ("Mo envoyés", f"{s['mb']:.1f}"),
          ("User-Agents", int(s["uas"])), ("Comptes", int(s["users"]))]
for col, (label, value) in zip(st.columns(6), values):
    col.metric(label, value, border=True)

# --- Alertes de cette IP, toutes périodes confondues
df = c.alerts()
df = df[df["actor"] == ip]
st.subheader(f"Alertes ({len(df)})")
if len(df):
    st.dataframe(pd.DataFrame({"Sévérité": df["severity"].map(c.ICONS), "Jour": df["day"], "Alerte": df["title"],
                               "Sites": df["site_list"].map(c.site_text),
                               "Explication": df["explanation"], "Statut": df["status"]}), hide_index=True)

# --- Requêtes par heure
st.subheader("Chronologie")
hours = c.events(days, "SELECT date_trunc('hour', ts) AS h, count(*) AS n, count(*) FILTER (status >= 400) AS err "
                       "FROM ev WHERE ip = ? GROUP BY 1 ORDER BY 1", [ip]).copy()
hours["h"] = c.local(hours["h"])
hours["fin"] = hours["h"] + pd.Timedelta(hours=1)
st.altair_chart(alt.Chart(hours, height=220).mark_bar(color=c.SERIES).encode(
    x=alt.X("h:T", title=None, axis=alt.Axis(format="%d/%m %Hh")), x2="fin:T", y=alt.Y("n:Q", title="Requêtes par heure"), y2=alt.datum(0),
    tooltip=[alt.Tooltip("h:T", title="Heure", format="%d/%m %H:%M"), alt.Tooltip("n:Q", title="Requêtes"),
             alt.Tooltip("err:Q", title="Erreurs")]))

# --- Répartition des requêtes
st.subheader("Sites visités")
per_site = c.events(days, """SELECT site AS "Site", count(*) AS "Requêtes", count(DISTINCT path) AS "URL distinctes",
    count(*) FILTER (status >= 400) AS "Erreurs" FROM ev WHERE ip = ? GROUP BY site ORDER BY 2 DESC""", [ip]).copy()
per_site["Site"] = per_site["Site"].map(c.site_label)
st.dataframe(per_site, hide_index=True)

left, right = st.columns([2, 1])
left.subheader("URL les plus demandées")
left.dataframe(c.events(days, """SELECT site || path AS "URL", count(*) AS "Requêtes",
    string_agg(DISTINCT status::VARCHAR, ', ') AS "Codes" FROM ev WHERE ip = ? GROUP BY site, path
    ORDER BY 2 DESC LIMIT 100""", [ip]), hide_index=True)
right.subheader("Codes de réponse")
right.dataframe(c.events(days, """SELECT status AS "Code", method AS "Méthode", count(*) AS "Requêtes"
    FROM ev WHERE ip = ? GROUP BY ALL ORDER BY 3 DESC""", [ip]), hide_index=True)
st.subheader("User-Agents")
st.dataframe(c.events(days, """SELECT ua AS "User-Agent", count(*) AS "Requêtes" FROM ev WHERE ip = ?
    GROUP BY ua ORDER BY 2 DESC LIMIT 50""", [ip]), hide_index=True)
# --- Détail des 500 dernières requêtes
st.subheader("Dernières requêtes")
last = c.events(days, """SELECT ts AS "Heure", site AS "Site", method AS "Méthode", path AS "URL", query AS "Paramètres",
    status AS "Code", time_taken AS "Durée (ms)", username AS "Utilisateur", referer AS "Referer"
    FROM ev WHERE ip = ? ORDER BY ts DESC LIMIT 500""", [ip]).copy()
last["Heure"] = c.local(last["Heure"])
last["Site"] = last["Site"].map(c.site_label)
st.dataframe(last, hide_index=True)
