import pandas as pd
import plotly.express as px
import streamlit as st

from src.database import get_scans

st.set_page_config(page_title="Report - CyberPhoria", layout="wide")
st.title("Report")

df = get_scans()
if df.empty:
    st.info("No scan data yet.")
    st.stop()

df["scanned_at"] = pd.to_datetime(df["scanned_at"], errors="coerce")
df["final_score"] = pd.to_numeric(df["final_score"], errors="coerce")

RISK_COLORS = {"High": "#d62828", "Medium": "#f77f00", "Low": "#2a9d8f"}

# ---- Kad ringkasan ----
c1, c2, c3, c4 = st.columns(4)
c1.metric("Total scanned", len(df))
c2.metric("High risk", int((df["risk_level"] == "High").sum()))
c3.metric("Medium risk", int((df["risk_level"] == "Medium").sum()))
c4.metric("Avg. final score", f"{df['final_score'].mean():.2f}")

# ---- Graf: bilangan scan ikut risk level ----
counts = (df["risk_level"].value_counts()
          .reindex(["High", "Medium", "Low"]).fillna(0).reset_index())
counts.columns = ["risk_level", "count"]
st.plotly_chart(
    px.bar(counts, x="risk_level", y="count", color="risk_level",
           color_discrete_map=RISK_COLORS, title="Scans by risk level")
)

# ---- Raw data + CSV ----
with st.expander("Raw scan data"):
    st.dataframe(df, hide_index=True)
st.download_button("Download CSV", df.to_csv(index=False).encode("utf-8"),
                   file_name="cyberphoria_scans.csv", mime="text/csv")