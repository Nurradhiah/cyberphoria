import hashlib
import hmac
import html
import json
import os
from datetime import datetime, date, timedelta

import streamlit as st
import pandas as pd
import plotly.express as px
from dotenv import load_dotenv

from src.parser import parse_eml, extract_urls
from src.header_analysis import analyze_headers, get_domain
from src.bert_model import predict
from src.scoring import hybrid_score, build_reasons, context_factor
from src.indicators import sha256_hex, defang_host, analyze_urls
from src.database import (init_db, save_scan, get_scans, update_status,
                          get_scan_by_key, create_user, verify_user, list_users,
                          delete_user, set_password, ensure_admin)
from src.gmail_client import (get_service as get_gmail_service, fetch_recent_raw,
                              list_accounts, connect_account, remove_account,
                              date_query, estimate_count,
                              web_mode, get_auth_url, finish_connect)
from src.reporter import report_scan, reported_ids

load_dotenv()
st.set_page_config(page_title="CyberPhoria", page_icon="🛡️", layout="wide")
init_db()

# ---------------- look and feel (works in both light and dark mode) ----------------
# Only translucent colours and inherited text colours are used here, so the same
# CSS looks right whichever theme is selected in Streamlit's Settings menu.
st.markdown(
    """
    <style>
    .block-container { padding-top: 2rem; }

    /* sidebar: keep the theme background, add a soft teal edge */
    [data-testid="stSidebar"] {
        border-right: 1px solid rgba(99, 102, 241, .30);
        background-image: linear-gradient(rgba(99, 102, 241, .07), rgba(99, 102, 241, .07));
    }
    [data-testid="stSidebar"] [data-testid="stMetric"] {
        padding: 8px 12px;
    }
    [data-testid="stSidebar"] [data-testid="stMetricValue"] {
        font-size: 1.7rem;
    }

    /* metric cards */
    [data-testid="stMetric"] {
        background: rgba(128, 128, 128, .06);
        border: 1px solid rgba(128, 128, 128, .28);
        border-top: 3px solid #6366f1;
        border-radius: 12px;
        padding: 12px 16px;
    }
    [data-testid="stMetricLabel"] { opacity: .8; }

    /* chart panels */
    [data-testid="stPlotlyChart"] {
        border: 1px solid rgba(128, 128, 128, .28);
        border-radius: 14px;
        padding: 8px;
        background: rgba(128, 128, 128, .04);
    }

    /* source group boxes (Manual scan vs Gmail) */
    [data-testid="stVerticalBlockBorderWrapper"]:has(.cp-grp) {
        border: 1px solid rgba(128, 128, 128, .35);
        border-radius: 16px;
        padding: 6px 10px 10px 10px;
    }
    [data-testid="stVerticalBlockBorderWrapper"]:has(.grp-manual) {
        border-top: 5px solid #0ea5e9;
        background: rgba(14, 165, 233, .07);
    }
    [data-testid="stVerticalBlockBorderWrapper"]:has(.grp-gmail) {
        border-top: 5px solid #8b5cf6;
        background: rgba(139, 92, 246, .07);
    }
    .cp-grp { font-size: 17px; font-weight: 800; margin: 4px 0 8px 2px; }
    .grp-manual.cp-grp { color: #0ea5e9; }
    .grp-gmail.cp-grp { color: #8b5cf6; }

    /* page banner */
    .cp-hero {
        background: linear-gradient(120deg, #312e81 0%, #4f46e5 55%, #0ea5e9 135%);
        border-radius: 16px; padding: 26px 30px; margin-bottom: 18px; color: #fff;
        box-shadow: 0 10px 30px rgba(79, 70, 229, .25);
    }
    .cp-eyebrow { font-size: 11px; font-weight: 700; letter-spacing: 2px; opacity: .75; }
    .cp-title { font-size: 30px; font-weight: 800; margin: 4px 0; line-height: 1.2; }
    .cp-sub { font-size: 14px; opacity: .88; }

    /* buttons */
    .stButton > button, .stDownloadButton > button {
        border-radius: 10px;
        font-weight: 600;
    }
    .stButton > button[kind="primary"] {
        background: linear-gradient(90deg, #6366f1, #0ea5e9);
        border: none;
        color: white;
    }

    /* tabs, expanders, tables */
    .stTabs [data-baseweb="tab"] { font-weight: 600; }
    [data-testid="stExpander"] {
        border: 1px solid rgba(128, 128, 128, .30);
        border-radius: 12px;
    }
    [data-testid="stDataFrame"] { border-radius: 12px; overflow: hidden; }

    h1, h2, h3 { letter-spacing: .2px; }

    /* ---------- notification cards (sidebar) ---------- */
    [data-testid="stSidebar"] [data-testid="stVerticalBlockBorderWrapper"] {
        border: 1px solid rgba(128, 128, 128, .35);
        border-radius: 12px;
        background: rgba(128, 128, 128, .06);
        margin-bottom: 6px;
    }
    [data-testid="stSidebar"] [data-testid="stVerticalBlockBorderWrapper"]:has(.np-high) {
        border-left: 5px solid #ef4444;
        background: rgba(239, 68, 68, .09);
    }
    [data-testid="stSidebar"] [data-testid="stVerticalBlockBorderWrapper"]:has(.np-medium) {
        border-left: 5px solid #f59e0b;
        background: rgba(245, 158, 11, .09);
    }
    [data-testid="stSidebar"] [data-testid="stVerticalBlockBorderWrapper"]:has(.np-low) {
        border-left: 5px solid #22c55e;
        background: rgba(34, 197, 94, .09);
    }
    .np-top {
        display: flex; justify-content: space-between; align-items: center;
        margin-bottom: 6px;
    }
    .np-badge {
        font-size: 11px; font-weight: 700; letter-spacing: 1px;
        padding: 2px 9px; border-radius: 999px; color: #fff;
    }
    .np-badge.b-high { background: #ef4444; }
    .np-badge.b-medium { background: #f59e0b; }
    .np-badge.b-low { background: #22c55e; }
    .np-id { font-size: 12px; opacity: .75; font-weight: 600; }
    .np-subject {
        font-weight: 600; font-size: 13.5px; line-height: 1.3; margin: 2px 0 4px 0;
    }
    .np-meta { font-size: 12px; opacity: .75; word-break: break-all; line-height: 1.4; }
    </style>
    """,
    unsafe_allow_html=True)

COLORS = {"High": "#ef4444", "Medium": "#f59e0b", "Low": "#22c55e"}
ICONS = {"High": "🔴", "Medium": "🟠", "Low": "🟢"}
GROUPS = ["Manual scan", "Gmail"]
LEGACY_ACCOUNT = "previous login"
ADVICE = {
    "High": "🚫 Do not click any links, open attachments or reply. Report this "
            "email to IT / the security team.",
    "Medium": "⚠️ Be careful. Verify the sender through another channel before "
              "acting, and do not enter credentials from this email.",
    "Low": "✅ No strong signs of phishing, but stay alert for unexpected "
           "requests for money, passwords or urgent action.",
}


def hero(eyebrow, title, subtitle):
    """Banner shown at the top of every page."""
    st.markdown(
        f"""<div class="cp-hero"><div class="cp-eyebrow">{eyebrow}</div>
        <div class="cp-title">{title}</div>
        <div class="cp-sub">{subtitle}</div></div>""",
        unsafe_allow_html=True)


# ---------------- admin login ----------------
def login_gate():
    if st.session_state.get("auth"):
        return
    # First run: create the first admin account from the .env file
    ensure_admin(os.getenv("ADMIN_USERNAME", "admin"), os.getenv("ADMIN_PASSWORD", ""))
    _, mid, _ = st.columns([1, 1.2, 1])
    with mid:
        st.markdown(
            """<div style="text-align:center;padding-top:60px">
            <div style="font-size:64px">🛡️</div>
            <div style="font-size:34px;font-weight:800">CyberPhoria</div>
            <div style="opacity:.7;margin-bottom:20px">Admin sign in</div></div>""",
            unsafe_allow_html=True)
        if list_users().empty:
            st.error("No admin account exists. Set ADMIN_PASSWORD (and optionally "
                     "ADMIN_USERNAME) in your .env file and restart.")
            st.stop()
        username = st.text_input("Username")
        pw = st.text_input("Password", type="password")
        if st.button("Sign in", type="primary"):
            if verify_user(username, pw):
                st.session_state["auth"] = True
                st.session_state["user"] = username.strip().lower()
                st.rerun()
            else:
                st.error("Incorrect username or password")
    st.stop()


login_gate()


def handle_gmail_callback():
    """Finish the Google sign-in when Google sends the admin back with a code."""
    qp = st.query_params
    if "code" not in qp or "state" not in qp:
        return
    code, state = qp["code"], qp["state"]
    st.query_params.clear()
    st.session_state["nav_page"] = "📬 Gmail"
    try:
        email = finish_connect(code, state)
        st.session_state["toast_ok"] = f"Connected {email}"
    except Exception as e:
        st.session_state["gmail_connect_error"] = str(e)
    st.rerun()


handle_gmail_callback()

# Show a notification that was queued before a rerun
_queued = st.session_state.pop("toast", None)
if _queued:
    st.toast(_queued, icon="🚨")
_ok_msg = st.session_state.pop("toast_ok", None)
if _ok_msg:
    st.toast(_ok_msg, icon="✅")


# ---------------- helpers ----------------
def source_group(src):
    """Group a scan source as either Gmail or Manual scan (upload and paste)."""
    return "Gmail" if str(src or "").startswith("gmail") else "Manual scan"


def source_account(src):
    """Return the Gmail account a scan came from, or '' for manual scans."""
    s = str(src or "")
    if s.startswith("gmail:"):
        return s.split(":", 1)[1]
    if s == "gmail":
        return LEGACY_ACCOUNT
    if s.startswith("gmail"):
        return "Gmail add-on"
    return ""


def load_scans():
    df = get_scans()
    if not df.empty:
        df["group"] = df["source"].map(source_group)
        df["account"] = df["source"].map(source_account)
    return df


def account_filter(df, key):
    """Show an account selector for Gmail scans and filter the data frame."""
    accounts = sorted(a for a in df["account"].unique() if a)
    if not accounts:
        return df
    pick = st.selectbox("Gmail account", ["All accounts"] + accounts, key=key)
    if pick == "All accounts":
        return df
    return df[df["account"] == pick].copy()


def _pct(x):
    try:
        v = float(x)
        return f"{v:.0%}" if v == v else "n/a"
    except (TypeError, ValueError):
        return "n/a"


def alert_levels():
    """Risk levels that trigger notifications (High, plus Medium if enabled)."""
    return ["High", "Medium"] if st.session_state.get("notify_medium") else ["High"]


def show_charts(df, key):
    """Summary cards and charts for one set of scans (manual scans or one Gmail account)."""
    if df is None or len(df) == 0:
        st.info("No scans yet for this view.")
        return

    order = ["High", "Medium", "Low"]
    m = st.columns(4)
    m[0].metric("Total scanned", len(df))
    m[1].metric("🔴 High", int((df["risk_level"] == "High").sum()))
    m[2].metric("🟠 Medium", int((df["risk_level"] == "Medium").sum()))
    m[3].metric("🟢 Low", int((df["risk_level"] == "Low").sum()))

    d = df.copy()
    d["scanned_at"] = pd.to_datetime(d["scanned_at"], errors="coerce")
    d = d.dropna(subset=["scanned_at"])
    if d.empty:
        return
    d["date"] = d["scanned_at"].dt.date.astype(str)

    left, right = st.columns([2, 1])
    daily = d.groupby(["date", "risk_level"]).size().reset_index(name="count")
    left.plotly_chart(
        px.bar(daily, x="date", y="count", color="risk_level",
               color_discrete_map=COLORS, category_orders={"risk_level": order},
               title="Scans per day"),
        key=f"{key}_daily")
    right.plotly_chart(
        px.pie(d, names="risk_level", color="risk_level",
               color_discrete_map=COLORS, hole=0.5, title="Risk share"),
        key=f"{key}_pie")

    risky = d[d["risk_level"].isin(["High", "Medium"])]
    top = (risky["sender_domain"].replace("", pd.NA).dropna()
           .value_counts().head(8).reset_index())
    top.columns = ["sender_domain", "count"]
    if top.empty:
        st.caption("No High or Medium sender domains yet.")
    else:
        st.plotly_chart(
            px.bar(top.sort_values("count"), x="count", y="sender_domain",
                   orientation="h", title="Top sender domains (High and Medium)",
                   color_discrete_sequence=[COLORS["High"]]),
            key=f"{key}_domains")


# ---------------- core logic ----------------
def result_from_row(row):
    return {
        "id": int(row["id"]), "scanned_at": row["scanned_at"],
        "source": row["source"], "subject": row["subject"],
        "sender": row["sender"], "sender_domain": row["sender_domain"],
        "origin_ip": row["origin_ip"], "bert_prob": row["bert_prob"],
        "header_score": row["header_score"], "final_score": row["final_score"],
        "risk_level": row["risk_level"],
        "reasons": json.loads(row["reasons"] or "[]"),
        "checks": json.loads(row["checks"]) if row.get("checks") else None,
        "evidence_hash": row.get("evidence_hash") or "n/a",
        "urls": json.loads(row["urls"]) if row.get("urls") else [],
        "duplicate": True,
    }


def run_scan(source, subject, sender, body, raw, parsed=None):
    raw_key = (parsed or {}).get("message_id") or f"{subject}|{sender}|{body}"
    key = hashlib.sha1(raw_key.encode("utf-8", "ignore")).hexdigest()

    if not st.session_state.get("rescan", False):
        existing = get_scan_by_key(key)
        if existing:
            return result_from_row(existing)

    bert_prob = predict(f"{subject} {body}".strip())
    header = analyze_headers(parsed) if parsed else None
    header_score = header["header_score"] if header else None

    urls = parsed["urls"] if parsed else extract_urls(body)
    urls_info = analyze_urls(urls)
    sender_domain = get_domain(sender) if sender else ""

    # Context-aware: trust BERT less when the sender is authenticated and has no red flags
    factor, note = context_factor(header, sender_domain, urls_info)

    w_bert = st.session_state.get("w_bert", 0.6)
    verdict = hybrid_score(
        bert_prob * factor, header_score,
        w_bert=w_bert, w_header=1 - w_bert,
        high=st.session_state.get("t_high", 0.65),
        medium=st.session_state.get("t_med", 0.4))

    result = {
        "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "source": source,
        "subject": subject or "(no subject)",
        "sender": sender or "n/a",
        "sender_domain": sender_domain,
        "origin_ip": header["origin_ip"] if header else None,
        "bert_prob": round(bert_prob, 3),
        "header_score": header_score,
        "final_score": verdict["final_score"],
        "risk_level": verdict["risk_level"],
        "reasons": build_reasons(bert_prob, header, note),
        "checks": header["checks"] if header else None,
        "evidence_hash": sha256_hex(raw),
        "urls": urls_info,
        "message_key": key,
    }
    result["id"] = save_scan(result)
    return result


def show_summary(r):
    level = r["risk_level"]
    top = [x for x in r["reasons"] if not x.startswith("No suspicious")][:3]
    findings = "; ".join(top) if top else "no suspicious indicators were found"
    st.markdown(
        f"""<div style="border-left:6px solid {COLORS[level]};
        border:1px solid {COLORS[level]}55;border-left:6px solid {COLORS[level]};
        padding:14px 18px;background:{COLORS[level]}14;border-radius:12px;
        margin-bottom:14px">
        <b>Summary</b><br>This email is <b>{level.upper()} risk</b>
        (score {float(r['final_score']):.2f}). Main findings: {html.escape(findings)}.
        </div>""",
        unsafe_allow_html=True)


def report_box(r):
    """Optional 'Report to MCMC' action, shown only for High risk emails."""
    if r["risk_level"] != "High":
        return
    st.subheader("🚨 Report to MCMC (optional)")
    if r["id"] in reported_ids():
        st.success("This email has already been reported to MCMC (demo mailbox).")
        return
    st.caption("You decide whether to report. The report contains the sender, "
               "score, reasons, defanged links and the evidence hash. It is sent "
               "to the simulated MCMC mailbox used for the demo.")
    if st.button("Send report to MCMC", key=f"mcmc_{r['id']}"):
        with st.spinner("Sending report..."):
            ok, message = report_scan(r)
        if ok:
            st.session_state["toast"] = f"Report for scan #{r['id']} sent to MCMC"
            st.rerun()
        else:
            st.error(message)


def show_result(r):
    show_summary(r)

    left, right = st.columns([1, 2])
    with left:
        color = COLORS[r["risk_level"]]
        st.markdown(
            f"""<div style="background:linear-gradient(135deg,{color},{color}cc);
            padding:24px;border-radius:16px;color:white;text-align:center;
            box-shadow:0 8px 24px {color}55">
            <div style="font-size:14px;opacity:.9;letter-spacing:2px">RISK LEVEL</div>
            <div style="font-size:44px;font-weight:800">{r['risk_level'].upper()}</div>
            <div style="font-size:18px">Score {r['final_score']:.2f}</div></div>""",
            unsafe_allow_html=True)
    with right:
        c1, c2, c3 = st.columns(3)
        c1.metric("BERT probability", f"{r['bert_prob']:.0%}")
        hs = r["header_score"]
        c2.metric("Header risk", f"{hs:.0%}" if hs is not None and hs == hs else "n/a")
        c3.metric("Origin IP", r["origin_ip"] or "n/a")
        st.progress(min(float(r["final_score"]), 1.0), text="Overall risk")
        st.caption(f"Scan #{r['id']} · From: {r['sender']} · Subject: {r['subject']}")
        if r.get("duplicate"):
            st.caption("ℹ️ Already scanned before, so this is the saved result. "
                       "Tick 'Re-scan' in the sidebar settings to analyse it again.")

    {"High": st.error, "Medium": st.warning, "Low": st.success}[r["risk_level"]](
        ADVICE[r["risk_level"]])

    report_box(r)

    st.subheader("Why was this flagged?")
    for reason in r["reasons"]:
        icon = "✅" if reason.startswith("No suspicious") else "⚠️"
        st.markdown(f"- {icon} {reason}")

    if r["checks"]:
        with st.expander("Full header analysis"):
            st.dataframe(
                [{"Check": c["check"],
                  "Triggered": "⚠️ Yes" if c["triggered"] else "No",
                  "Detail": c["detail"]} for c in r["checks"]],
                hide_index=True)

    # ----- security additions -----
    st.subheader("🧾 Indicators of compromise (IOCs)")
    iocs = []
    if r["sender_domain"]:
        iocs.append(defang_host(r["sender_domain"]))
    if r["origin_ip"]:
        iocs.append(defang_host(r["origin_ip"]))
    iocs += [u["defanged"] for u in r["urls"]]
    if iocs:
        st.caption("Defanged so they cannot be clicked by accident. "
                   "Use the copy icon to copy the list.")
        st.code("\n".join(iocs), language=None)
    else:
        st.caption("No indicators found in this email.")

    if r["urls"]:
        st.markdown("**Link analysis**")
        st.dataframe(
            [{"Link": u["defanged"],
              "Red flags": "; ".join(u["flags"]) if u["flags"] else "None found"}
             for u in r["urls"]],
            hide_index=True)

    st.markdown("**Evidence integrity**")
    st.code(r["evidence_hash"], language=None)
    st.caption(f"SHA-256 of the original email · scanned at {r['scanned_at']}")


# ---------------- pages ----------------
def notify_manual(r):
    """Pop-up for a manual scan result that reaches an alert level."""
    if r["risk_level"] in alert_levels() and not r.get("duplicate"):
        st.toast(f"{r['risk_level']} risk email: {str(r['subject'])[:50]}", icon="🚨")


def page_scan():
    hero("SCAN", "Scan an email",
         "Upload an .eml file or paste the text. CyberPhoria combines the message "
         "content with its header checks and explains the result.")
    tab_up, tab_paste = st.tabs(["📎 Upload .eml", "📝 Paste text"])

    with tab_up:
        f = st.file_uploader("Upload an .eml file", type=["eml"])
        if f and st.button("Scan email", type="primary", key="scan_eml"):
            raw = f.getvalue()
            parsed = parse_eml(raw)
            with st.spinner("Analysing email..."):
                st.session_state["last"] = run_scan(
                    "eml upload", parsed["subject"], parsed["from"],
                    parsed["body"], raw, parsed)
            notify_manual(st.session_state["last"])

    with tab_paste:
        text = st.text_area("Paste the email content here", height=200)
        if st.button("Scan text", type="primary", key="scan_text") and text.strip():
            with st.spinner("Analysing email..."):
                st.session_state["last"] = run_scan(
                    "pasted text", "(pasted text)", "", text,
                    text.encode("utf-8"))
            notify_manual(st.session_state["last"])
        st.caption("Pasted text has no headers, so only the content is analysed.")

    if "last" in st.session_state:
        st.divider()
        show_result(st.session_state["last"])

    # ----- summary and charts for manual scans only -----
    st.divider()
    st.subheader("📊 Manual scan summary")
    st.caption("Emails scanned here by upload or paste. Gmail scans are shown on the Gmail page.")
    all_df = load_scans()
    manual = all_df[all_df["group"] == "Manual scan"] if not all_df.empty else all_df
    show_charts(manual, "manual")


def _email_tab(rs, level, key):
    """One Gmail results tab for a single risk level."""
    if not rs:
        st.info(f"No {level} emails in this sync.")
        return
    st.dataframe(
        [{"From": r["sender"], "Subject": r["subject"],
          "BERT": _pct(r["bert_prob"]), "Header": _pct(r["header_score"]),
          "Score": round(float(r["final_score"]), 2),
          "New": "Yes" if not r.get("duplicate") else "No"} for r in rs],
        hide_index=True)
    labels = [f"#{r['id']} · {str(r['subject'])[:70]}" for r in rs]
    pick = st.selectbox("Open full result", labels, key=f"gm_pick_{key}")
    show_result(rs[labels.index(pick)])


def page_gmail():
    hero("GMAIL", "Scan your inbox",
         "Connect your own Gmail account (read-only), choose a date range, and "
         "CyberPhoria scans the emails in that range. Emails already scanned are skipped.")

    # ----- 1. accounts -----
    _err = st.session_state.pop("gmail_connect_error", None)
    if _err:
        st.error(f"Could not connect: {_err}")
    accounts = list_accounts()
    legacy = (not accounts) and os.path.exists("token.json")

    a1, a2, a3 = st.columns([3, 1, 1])
    acct = None
    if accounts:
        acct = a1.selectbox("Gmail account", accounts, key="gm_acct")
    elif legacy:
        a1.info("Using the previous saved login (token.json). "
                "Connect an account to replace it.")
    else:
        a1.info("No Gmail account connected yet. Press Connect Gmail.")

    if web_mode():
        # Hosted app: send the admin to Google, which returns here with a code
        try:
            a2.link_button("➕ Connect Gmail", get_auth_url(),
                           use_container_width=True)
        except Exception as e:
            st.error(f"Could not prepare the Google sign-in: {e}")
    elif a2.button("➕ Connect Gmail", use_container_width=True):
        try:
            with st.spinner("A browser window will open. Sign in with your Google "
                            "account and press Allow..."):
                email = connect_account()
            st.success(f"Connected {email}")
            st.rerun()
        except Exception as e:
            st.error(f"Could not connect: {e}")

    if acct and a3.button("🗑️ Remove", use_container_width=True):
        remove_account(acct)
        st.session_state.pop("gmail_results", None)
        st.rerun()

    if not accounts and not legacy:
        return

    acct_key = acct or LEGACY_ACCOUNT
    all_df = load_scans()

    # ----- 2. summary and charts for the selected account only -----
    mine = (all_df[all_df["account"] == acct_key]
            if not all_df.empty else all_df)
    st.subheader("📊 Account summary")
    st.caption(f"Everything CyberPhoria has scanned for {acct_key}")
    show_charts(mine, "gmail")

    # ----- 3. date range and limits -----
    st.divider()
    today = date.today()
    d1, d2 = st.columns([2, 1])
    rng = d1.date_input("Date range", (today - timedelta(days=30), today),
                        max_value=today, key="gm_range")
    n = d2.number_input("Max emails per sync", 1, 200, 50,
                        help="Keeps scanning fast. Roughly 1 to 2 seconds per email.")

    if not isinstance(rng, (tuple, list)) or len(rng) != 2:
        st.info("Pick both a start date and an end date.")
        return
    query = date_query(rng[0], rng[1])

    b1, b2 = st.columns([1, 1])
    if b1.button("🔢 Count emails in range"):
        try:
            est = estimate_count(get_gmail_service(acct), query)
            st.info(f"About {est} emails between {rng[0]} and {rng[1]}. "
                    f"Only the latest {int(n)} will be scanned.")
        except Exception as e:
            st.error(f"Could not count: {e}")

    if b2.button("🔄 Sync and scan", type="primary"):
        try:
            service = get_gmail_service(acct)
            with st.spinner("Reading emails from Gmail..."):
                emails = fetch_recent_raw(service, max_results=int(n), query=query)
            if not emails:
                st.session_state.pop("gmail_results", None)
                st.warning("No emails found in this date range.")
            else:
                source = f"gmail:{acct}" if acct else "gmail"
                prog = st.progress(0.0, text="Scanning...")
                results = []
                for i, (gid, raw) in enumerate(emails):
                    parsed = parse_eml(raw)
                    results.append(run_scan(source, parsed["subject"], parsed["from"],
                                            parsed["body"], raw, parsed))
                    prog.progress((i + 1) / len(emails),
                                  text=f"Scanning {i + 1} of {len(emails)}")
                prog.empty()
                st.session_state["gmail_results"] = results
                st.session_state["gmail_meta"] = {
                    "account": acct_key, "start": rng[0], "end": rng[1]}

                # Queue a notification, shown after the rerun
                levels = alert_levels()
                flagged_new = [r for r in results
                               if r["risk_level"] in levels and not r.get("duplicate")]
                if flagged_new:
                    st.session_state["toast"] = (
                        f"{len(flagged_new)} new {'/'.join(levels)} risk email(s) "
                        f"found in {acct_key}")
                else:
                    st.session_state["toast"] = (
                        f"Sync finished. No new {'/'.join(levels)} risk emails.")
                st.rerun()
        except Exception as e:
            st.error(f"Gmail sync failed: {e}")

    # ----- 4. results of the last sync (only for the selected account) -----
    results = st.session_state.get("gmail_results")
    meta = st.session_state.get("gmail_meta", {})
    if results and meta.get("account") == acct_key:
        st.divider()
        st.subheader("Last sync summary")
        st.caption(f"Account: {meta.get('account', '')} · "
                   f"{meta.get('start', '')} to {meta.get('end', '')}")

        by_level = {lvl: [r for r in results if r["risk_level"] == lvl]
                    for lvl in ["High", "Medium", "Low"]}
        new_n = sum(1 for r in results if not r.get("duplicate"))
        m = st.columns(5)
        m[0].metric("Emails scanned", len(results))
        m[1].metric("New", new_n)
        m[2].metric("🔴 High", len(by_level["High"]))
        m[3].metric("🟠 Medium", len(by_level["Medium"]))
        m[4].metric("🟢 Low", len(by_level["Low"]))

        t_high, t_med, t_low = st.tabs([
            f"🔴 High ({len(by_level['High'])})",
            f"🟠 Medium ({len(by_level['Medium'])})",
            f"🟢 Low ({len(by_level['Low'])})"])
        with t_high:
            _email_tab(by_level["High"], "High", "high")
        with t_med:
            _email_tab(by_level["Medium"], "Medium", "med")
        with t_low:
            _email_tab(by_level["Low"], "Low", "low")

    # ----- 5. review queue (selected account, one level at a time) -----
    st.divider()
    st.subheader("🚩 Review queue")
    level = st.radio("Show", ["High", "Medium"], horizontal=True, key="gm_queue_level")
    flagged = mine[(mine["risk_level"] == level)
                   & mine["status"].isin(["New", "Investigating"])].copy() \
        if len(mine) else mine
    if len(flagged) == 0:
        st.success(f"No {level} emails waiting for review.")
        return

    flagged.insert(0, "Level", flagged["risk_level"].map(ICONS))
    st.dataframe(
        flagged[["Level", "id", "scanned_at", "subject", "sender",
                 "final_score", "status"]], hide_index=True)

    c1, c2 = st.columns(2)
    scan_id = c1.selectbox("Scan ID", flagged["id"], key="gm_id")
    status = c2.selectbox("Mark as", ["Investigating", "Resolved", "False Positive"],
                          key="gm_status")
    if st.button("Save status", key="gm_save"):
        old = flagged[flagged["id"] == scan_id].iloc[0]["notes"] or ""
        update_status(int(scan_id), status, old, st.session_state.get("user", ""))
        st.rerun()


def page_history():
    hero("HISTORY", "Scan history and incidents",
         "Review every scanned email, filter by risk level and track each case "
         "until it is resolved.")
    df = load_scans()
    if df.empty:
        st.info("No scans yet. Scan an email first.")
        return

    c1, c2 = st.columns([1, 2])
    grp = c1.radio("Source", ["All"] + GROUPS, horizontal=True, key="hist_grp")
    levels = c2.multiselect("Filter by risk level", ["High", "Medium", "Low"],
                            default=["High", "Medium", "Low"])
    if grp != "All":
        df = df[df["group"] == grp]
    if grp == "Gmail":
        df = account_filter(df, "hist_acct")
    view = df[df["risk_level"].isin(levels)].copy()
    if view.empty:
        st.info("No scans match this filter.")
        return

    view.insert(0, "Level", view["risk_level"].map(ICONS))
    st.dataframe(
        view[["Level", "id", "scanned_at", "group", "account", "subject", "sender",
              "final_score", "status", "notes", "updated_by"]],
        hide_index=True)

    export = view.drop(columns=["Level", "checks", "message_key", "urls"],
                       errors="ignore")
    st.download_button("⬇️ Export history (.csv)",
                       export.to_csv(index=False).encode("utf-8"),
                       "cyberphoria_history.csv", "text/csv")

    st.subheader("Investigate and update an incident")
    c1, c2 = st.columns(2)
    scan_id = c1.selectbox("Scan ID", view["id"])
    status = c2.selectbox("Status",
                          ["New", "Investigating", "Resolved", "False Positive"])

    row = view[view["id"] == scan_id].iloc[0]
    with st.expander("Why was this flagged?"):
        for x in json.loads(row["reasons"] or "[]"):
            st.markdown(f"- {x}")

    notes = st.text_input("Admin notes")
    if st.button("Save update", type="primary"):
        update_status(int(scan_id), status, notes, st.session_state.get("user", ""))
        st.success(f"Scan #{scan_id} updated to {status}")
        st.rerun()


def page_report():
    hero("REPORT", "See the activity. Understand the risk.",
         "Explore all scans, risk levels, sender domains and open cases in one place.")
    df = load_scans()
    if df.empty:
        st.info("No scans yet. Scan an email first.")
        return

    grp = st.radio("Source", ["All"] + GROUPS, horizontal=True, key="rep_grp")
    if grp != "All":
        df = df[df["group"] == grp].copy()
        if df.empty:
            st.info(f"No {grp} scans yet.")
            return
    if grp == "Gmail":
        df = account_filter(df, "rep_acct")

    df["scanned_at"] = pd.to_datetime(df["scanned_at"], errors="coerce")
    df["final_score"] = pd.to_numeric(df["final_score"], errors="coerce")
    df = df.dropna(subset=["scanned_at"]).copy()
    if df.empty:
        st.info("No scans with a valid date yet.")
        return
    df["date"] = df["scanned_at"].dt.date

    # ---- Date filter ----
    lo, hi = df["date"].min(), df["date"].max()
    rng = st.date_input("Date range", (lo, hi), min_value=lo, max_value=hi)
    if len(rng) != 2:
        st.info("Pick an end date to continue.")
        return
    df = df[(df["date"] >= rng[0]) & (df["date"] <= rng[1])].copy()
    if df.empty:
        st.info("No scans in this date range.")
        return

    order = ["High", "Medium", "Low"]
    risky = df[df["risk_level"].isin(["High", "Medium"])]
    open_cases = int(risky["status"].isin(["New", "Investigating"]).sum())

    # ---- Summary cards ----
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total scanned", len(df))
    c2.metric("High risk", int((df["risk_level"] == "High").sum()))
    c3.metric("Medium risk", int((df["risk_level"] == "Medium").sum()))
    c4.metric("Open cases", open_cases)

    # ---- Manual scan vs Gmail ----
    if grp == "All":
        st.subheader("Manual scan vs Gmail")
        cols = st.columns(2, gap="large")
        group_style = {"Manual scan": ("manual", "📝"), "Gmail": ("gmail", "📬")}
        for col, g in zip(cols, GROUPS):
            sub = df[df["group"] == g]
            cls, icon = group_style[g]
            # One bordered box per source, so the two groups are clearly separate
            with col.container(border=True):
                st.markdown(f'<div class="cp-grp grp-{cls}">{icon} {g}</div>',
                            unsafe_allow_html=True)
                a, b, c = st.columns(3)
                a.metric("Scanned", len(sub))
                b.metric("🔴 High", int((sub["risk_level"] == "High").sum()))
                c.metric("🟠 Medium", int((sub["risk_level"] == "Medium").sum()))
        cmp_ = df.groupby(["group", "risk_level"]).size().reset_index(name="count")
        st.plotly_chart(
            px.bar(cmp_, x="group", y="count", color="risk_level", barmode="group",
                   color_discrete_map=COLORS,
                   category_orders={"risk_level": order, "group": GROUPS},
                   title="Risk levels by source"))

    # ---- Row 1: trend + share ----
    left, right = st.columns([2, 1])
    daily = df.groupby(["date", "risk_level"]).size().reset_index(name="count")
    daily["date"] = daily["date"].astype(str)
    left.plotly_chart(
        px.bar(daily, x="date", y="count", color="risk_level",
               color_discrete_map=COLORS, category_orders={"risk_level": order},
               title="Scans per day"))
    right.plotly_chart(
        px.pie(df, names="risk_level", color="risk_level",
               color_discrete_map=COLORS, hole=0.5, title="Risk share"))

    # ---- Row 2: top domains + source ----
    left, right = st.columns(2)
    top = (risky["sender_domain"].replace("", pd.NA).dropna()
           .value_counts().head(10).reset_index())
    top.columns = ["sender_domain", "count"]
    if top.empty:
        left.info("No High or Medium sender domains in this range.")
    else:
        left.plotly_chart(
            px.bar(top.sort_values("count"), x="count", y="sender_domain",
                   orientation="h", title="Top sender domains (High and Medium)",
                   color_discrete_sequence=[COLORS["High"]]))

    src = df["source"].fillna("unknown").value_counts().reset_index()
    src.columns = ["source", "count"]
    right.plotly_chart(
        px.bar(src, x="source", y="count", title="Where the scans came from",
               color_discrete_sequence=["#0ea5e9"]))

    # ---- Row 3: case status + score distribution ----
    left, right = st.columns(2)
    stat = risky["status"].fillna("New").value_counts().reset_index()
    stat.columns = ["status", "count"]
    if stat.empty:
        left.info("No High or Medium cases in this range.")
    else:
        left.plotly_chart(
            px.bar(stat, x="status", y="count",
                   title="Status of High and Medium cases",
                   color_discrete_sequence=["#8b5cf6"]))
    right.plotly_chart(
        px.histogram(df, x="final_score", color="risk_level", nbins=20,
                     color_discrete_map=COLORS,
                     category_orders={"risk_level": order},
                     title="Final score distribution"))

    # ---- Raw data + CSV ----
    export = df.drop(columns=["date", "checks", "message_key", "urls"],
                     errors="ignore")
    with st.expander("Raw scan data"):
        st.dataframe(export, hide_index=True)
    st.download_button("⬇️ Download CSV", export.to_csv(index=False).encode("utf-8"),
                       "cyberphoria_scans.csv", "text/csv")


def page_users():
    hero("USERS", "User accounts",
         "Every admin has their own login, so each status change is recorded "
         "against the person who made it.")
    me = st.session_state.get("user", "")
    users = list_users()

    st.subheader("Current admins")
    st.dataframe(users, hide_index=True)

    st.subheader("➕ Add an admin")
    with st.form("add_user", clear_on_submit=True):
        u = st.text_input("Username")
        p1 = st.text_input("Password (at least 8 characters)", type="password")
        p2 = st.text_input("Confirm password", type="password")
        if st.form_submit_button("Create account", type="primary"):
            if p1 != p2:
                st.error("Passwords do not match.")
            else:
                ok, msg = create_user(u, p1)
                if ok:
                    st.session_state["toast_ok"] = msg
                    st.rerun()
                else:
                    st.error(msg)

    names = list(users["username"])
    st.subheader("🔑 Reset a password")
    with st.form("reset_pw", clear_on_submit=True):
        who = st.selectbox("Account", names)
        np1 = st.text_input("New password (at least 8 characters)", type="password")
        if st.form_submit_button("Update password"):
            ok, msg = set_password(who, np1)
            if ok:
                st.session_state["toast_ok"] = msg
                st.rerun()
            else:
                st.error(msg)

    st.subheader("🗑️ Delete an account")
    others = [n for n in names if n != me]
    if not others:
        st.caption("There are no other accounts to delete. You cannot delete "
                   "the account you are signed in with.")
    else:
        victim = st.selectbox("Account to delete", others, key="del_user")
        if st.button("Delete account"):
            ok, msg = delete_user(victim)
            if ok:
                st.session_state["toast_ok"] = msg
                st.rerun()
            else:
                st.error(msg)


# ---------------- sidebar ----------------
with st.sidebar:
    st.markdown(
        """<div style="text-align:center;padding:6px 0 2px 0">
        <div style="font-size:44px">🛡️</div>
        <div style="font-size:26px;font-weight:800;letter-spacing:1px;
             background:linear-gradient(90deg,#6366f1,#0ea5e9);
             -webkit-background-clip:text;-webkit-text-fill-color:transparent">CyberPhoria</div>
        <div style="font-size:12px;opacity:.7">Context-aware phishing detection</div>
        </div>""", unsafe_allow_html=True)
    st.divider()

    st.caption(f"👤 Signed in as **{st.session_state.get('user', '')}**")
    page = st.radio("Navigate",
                    ["🔍 Scan email", "📬 Gmail", "📜 History & incidents",
                     "📊 Report", "👥 User accounts"],
                    key="nav_page",
                    label_visibility="collapsed")
    st.divider()

    notif_box = st.container()     # filled in after the page runs, so it is always fresh
    st.divider()
    summary_box = st.container()   # filled in after the page runs, so it is always fresh
    st.divider()

    st.markdown("**System status**")
    model_local = os.path.exists("models/bert_phishing")
    st.caption(f"🟢 DistilBERT model "
               f"({'local' if model_local else 'Hugging Face'})")
    st.caption("🟢 Header analysis engine")
    st.caption("🟢 Database connected")

    with st.expander("⚙️ Detection settings"):
        st.slider("BERT weight (header weight = 1 - BERT)", 0.0, 1.0, 0.6, 0.05,
                  key="w_bert")
        st.slider("High-risk threshold", 0.5, 0.95, 0.65, 0.05, key="t_high")
        st.slider("Medium-risk threshold", 0.1, 0.45, 0.4, 0.05, key="t_med")
        st.checkbox("Re-scan emails already in history", key="rescan")
        st.checkbox("Notify for Medium risk too", key="notify_medium")
        st.caption("Applies to new scans. Pasted text always uses BERT only.")

    st.divider()
    if st.button("Log out"):
        st.session_state.clear()
        st.rerun()
    st.caption("Final Year Project · Network & Security")

# ---------------- run the selected page ----------------
if page.startswith("🔍"):
    page_scan()
elif page.startswith("📬"):
    page_gmail()
elif page.startswith("📜"):
    page_history()
elif page.startswith("👥"):
    page_users()
else:
    page_report()

# ---------------- notifications (after the page, so they are up to date) ----------------
with notif_box:
    seen = st.session_state.setdefault("seen_alerts", set())
    df_n = load_scans()
    if df_n.empty:
        unseen = df_n
    else:
        already_reported = reported_ids()
        # Both manual and Gmail scans can raise an alert
        unseen = df_n[df_n["risk_level"].isin(alert_levels())
                      & (df_n["status"] == "New")
                      & ~df_n["id"].isin(seen)
                      & ~df_n["id"].isin(already_reported)]

    st.markdown(f"**🔔 Notifications ({len(unseen)})**")
    if len(unseen) == 0:
        st.caption("No new alerts")
    else:
        for _, row in unseen.head(5).iterrows():
            rid = int(row["id"])
            lvl = row["risk_level"]
            origin = row["account"] or "Manual scan"
            when = str(row["scanned_at"])[:16]
            # One bordered card per alert, coloured by risk level
            with st.container(border=True):
                st.markdown(
                    f"""<div class="np-card np-{lvl.lower()}">
                    <div class="np-top">
                      <span class="np-badge b-{lvl.lower()}">{lvl.upper()}</span>
                      <span class="np-id">Scan #{rid} · {float(row['final_score']):.2f}</span>
                    </div>
                    <div class="np-subject">{html.escape(str(row['subject'])[:70])}</div>
                    <div class="np-meta">From: {html.escape(str(row['sender'])[:60])}<br>
                    {html.escape(origin)} · {html.escape(when)}</div>
                    </div>""",
                    unsafe_allow_html=True)
                b1, b2 = st.columns(2)
                if lvl == "High":
                    if b1.button("🚨 Report", key=f"nr_{rid}", use_container_width=True):
                        ok, msg = report_scan(result_from_row(row))
                        if ok:
                            seen.add(rid)
                            st.session_state["toast"] = f"Report for scan #{rid} sent to MCMC"
                            st.rerun()
                        else:
                            st.error(msg)
                if b2.button("Dismiss", key=f"nd_{rid}", use_container_width=True):
                    seen.add(rid)
                    st.rerun()
        if len(unseen) > 5:
            st.caption(f"...and {len(unseen) - 5} more")
        if st.button("Mark all as seen", key="seen_btn", use_container_width=True):
            seen.update(int(i) for i in unseen["id"])
            st.rerun()
        st.caption("Reporting to MCMC is optional.")

# ---------------- live summary (scoped to the current page) ----------------
with summary_box:
    df_all = load_scans()

    # Decide which scans the summary covers
    if df_all.empty:
        scope_df, scope_label = df_all, "All scans"
    elif page.startswith("🔍"):
        scope_df = df_all[df_all["group"] == "Manual scan"]
        scope_label = "Manual scans"
    elif page.startswith("📬"):
        sel = st.session_state.get("gm_acct")
        if sel:
            scope_df = df_all[df_all["account"] == sel]
            scope_label = sel
        else:
            scope_df = df_all[df_all["group"] == "Gmail"]
            scope_label = "Gmail"
    else:
        scope_df, scope_label = df_all, "All scans"

    st.markdown("**Live summary**")
    st.caption(scope_label)

    if scope_df.empty:
        total = today_n = high_n = open_n = 0
    else:
        today_s = datetime.now().strftime("%Y-%m-%d")
        total = len(scope_df)
        today_n = int((scope_df["scanned_at"].str[:10] == today_s).sum())
        high_n = int((scope_df["risk_level"] == "High").sum())
        open_n = int((scope_df["risk_level"].isin(["High", "Medium"])
                      & scope_df["status"].isin(["New", "Investigating"])).sum())

    a, b = st.columns(2)
    a.metric("Total scans", total)
    b.metric("Today", today_n)
    c, d = st.columns(2)
    c.metric("🔴 High", high_n)
    d.metric("Open cases", open_n)

    # Manual vs Gmail split only makes sense when looking at everything
    if scope_label == "All scans" and not df_all.empty:
        e, f = st.columns(2)
        e.metric("Manual", int((df_all["group"] == "Manual scan").sum()))
        f.metric("Gmail", int((df_all["group"] == "Gmail").sum()))