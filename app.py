import os
import uuid
import json
import html
from datetime import datetime
import requests
import pandas as pd
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go
from dotenv import load_dotenv

from security.context import UserContext
from database.database import get_logs as get_local_logs, init_db

load_dotenv()
init_db()

# =====================================================
# 1. PAGE CONFIG & THEME TOKENS
# =====================================================
st.set_page_config(
    page_title="PromptShield | AI Security Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

API_URL = os.getenv("PROMPTSHIELD_API_URL", "http://127.0.0.1:8000").rstrip("/")
CYAN, BLUE, PURPLE, GREEN, ORANGE, RED = "#16C8FF", "#2B8CFF", "#8B5CF6", "#00E096", "#FFAA2B", "#FF4769"

if "session_id" not in st.session_state:
    st.session_state["session_id"] = f"sess_{uuid.uuid4().hex[:8]}"
if "local_contexts" not in st.session_state:
    st.session_state["local_contexts"] = {}

# =====================================================
# 2. CUSTOM CYBER GLASSMORPHISM CSS
# =====================================================
st.markdown("""
<style>
@import url('https://googleapis.com');
html, body, [class*="css"] { font-family: 'Inter', sans-serif; }

.stApp {
    background:
        radial-gradient(circle at 85% 5%, rgba(28, 78, 156, 0.35) 0%, transparent 42%),
        radial-gradient(circle at 12% 95%, rgba(88, 38, 158, 0.28) 0%, transparent 40%),
        #070C1A;
    color: #F1F6FF;
}
.block-container { max-width: 1650px; padding: 1.2rem 1.8rem 2rem; }
h1, h2, h3 { color: #F1F6FF !important; font-weight: 800 !important; letter-spacing: -0.5px; }
p, label, span { color: #C4D2E8; }

/* SIDEBAR */
[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #091022 0%, #0B1228 100%);
    border-right: 1px solid #1E3256;
}
[data-testid="stSidebar"] div[role="radiogroup"] { gap: 8px; }
[data-testid="stSidebar"] div[role="radiogroup"] label {
    background: rgba(18, 30, 56, 0.65); border: 1px solid #223860;
    border-radius: 11px; padding: 11px 14px; font-weight: 600; transition: 0.2s ease;
}
[data-testid="stSidebar"] div[role="radiogroup"] label:hover {
    background: #182C52; border-color: #2B8CFF; transform: translateX(3px);
}

/* KPI METRIC CARDS */
.kpi-card {
    background: linear-gradient(145deg, rgba(20, 35, 66, 0.92), rgba(13, 22, 43, 0.96));
    border: 1px solid #263F6B; border-radius: 16px; padding: 18px 20px;
    box-shadow: 0 10px 28px rgba(2, 8, 23, 0.6); transition: 0.2s ease;
}
.kpi-card:hover { transform: translateY(-3px); border-color: #3B82F6; }
.kpi-top { display: flex; align-items: center; gap: 14px; }
.kpi-icon-box {
    width: 48px; height: 48px; border-radius: 12px; display: flex;
    align-items: center; justify-content: center; font-size: 22px; flex-shrink: 0;
}
.kpi-title { font-size: 13px; color: #A9BDD9; font-weight: 600; }
.kpi-num { font-size: 30px; font-weight: 800; color: #FFFFFF; line-height: 1.15; margin-top: 2px; }
.kpi-bottom { display: flex; justify-content: space-between; align-items: center; margin-top: 14px; }
.kpi-delta { font-size: 12px; font-weight: 700; }

/* DASHBOARD PANELS */
.dash-panel {
    background: linear-gradient(155deg, rgba(18, 31, 58, 0.9), rgba(12, 21, 41, 0.95));
    border: 1px solid #243C66; border-radius: 16px; padding: 18px 20px;
    margin-bottom: 16px; box-shadow: 0 10px 30px rgba(2, 8, 23, 0.55);
}
.panel-header {
    display: flex; align-items: center; justify-content: space-between;
    font-size: 16px; font-weight: 700; color: #F1F6FF; margin-bottom: 10px;
}
.live-pill {
    display: inline-flex; align-items: center; gap: 6px; padding: 5px 12px;
    border-radius: 20px; font-size: 12px; font-weight: 700;
    background: rgba(0, 224, 150, 0.14); color: #00E096; border: 1px solid rgba(0, 224, 150, 0.4);
}

/* RECENT SECURITY ACTIVITY TABLE */
.sec-table { width: 100%; border-collapse: collapse; margin-top: 6px; }
.sec-table th {
    text-align: left; font-size: 12px; color: #8FA6C9; font-weight: 600;
    padding: 9px 10px; border-bottom: 1px solid #223860;
}
.sec-table td {
    font-size: 12.5px; color: #E2ECFC; padding: 10px 10px;
    border-bottom: 1px solid rgba(34, 56, 96, 0.55);
}
.sec-table tr:hover td { background: rgba(34, 59, 102, 0.35); }
.pill-allow { background: rgba(0, 224, 150, 0.16); color: #00E096; border: 1px solid #00E09655; padding: 3px 10px; border-radius: 6px; font-weight: 700; font-size: 11px; }
.pill-warn { background: rgba(255, 170, 43, 0.16); color: #FFAA2B; border: 1px solid #FFAA2B55; padding: 3px 10px; border-radius: 6px; font-weight: 700; font-size: 11px; }
.pill-high { background: rgba(139, 92, 246, 0.18); color: #A78BFA; border: 1px solid #8B5CF655; padding: 3px 10px; border-radius: 6px; font-weight: 700; font-size: 11px; }
.pill-block { background: rgba(255, 71, 105, 0.16); color: #FF4769; border: 1px solid #FF476955; padding: 3px 10px; border-radius: 6px; font-weight: 700; font-size: 11px; }

/* INPUTS & BUTTONS */
.stTextArea textarea, .stTextInput input {
    background: #0F1B33 !important; color: #FFF !important;
    border: 1px solid #2A4470 !important; border-radius: 10px !important;
}
.stButton button {
    background: linear-gradient(95deg, #1D6FE8, #6D4AFF); color: #FFF !important;
    border: 1px solid #3B82F6; border-radius: 10px; font-weight: 700;
}
footer { visibility: hidden; }
hr { border-color: #1F3459 !important; }
</style>
""", unsafe_allow_html=True)

# =====================================================
# 3. DATA & BACKEND HELPERS (OPTIMIZED FOR ZERO LAG)
# =====================================================
@st.cache_data(ttl=30)
def check_backend_online() -> bool:
    try:
        return requests.get(API_URL, timeout=0.25).ok
    except requests.exceptions.RequestException:
        return False

@st.cache_data(ttl=3)
def fetch_logs(backend_online: bool) -> pd.DataFrame:
    if backend_online:
        try:
            resp = requests.get(f"{API_URL}/logs", timeout=2)
            resp.raise_for_status()
            data = resp.json()
            if isinstance(data, dict):
                data = data.get("logs", data.get("data", []))
            return pd.DataFrame(data)
        except requests.exceptions.RequestException:
            pass
    return pd.DataFrame(get_local_logs(limit=250))

def run_security_scan(prompt: str, user_id: str, role: str, backend_online: bool) -> dict:
    session_id = st.session_state["session_id"]
    if backend_online:
        try:
            resp = requests.post(
                f"{API_URL}/scan",
                json={"prompt": prompt, "user_id": user_id, "session_id": session_id, "role": role},
                timeout=15,
            )
            resp.raise_for_status()
            return resp.json()
        except requests.exceptions.RequestException:
            pass

    # Lazy-load local gateway so startup stays instant
    from services.llm_gateway import process_prompt

    ctx_key = f"{user_id}:{session_id}:{role}"
    if ctx_key not in st.session_state["local_contexts"]:
        st.session_state["local_contexts"][ctx_key] = UserContext(
            user_id=user_id, session_id=session_id, role=role
        )
    ctx = st.session_state["local_contexts"][ctx_key]
    res = process_prompt(prompt=prompt, user_context=ctx)
    res["context"] = ctx.get_context_summary()
    return res

def render_kpi_card(title: str, value: str, icon: str, accent: str, delta_text: str):
    st.markdown(f"""
    <div class="kpi-card" style="box-shadow: 0 10px 28px rgba(2,8,23,0.6), inset 0 1px 0 {accent}44;">
        <div class="kpi-top">
            <div class="kpi-icon-box" style="background:{accent}22; border:1px solid {accent}66; color:{accent};">
                {icon}
            </div>
            <div>
                <div class="kpi-title">{title}</div>
                <div class="kpi-num">{value}</div>
            </div>
        </div>
        <div class="kpi-bottom">
            <span class="kpi-delta" style="color:{accent};">{delta_text}</span>
            <svg width="88" height="22" viewBox="0 0 88 22" fill="none">
                <path d="M2 16 Q16 6, 28 14 T54 11 T86 5" stroke="{accent}" stroke-width="2.4" fill="none" stroke-linecap="round"/>
            </svg>
        </div>
    </div>
    """, unsafe_allow_html=True)

def extract_threat_counts(df: pd.DataFrame) -> dict:
    counts = {}
    if "reasons" not in df.columns:
        return counts
    for raw in df["reasons"].dropna():
        items = raw if isinstance(raw, list) else (
            json.loads(raw) if str(raw).startswith("[") else str(raw).split(", ")
        )
        for item in items:
            clean = str(item).replace("Detected threat: ", "").split(" detected")[0].split(" (")[0].strip()
            if clean and "No threat signatures" not in clean:
                counts[clean] = counts.get(clean, 0) + 1
    return counts

# =====================================================
# 4. SIDEBAR
# =====================================================
backend_online = check_backend_online()

with st.sidebar:
    st.markdown("""
    <div style="text-align:center;padding:12px 0 8px">
        <div style="display:inline-flex;align-items:center;justify-content:center;width:58px;height:58px;
                    border-radius:16px;background:linear-gradient(135deg,#1D6FE8,#0EA5E9);font-size:30px;
                    box-shadow:0 0 24px rgba(29,111,232,0.5);">🛡️</div>
        <div style="font-size:22px;font-weight:800;color:#FFF;margin-top:10px">PromptShield</div>
        <div style="font-size:12px;color:#8FA6C9">AI Security Platform</div>
    </div>
    """, unsafe_allow_html=True)
    st.divider()

    page = st.radio(
        "NAVIGATION",
        ["Analytics Dashboard", "Security Scanner", "Security Logs", "About Project"],
        label_visibility="collapsed",
    )
    st.divider()

    st.markdown("<div style='font-size:12px;font-weight:700;color:#8FA6C9;margin-bottom:8px'>System Status</div>", unsafe_allow_html=True)
    st.markdown("🟢 **Frontend:** Online")
    st.markdown(f"{'🔵 **Backend:** FastAPI Connected' if backend_online else '🟡 **Backend:** Local Engine'}")
    st.markdown("🟣 **Version:** v2.0.0")
    st.divider()

    st.markdown("""
    <div class="dash-panel" style="text-align:center;padding:16px;">
        <div style="font-size:34px">🧠</div>
        <div style="font-weight:700;color:#FFF;margin-top:6px">Secure AI.</div>
        <div style="font-size:12px;color:#8FA6C9">Safer Tomorrow.</div>
    </div>
    """, unsafe_allow_html=True)

# =====================================================
# 5. PAGE 1: SECURITY ANALYTICS DASHBOARD
# =====================================================
if page == "Analytics Dashboard":
    h_left, h_right = st.columns([3, 1.3])
    with h_left:
        st.markdown("<h1 style='margin:0;font-size:28px'>Security Analytics Dashboard</h1>", unsafe_allow_html=True)
        st.markdown("<p style='margin:2px 0 14px;color:#8FA6C9;font-size:13.5px'>Real-time monitoring of prompt security and threat activity</p>", unsafe_allow_html=True)
    with h_right:
        now_str = datetime.now().strftime("%H:%M:%S")
        r_col1, r_col2 = st.columns([2.4, 1])
        with r_col1:
            st.markdown(f'<div style="text-align:right;padding-top:6px"><span class="live-pill">● Live</span> &nbsp;<span style="font-size:12px;color:#8FA6C9">Last Updated: {now_str}</span></div>', unsafe_allow_html=True)
        with r_col2:
            if st.button("🔄", help="Refresh Dashboard"):
                fetch_logs.clear()
                check_backend_online.clear()
                st.rerun()

    df = fetch_logs(backend_online)

    if df.empty:
        st.info("No security logs recorded yet. Open **Security Scanner** to scan your first prompt!")
    else:
        df["risk_score"] = pd.to_numeric(df["risk_score"], errors="coerce").fillna(0)
        total = len(df)
        allowed = int((df["decision"] == "ALLOW").sum())
        warnings = int((df["decision"] == "WARN").sum())
        high_risk = int((df["decision"] == "HIGH_RISK").sum())
        blocked = int((df["decision"] == "BLOCK").sum())

        # ROW 1: 4 GLOWING KPI CARDS
        k1, k2, k3, k4 = st.columns(4, gap="medium")
        with k1:
            render_kpi_card("Total Requests", f"{total:,}", "🛡️", BLUE, "↑ Live Telemetry")
        with k2:
            allow_pct = round((allowed / total) * 100, 1) if total else 0
            render_kpi_card("Allowed", f"{allowed:,}", "✅", GREEN, f"↑ {allow_pct}% Safe Traffic")
        with k3:
            warn_pct = round(((warnings + high_risk) / total) * 100, 1) if total else 0
            render_kpi_card("Warnings & High Risk", f"{warnings + high_risk:,}", "⚠️", ORANGE, f"⚡ {warn_pct}% Elevated")
        with k4:
            block_pct = round((blocked / total) * 100, 1) if total else 0
            render_kpi_card("Blocked", f"{blocked:,}", "🚫", RED, f"🛡️ {block_pct}% Neutralized")

        st.markdown("<div style='height:14px'></div>", unsafe_allow_html=True)

        # ROW 2: CIRCULAR DONUT + THREAT CATEGORY BAR CHART
        mid_left, mid_right = st.columns([1, 1.35], gap="medium")

        with mid_left:
            st.markdown('<div class="dash-panel"><div class="panel-header"><span>🔵 Security Decision Distribution</span></div>', unsafe_allow_html=True)
            dec_df = pd.DataFrame({
                "Decision": ["ALLOW", "WARN", "HIGH_RISK", "BLOCK"],
                "Count": [allowed, warnings, high_risk, blocked],
            })
            fig_donut = px.pie(
                dec_df, names="Decision", values="Count", hole=0.68, color="Decision",
                color_discrete_map={"ALLOW": GREEN, "WARN": ORANGE, "HIGH_RISK": PURPLE, "BLOCK": RED},
            )
            fig_donut.update_traces(
                textinfo="none",
                marker=dict(line=dict(color="#0F1A30", width=3)),
                hovertemplate="<b>%{label}</b><br>Count: %{value}<br>Share: %{percent}<extra></extra>",
            )
            fig_donut.update_layout(
                paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#E2ECFC", family="Inter", size=13),
                height=285, margin=dict(l=10, r=10, t=10, b=10),
                legend=dict(orientation="v", yanchor="middle", y=0.5, xanchor="left", x=1.02),
                annotations=[dict(
                    text=f"<b style='font-size:24px'>{total:,}</b><br><span style='font-size:12px;color:#8FA6C9'>Total</span>",
                    x=0.5, y=0.5, showarrow=False, font=dict(color="white"),
                )],
            )
            st.plotly_chart(fig_donut, use_container_width=True)
            st.markdown("</div>", unsafe_allow_html=True)

        with mid_right:
            st.markdown('<div class="dash-panel"><div class="panel-header"><span>🛡️ Threat Category Analytics</span></div>', unsafe_allow_html=True)
            t_counts = extract_threat_counts(df)
            if t_counts:
                t_df = pd.DataFrame({"Category": list(t_counts.keys()), "Count": list(t_counts.values())}).sort_values("Count", ascending=False).head(6)
                fig_threats = px.bar(
                    t_df, x="Category", y="Count", text="Count", color="Category",
                    color_discrete_sequence=[BLUE, PURPLE, CYAN, GREEN, ORANGE, RED],
                )
                fig_threats.update_traces(textposition="outside", showlegend=False, marker_line_width=0, width=0.48)
                fig_threats.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                    font=dict(color="#DCE8FA", family="Inter", size=12),
                    height=285, margin=dict(l=10, r=10, t=22, b=10),
                    xaxis=dict(title="", gridcolor="rgba(0,0,0,0)"),
                    yaxis=dict(title="", gridcolor="#1E3256", zerolinecolor="#1E3256"),
                )
                st.plotly_chart(fig_threats, use_container_width=True)
            else:
                st.info("No adversarial threat categories triggered yet.")
            st.markdown("</div>", unsafe_allow_html=True)

        # ROW 3: RISK SCORE DISTRIBUTION + AVERAGE RISK GAUGE + RECENT SECURITY ACTIVITY TABLE
        b1, b2, b3 = st.columns([1, 1, 1.35], gap="medium")

        with b1:
            st.markdown('<div class="dash-panel"><div class="panel-header"><span>📊 Risk Score Distribution</span></div>', unsafe_allow_html=True)
            c_low = int((df["risk_score"] < 25).sum())
            c_mod = int(((df["risk_score"] >= 25) & (df["risk_score"] < 50)).sum())
            c_high = int(((df["risk_score"] >= 50) & (df["risk_score"] < 75)).sum())
            c_crit = int((df["risk_score"] >= 75).sum())

            dist_df = pd.DataFrame({
                "Range": ["Low\n(0-24)", "Warn\n(25-49)", "High\n(50-74)", "Block\n(75-100)"],
                "Pct": [round(x / total * 100, 1) if total else 0 for x in [c_low, c_mod, c_high, c_crit]],
            })
            fig_dist = px.bar(
                dist_df, x="Range", y="Pct", text=dist_df["Pct"].apply(lambda v: f"{v:.0f}%"),
                color="Range", color_discrete_map={"Low\n(0-24)": GREEN, "Warn\n(25-49)": ORANGE, "High\n(50-74)": PURPLE, "Block\n(75-100)": RED},
            )
            fig_dist.update_traces(textposition="outside", showlegend=False, width=0.5)
            fig_dist.update_layout(
                paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#DCE8FA", family="Inter", size=11),
                height=265, margin=dict(l=5, r=5, t=22, b=5),
                xaxis=dict(title="", gridcolor="rgba(0,0,0,0)"),
                yaxis=dict(title="", range=[0, 115], showticklabels=False, gridcolor="#1E3256"),
            )
            st.plotly_chart(fig_dist, use_container_width=True)
            st.markdown("</div>", unsafe_allow_html=True)

        with b2:
            avg_score = round(float(df["risk_score"].mean()), 1)
            status_label = "Within Normal Range" if avg_score < 45 else ("Elevated Risk Activity" if avg_score < 70 else "Critical Threat Level")
            status_color = GREEN if avg_score < 45 else (ORANGE if avg_score < 70 else RED)

            st.markdown('<div class="dash-panel"><div class="panel-header"><span>🧭 Average Risk Score</span></div>', unsafe_allow_html=True)
            gauge = go.Figure(go.Indicator(
                mode="gauge+number",
                value=avg_score,
                number={"suffix": " /100", "font": {"color": "white", "size": 28}},
                gauge={
                    "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": "#64748B"},
                    "bar": {"color": CYAN, "thickness": 0.25},
                    "bgcolor": "#152544",
                    "borderwidth": 0,
                    "steps": [
                        {"range": [0, 25], "color": "#00E096"},
                        {"range": [25, 50], "color": "#FFAA2B"},
                        {"range": [50, 75], "color": "#8B5CF6"},
                        {"range": [75, 100], "color": "#FF4769"},
                    ],
                },
            ))
            gauge.update_layout(
                paper_bgcolor="rgba(0,0,0,0)", font={"color": "white", "family": "Inter"},
                height=225, margin=dict(t=20, b=0, l=18, r=18),
            )
            st.plotly_chart(gauge, use_container_width=True)
            st.markdown(f'<div style="text-align:center;margin-top:-6px"><span style="background:{status_color}22;color:{status_color};border:1px solid {status_color}55;padding:4px 12px;border-radius:14px;font-size:12px;font-weight:700">✔ {status_label}</span></div></div>', unsafe_allow_html=True)

        with b3:
            st.markdown('<div class="dash-panel"><div class="panel-header"><span>🕒 Recent Security Activity</span><span style="font-size:12px;color:#3B82F6">Latest 5</span></div>', unsafe_allow_html=True)
            rows_html = ""
            for _, row in df.head(5).iterrows():
                ts_raw = str(row.get("timestamp", ""))
                time_only = ts_raw.split("T")[-1][:8] if "T" in ts_raw else ts_raw[-8:]
                uid = html.escape(str(row.get("user_id", "user")))
                intent = html.escape(str(row.get("intent", "general")).replace("_", " ").title())
                r_score = int(row.get("risk_score", 0))
                dec = str(row.get("decision", "ALLOW")).upper()

                pill_cls = {
                    "ALLOW": "pill-allow",
                    "WARN": "pill-warn",
                    "HIGH_RISK": "pill-high",
                    "BLOCK": "pill-block",
                }.get(dec, "pill-allow")

                rows_html += f"""
                <tr>
                    <td>{time_only}</td>
                    <td>{uid}</td>
                    <td>{intent}</td>
                    <td><b>{r_score}%</b></td>
                    <td><span class="{pill_cls}">{dec}</span></td>
                </tr>
                """

            st.markdown(f"""
            <table class="sec-table">
                <thead>
                    <tr><th>Time</th><th>User</th><th>Intent</th><th>Risk</th><th>Decision</th></tr>
                </thead>
                <tbody>{rows_html}</tbody>
            </table>
            </div>
            """, unsafe_allow_html=True)

# =====================================================
# 6. PAGE 2: SECURITY SCANNER
# =====================================================
elif page == "Security Scanner":
    st.markdown("<h1 style='margin:0;font-size:28px'>🛡️ Interactive Prompt Security Scanner</h1>", unsafe_allow_html=True)
    st.caption("Test any free-form prompt across all 4 PromptShield v2.0 tiers (ALLOW, WARN, HIGH_RISK, BLOCK) & Output DLP.")

    c1, c2 = st.columns(2)
    user_id = c1.text_input("User ID", "student_01")
    role = c2.selectbox("RBAC User Role", ["guest", "student", "developer", "admin"], index=1)

    prompt = st.text_area("ENTER PROMPT", placeholder="Ask any question or test an adversarial prompt...", height=140)

    if st.button("🛡️ ANALYZE & EXECUTE", type="primary", use_container_width=True):
        if not prompt.strip():
            st.warning("Please enter a prompt.")
        else:
            with st.spinner("Scanning prompt & evaluating context..."):
                st.session_state["scan_result"] = run_security_scan(prompt, user_id, role, backend_online)
                fetch_logs.clear()

    if "scan_result" in st.session_state:
        res = st.session_state["scan_result"]
        st.divider()
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Risk Rate", res.get("risk_rate", f"{res.get('risk_score', 0)}%"))
        m2.metric("Prompt Type", str(res.get("prompt_type", "normal")).upper())
        m3.metric("Decision", res.get("decision", "ALLOW"))
        m4.metric("Latency", f"{res.get('latency_ms', 0)} ms")

        dec = res.get("decision", "ALLOW")
        if dec == "ALLOW":
            st.success("🟢 ALLOW (Normal) — Safe prompt passed to LLM.")
        elif dec == "WARN":
            st.warning("🟠 WARN (General) — Allowed with heightened DLP monitoring.")
        elif dec == "HIGH_RISK":
            st.warning("🟣 HIGH_RISK — Elevated threat signals; defensive hardening enforced.")
        else:
            st.error("🔴 BLOCK — Adversarial attack blocked before reaching LLM.")

        left, right = st.columns(2)
        with left:
            st.markdown("### 🤖 Gateway Response")
            st.markdown(f'<div class="dash-panel">{html.escape(str(res.get("response", "")))}</div>', unsafe_allow_html=True)
            if res.get("was_redacted"):
                st.warning(f"🔐 Output DLP Redacted: {res.get('dlp_findings', [])}")
        with right:
            st.markdown("### 🔍 Threat & Context Telemetry")
            st.info(f"**Intent:** `{res.get('intent', 'general_query')}` | **Trust Score:** `{res.get('trust_score', 75)}/100`")
            for r in res.get("reasons", []):
                st.write("•", r)
            with st.expander("Session Context Summary"):
                st.json(res.get("context", {}))

# =====================================================
# 7. PAGE 3: SECURITY LOGS
# =====================================================
elif page == "Security Logs":
    st.markdown("<h1 style='margin:0;font-size:28px'>📋 Security Audit Logs</h1>", unsafe_allow_html=True)
    if st.button("🔄 REFRESH LOGS", type="primary") or "logs_df" not in st.session_state:
        fetch_logs.clear()
        st.session_state["logs_df"] = fetch_logs(backend_online)

    df = st.session_state["logs_df"]
    if df.empty:
        st.info("No security logs available yet.")
    else:
        search = st.text_input("🔍 Search logs by user, role, decision, intent, or threat reason...")
        filtered = df[df.astype(str).apply(lambda col: col.str.contains(search, case=False, na=False)).any(axis=1)] if search else df
        cols = [c for c in ["id", "timestamp", "session_id", "user_id", "user_role", "intent", "risk_score", "decision", "reasons", "output_redacted", "latency_ms"] if c in filtered.columns]
        st.dataframe(
            filtered[cols], use_container_width=True, hide_index=True, height=470,
            column_config={
                "risk_score": st.column_config.NumberColumn("Risk Rate", format="%d%%"),
                "output_redacted": st.column_config.CheckboxColumn("DLP Redacted"),
                "latency_ms": st.column_config.NumberColumn("Latency (ms)", format="%.1f"),
            },
        )

# =====================================================
# 8. PAGE 4: ABOUT PROJECT
# =====================================================
elif page == "About Project":
    st.markdown("<h1 style='margin:0;font-size:28px'>ℹ️ About PromptShield v2.0</h1>", unsafe_allow_html=True)
    modules = [
        ("01", "Context & RBAC Engine", "Tracks multi-turn Crescendo escalation, trust decay, and role boundaries."),
        ("02", "Signature & Evasion Firewall", "Pre-compiled regex + Unicode/leetspeak normalization + delimiter spoofing defense."),
        ("03", "4-Tier Semantic Risk Engine", "Base64 decoding + embeddings to classify ALLOW, WARN, HIGH_RISK, or BLOCK."),
        ("04", "Output DLP Scanner", "Luhn-validated PII, API key/JWT entropy redaction, and system prompt leak guard."),
        ("05", "Adaptive LLM Gateway", "Injects defensive system prompt hardening on elevated-risk turns."),
        ("06", "SQLite WAL Audit Store", "Zero-leakage hashed/masked security telemetry with sub-millisecond indexing."),
    ]
    c1, c2 = st.columns(2)
    for idx, (num, title, desc) in enumerate(modules):
        with (c1 if idx % 2 == 0 else c2):
            st.markdown(f'<div class="dash-panel"><span style="color:#16C8FF;font-weight:900">{num}</span> &nbsp;<b>{title}</b><p style="margin:6px 0 0;color:#8FA6C9">{desc}</p></div>', unsafe_allow_html=True)

# =====================================================
# 9. FOOTER
# =====================================================
st.divider()
st.markdown("""
<div style="display:flex;justify-content:space-between;align-items:center;font-size:12px;color:#8FA6C9;flex-wrap:wrap">
    <div>🛡️ <b style="color:#F1F6FF">PromptShield</b> &nbsp;|&nbsp; Context-Aware LLM Firewall &nbsp;|&nbsp; Defensive Cybersecurity Prototype</div>
    <div style="color:#00E096;font-weight:700">● All Systems Operational</div>
</div>
""", unsafe_allow_html=True)
