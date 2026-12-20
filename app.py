
import streamlit as st
import requests
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import html
from datetime import datetime

# =====================================================
# 1. PAGE CONFIGURATION
# =====================================================

st.set_page_config(
    page_title="PromptShield | Cyber Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

API_URL = "https://prompt-shield-k0ni.onrender.com"
SCAN_URL = f"{API_URL}/scan"
LOGS_URL = f"{API_URL}/logs"

# =====================================================
# 2. COLOR SYSTEM
# =====================================================

BG = "#070D1B"
PANEL = "#101B30"
PANEL_2 = "#142440"
BORDER = "#263F65"
TEXT = "#F1F6FF"
MUTED = "#91A5C4"

CYAN = "#16C8FF"
BLUE = "#168BFF"
PURPLE = "#815CFF"
GREEN = "#00D9A0"
ORANGE = "#FFAD32"
RED = "#FF426E"

# =====================================================
# 3. PREMIUM CSS DESIGN
# =====================================================

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif;
}

.stApp {
    background:
        radial-gradient(ellipse at 85% 0%, #142b50 0%, transparent 38%),
        radial-gradient(ellipse at 10% 100%, #17133e 0%, transparent 35%),
        #070D1B;
    color: #F1F6FF;
}

.block-container {
    max-width: 1700px;
    padding: 1.5rem 2rem 3rem 2rem;
}

h1, h2, h3, h4 {
    color: #F1F6FF !important;
    font-weight: 800 !important;
    letter-spacing: -0.7px;
}

p, label, span {
    color: #C4D2E8;
}

/* SIDEBAR */

[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #0A1225, #0B1024);
    border-right: 1px solid #25395E;
}

[data-testid="stSidebar"] > div {
    padding-top: 1rem;
}

[data-testid="stSidebar"] * {
    color: #EAF2FF;
}

/* NAVIGATION BUTTONS */

[data-testid="stSidebar"] div[role="radiogroup"] {
    gap: 9px;
}

[data-testid="stSidebar"] div[role="radiogroup"] label {
    background: #111E35;
    border: 1px solid #263F65;
    border-radius: 12px;
    padding: 13px 14px;
    min-height: 48px;
    font-size: 14px;
    font-weight: 650;
    transition: all 0.2s ease;
}

[data-testid="stSidebar"] div[role="radiogroup"] label:hover {
    background: #1A3154;
    border-color: #16C8FF;
    transform: translateX(3px);
}

/* HEADER */

.hero {
    background: linear-gradient(115deg, #102443, #17264A, #151A3C);
    border: 1px solid #24518B;
    border-radius: 19px;
    padding: 27px 30px;
    margin-bottom: 23px;
    box-shadow: 0 12px 40px #02081780;
    position: relative;
    overflow: hidden;
}

.hero:after {
    content: "";
    position: absolute;
    width: 260px;
    height: 260px;
    border: 1px solid #16C8FF30;
    border-radius: 50%;
    right: -70px;
    top: -120px;
    box-shadow: 0 0 45px #168BFF30;
}

.hero h1 {
    font-size: 32px;
    margin: 0;
}

.hero p {
    color: #A9C8EE;
    margin: 7px 0 0;
    font-size: 14px;
}

/* METRIC CARDS */

.metric-card {
    background: linear-gradient(145deg, #162847, #101A30);
    border: 1px solid #29466F;
    border-radius: 17px;
    padding: 19px;
    min-height: 155px;
    box-shadow: 0 8px 28px #02081765;
    transition: all 0.2s ease;
}

.metric-card:hover {
    transform: translateY(-4px);
    box-shadow: 0 12px 30px #02081790;
}

.metric-label {
    font-size: 12px;
    color: #A5B8D5;
    font-weight: 700;
    letter-spacing: 1px;
}

.metric-value {
    font-size: 35px;
    font-weight: 900;
    color: white;
    margin-top: 12px;
    letter-spacing: -1px;
}

.metric-icon {
    float: right;
    font-size: 25px;
}

.metric-sub {
    font-size: 12px;
    color: #91A5C4;
    margin-top: 5px;
}

/* PANELS */

.panel {
    background: linear-gradient(145deg, #13213B, #0E192D);
    border: 1px solid #2A4168;
    border-radius: 17px;
    padding: 19px;
    margin-bottom: 16px;
    box-shadow: 0 8px 24px #02081750;
}

.panel-title {
    font-size: 17px;
    font-weight: 750;
    color: #F1F6FF;
    margin-bottom: 13px;
}

.section-heading {
    font-size: 21px;
    font-weight: 850;
    color: #F1F6FF;
    margin: 25px 0 15px;
    letter-spacing: -0.5px;
}

/* STATUS BADGES */

.status-pill {
    display: inline-block;
    padding: 7px 14px;
    border-radius: 30px;
    font-size: 12px;
    font-weight: 750;
    background: #063D35;
    color: #4FFFC2;
    border: 1px solid #087E65;
}

/* INPUTS */

.stTextArea textarea,
.stTextInput input {
    background: #101C32 !important;
    color: white !important;
    border: 1px solid #304B73 !important;
    border-radius: 11px !important;
    font-size: 14px !important;
}

.stTextArea textarea:focus,
.stTextInput input:focus {
    border-color: #16C8FF !important;
    box-shadow: 0 0 0 2px #16C8FF25 !important;
}

/* BUTTONS */

.stButton button {
    background: linear-gradient(100deg, #1769D2, #6549DF);
    color: white !important;
    border: 1px solid #3976C5;
    border-radius: 11px;
    min-height: 45px;
    font-weight: 750;
    transition: 0.2s;
}

.stButton button:hover {
    border-color: #16C8FF;
    box-shadow: 0 0 18px #168BFF55;
    transform: translateY(-2px);
}

/* CUSTOM TABLE */

.activity-table {
    width: 100%;
    border-collapse: separate;
    border-spacing: 0 7px;
}

.activity-table th {
    background: #162744;
    color: #9DB6D8;
    font-size: 12px;
    text-align: left;
    padding: 14px 12px;
    letter-spacing: 0.7px;
    text-transform: uppercase;
}

.activity-table td {
    background: #101C32;
    color: #DCE8FA;
    padding: 14px 12px;
    font-size: 12px;
    border-top: 1px solid #243B5E;
    border-bottom: 1px solid #243B5E;
}

.activity-table tr:hover td {
    background: #192C49;
}

.activity-table td:first-child {
    border-left: 1px solid #243B5E;
    border-radius: 9px 0 0 9px;
}

.activity-table td:last-child {
    border-right: 1px solid #243B5E;
    border-radius: 0 9px 9px 0;
}

.badge-allow {
    color: #00E5A0;
    background: #064435;
    padding: 5px 10px;
    border-radius: 20px;
    font-weight: 800;
}

.badge-warn {
    color: #FFBD55;
    background: #49300E;
    padding: 5px 10px;
    border-radius: 20px;
    font-weight: 800;
}

.badge-block {
    color: #FF6482;
    background: #4A1729;
    padding: 5px 10px;
    border-radius: 20px;
    font-weight: 800;
}

/* FOOTER */

footer {
    visibility: hidden;
}

hr {
    border-color: #263F65 !important;
}

</style>
""", unsafe_allow_html=True)


# =====================================================
# 4. HELPER FUNCTIONS
# =====================================================


def get_logs():
    response = requests.get(LOGS_URL, timeout=10)
    response.raise_for_status()

    data = response.json()

    # Support both list and dictionary API responses
    if isinstance(data, dict):
        data = data.get("logs", data.get("data", []))

    return pd.DataFrame(data)


def metric_card(label, value, icon, accent, subtitle):
    st.markdown(f"""
    <div class="metric-card" style="border-top:3px solid {accent}">
        <span class="metric-icon">{icon}</span>
        <div class="metric-label">{label}</div>
        <div class="metric-value">{value}</div>
        <div class="metric-sub">{subtitle}</div>
    </div>
    """, unsafe_allow_html=True)


def chart_layout(fig, height=320):
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(
            color="#DCE8FA",
            family="Inter",
            size=12
        ),
        margin=dict(l=15, r=15, t=35, b=15),
        height=height,
        hoverlabel=dict(
            bgcolor="#142440",
            bordercolor="#16C8FF",
            font_color="white"
        ),
        xaxis=dict(
            gridcolor="#263B5B",
            zerolinecolor="#263B5B"
        ),
        yaxis=dict(
            gridcolor="#263B5B",
            zerolinecolor="#263B5B"
        )
    )
    return fig


def get_threat_counts(df):
    counts = {}

    for reasons in df["reasons"].fillna(""):
        for reason in reasons.split(", "):
            if reason.startswith("Detected threat: "):
                category = reason.replace(
                    "Detected threat: ", ""
                )
                counts[category] = counts.get(category, 0) + 1

    return counts


def render_activity_table(df, limit=8):
    if df.empty:
        st.info("No recent security activity.")
        return

    display_columns = [
        col for col in [
            "timestamp",
            "user_id",
            "intent",
            "risk_score",
            "decision"
        ] if col in df.columns
    ]

    recent = df[display_columns].head(limit).copy()

    st.dataframe(
        recent,
        use_container_width=True,
        hide_index=True,
        height=320,
        column_config={
            "timestamp": "TIME",
            "user_id": "USER",
            "intent": "INTENT",
            "risk_score": st.column_config.NumberColumn(
                "RISK SCORE",
                format="%d / 100"
            ),
            "decision": "DECISION"
        }
    )

# =====================================================
# 5. SIDEBAR NAVIGATION
# =====================================================

with st.sidebar:

    st.markdown("""
    <div style="text-align:center;padding:18px 0 15px">
        <div style="font-size:55px">🛡️</div>
        <div style="font-size:25px;font-weight:900;color:white">
            PromptShield
        </div>
        <div style="font-size:11px;color:#91A5C4;letter-spacing:2px">
            CYBER SECURITY CENTER
        </div>
        <div style="font-size:11px;color:#16C8FF;margin-top:8px">
            SECURE AI. SAFER TOMORROW.
        </div>
    </div>
    """, unsafe_allow_html=True)

    st.divider()

    page = st.radio(
        "NAVIGATION",
        [
            "Analytics Dashboard",
            "Security Scanner",
            "Security Logs",
            "About Project"
        ],
        label_visibility="visible"
    )

    st.divider()

    st.markdown("### SYSTEM STATUS")

    st.markdown(
        '<span class="status-pill">● FRONTEND READY</span>',
        unsafe_allow_html=True
    )

    try:
        health = requests.get(API_URL, timeout=3).ok
    except requests.exceptions.RequestException:
        health = False

    if health:
        st.markdown("🟢 Backend: Connected")
    else:
        st.markdown("🔴 Backend: Offline")

    st.markdown("🔵 Database: SQLite")
    st.markdown("⚙️ Version: 1.0")

    st.divider()

    st.markdown("""
    <div class="panel" style="text-align:center">
        <div style="font-size:36px">🧠</div>
        <b>Intelligent Protection</b>
        <div style="font-size:12px;color:#91A5C4;margin-top:6px">
            Context-aware AI security
        </div>
    </div>
    """, unsafe_allow_html=True)


# =====================================================
# 6. MAIN HEADER
# =====================================================

st.markdown("""
<div class="hero">
    <div style="display:flex;justify-content:space-between;
                align-items:center;flex-wrap:wrap;gap:15px">
        <div>
            <h1>🛡️ PromptShield Command Center</h1>
            <p>Advanced AI Firewall • Threat Intelligence • Security Monitoring</p>
        </div>
        <div>
            <span class="status-pill">● SYSTEM MONITORING</span>
        </div>
    </div>
</div>
""", unsafe_allow_html=True)


# =====================================================
# 7. ANALYTICS DASHBOARD
# =====================================================

if page == "Analytics Dashboard":

    st.markdown(
        '<div class="section-heading">◈ Security Analytics Overview</div>',
        unsafe_allow_html=True
    )

    try:
        df = get_logs()

        if df.empty:
            st.info("No security events yet. Scan prompts to generate analytics.")

        else:

            df["risk_score"] = pd.to_numeric(
                df["risk_score"], errors="coerce"
            ).fillna(0)

            total = len(df)
            allowed = int((df["decision"] == "ALLOW").sum())
            warnings = int((df["decision"] == "WARN").sum())
            blocked = int((df["decision"] == "BLOCK").sum())

            average = df["risk_score"].mean()

            # TOP METRIC CARDS

            a, b, c, d = st.columns(4, gap="medium")

            with a:
                metric_card(
                    "TOTAL REQUESTS", f"{total:,}",
                    "📡", CYAN, "Recorded security events"
                )

            with b:
                metric_card(
                    "ALLOWED", f"{allowed:,}",
                    "🟢", GREEN, "Passed current security rules"
                )

            with c:
                metric_card(
                    "WARNINGS", f"{warnings:,}",
                    "⚠️", ORANGE, "Require additional attention"
                )

            with d:
                metric_card(
                    "BLOCKED", f"{blocked:,}",
                    "🚫", RED, "Blocked high-risk requests"
                )

            # DECISION DISTRIBUTION

            st.markdown(
                '<div class="section-heading">◈ Threat Intelligence</div>',
                unsafe_allow_html=True
            )

            left, right = st.columns([1, 1.5], gap="large")

            with left:

                st.markdown(
                    '<div class="panel"><div class="panel-title">'
                    '◉ Security Decision Distribution</div>',
                    unsafe_allow_html=True
                )

                decision_df = pd.DataFrame({
                    "Decision": ["ALLOW", "WARN", "BLOCK"],
                    "Count": [allowed, warnings, blocked]
                })

                fig = px.pie(
                    decision_df,
                    names="Decision",
                    values="Count",
                    hole=0.70,
                    color="Decision",
                    color_discrete_map={
                        "ALLOW": GREEN,
                        "WARN": ORANGE,
                        "BLOCK": RED
                    }
                )

                fig.update_traces(
                    textinfo="percent",
                    textfont_size=14,
                    marker=dict(
                        line=dict(color="#101A30", width=4)
                    )
                )

                fig.update_layout(
                    showlegend=True,
                    legend=dict(orientation="h", y=-0.12),
                    annotations=[dict(
                        text=f"<b>{total}</b><br>Total",
                        x=0.5,
                        y=0.5,
                        font_size=21,
                        showarrow=False,
                        font_color="white"
                    )]
                )

                st.plotly_chart(
                    chart_layout(fig, 320),
                    use_container_width=True
                )

                st.markdown('</div>', unsafe_allow_html=True)

            # THREAT ANALYTICS

            with right:

                st.markdown(
                    '<div class="panel"><div class="panel-title">'
                    '◈ Threat Category Analytics</div>',
                    unsafe_allow_html=True
                )

                threat_counts = get_threat_counts(df)

                if threat_counts:

                    threat_df = pd.DataFrame({
                        "Threat": list(threat_counts.keys()),
                        "Count": list(threat_counts.values())
                    }).sort_values("Count", ascending=True)

                    fig = px.bar(
                        threat_df,
                        x="Count",
                        y="Threat",
                        orientation="h",
                        text="Count",
                        color="Threat",
                        color_discrete_sequence=[
                            BLUE, PURPLE, ORANGE, GREEN, RED
                        ]
                    )

                    fig.update_traces(
                        textposition="outside",
                        showlegend=False,
                        marker_line_width=0
                    )

                    fig.update_layout(
                        xaxis_title="Detected Events",
                        yaxis_title=""
                    )

                    st.plotly_chart(
                        chart_layout(fig, 320),
                        use_container_width=True
                    )

                else:
                    st.info("No matching threat categories found.")

                st.markdown('</div>', unsafe_allow_html=True)

            # RISK MONITORING

            st.markdown(
                '<div class="section-heading">◈ Risk Monitoring Terminal</div>',
                unsafe_allow_html=True
            )

            r1, r2 = st.columns([1.25, 1], gap="large")

            low = int((df["risk_score"] < 40).sum())
            medium = int(
                ((df["risk_score"] >= 40) &
                 (df["risk_score"] < 70)).sum()
            )
            high = int((df["risk_score"] >= 70).sum())

            with r1:

                st.markdown(
                    '<div class="panel"><div class="panel-title">'
                    '◈ Risk Score Distribution</div>',
                    unsafe_allow_html=True
                )

                risk_df = pd.DataFrame({
                    "Risk Level": ["Low", "Medium", "High"],
                    "Requests": [low, medium, high]
                })

                fig = px.bar(
                    risk_df,
                    x="Risk Level",
                    y="Requests",
                    color="Risk Level",
                    text="Requests",
                    color_discrete_map={
                        "Low": GREEN,
                        "Medium": ORANGE,
                        "High": RED
                    }
                )

                fig.update_traces(
                    textposition="outside",
                    marker_line_width=0
                )

                fig.update_layout(showlegend=False)

                st.plotly_chart(
                    chart_layout(fig, 290),
                    use_container_width=True
                )

                st.markdown('</div>', unsafe_allow_html=True)

            with r2:

                st.markdown(
                    '<div class="panel"><div class="panel-title">'
                    '◉ Average Risk Score</div>',
                    unsafe_allow_html=True
                )

                gauge = go.Figure(go.Indicator(
                    mode="gauge+number",
                    value=average,
                    number={
                        "suffix": "/100",
                        "font": {"color": "white", "size": 34}
                    },
                    gauge={
                        "axis": {
                            "range": [0, 100],
                            "tickcolor": "white"
                        },
                        "bar": {"color": CYAN},
                        "bgcolor": "#172744",
                        "steps": [
                            {"range": [0, 40], "color": "#087B62"},
                            {"range": [40, 70], "color": "#A66A16"},
                            {"range": [70, 100], "color": "#9E2946"}
                        ]
                    }
                ))

                gauge.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    font={"color": "white"},
                    height=290,
                    margin=dict(t=35, b=15, l=20, r=20)
                )

                st.plotly_chart(
                    gauge,
                    use_container_width=True
                )

                st.markdown('</div>', unsafe_allow_html=True)

            # STOCK-MARKET STYLE RISK CHART

            st.markdown(
                '<div class="section-heading">◈ Risk Activity Market View</div>',
                unsafe_allow_html=True
            )

            st.markdown(
                '<div class="panel"><div class="panel-title">'
                '📈 Risk Score Candlestick Monitor</div>'
                '<div style="font-size:12px;color:#91A5C4">'
                'Risk score movement grouped by recorded minute'
                '</div>',
                unsafe_allow_html=True
            )

            time_df = df.copy()

            time_df["timestamp_dt"] = pd.to_datetime(
                time_df["timestamp"], errors="coerce"
            )

            time_df = time_df.dropna(subset=["timestamp_dt"])

            if not time_df.empty:

                time_df = time_df.sort_values("timestamp_dt")

                ohlc = (
                    time_df.groupby(
                        pd.Grouper(key="timestamp_dt", freq="min")
                    )["risk_score"]
                    .agg(
                        open="first",
                        high="max",
                        low="min",
                        close="last"
                    )
                    .dropna()
                    .reset_index()
                )

                if not ohlc.empty:

                    fig = go.Figure()

                    fig.add_trace(go.Candlestick(
                        x=ohlc["timestamp_dt"],
                        open=ohlc["open"],
                        high=ohlc["high"],
                        low=ohlc["low"],
                        close=ohlc["close"],
                        increasing_line_color=GREEN,
                        decreasing_line_color=RED,
                        increasing_fillcolor=GREEN,
                        decreasing_fillcolor=RED,
                        name="Risk Movement"
                    ))

                    fig.add_trace(go.Scatter(
                        x=ohlc["timestamp_dt"],
                        y=ohlc["close"].rolling(
                            window=3, min_periods=1
                        ).mean(),
                        mode="lines",
                        line=dict(
                            color=CYAN,
                            width=2.5
                        ),
                        name="Moving Average"
                    ))

                    fig.update_layout(
                        xaxis_rangeslider_visible=False,
                        yaxis=dict(
                            title="Risk Score",
                            range=[0, 105],
                            gridcolor="#263B5B"
                        ),
                        xaxis=dict(
                            title="Time",
                            gridcolor="#263B5B"
                        ),
                        legend=dict(orientation="h", y=1.12)
                    )

                    st.plotly_chart(
                        chart_layout(fig, 370),
                        use_container_width=True
                    )

                else:
                    st.info("Waiting for more risk records.")

            else:
                st.info("No valid timestamps available for this chart.")

            st.markdown('</div>', unsafe_allow_html=True)

            # RECENT SECURITY ACTIVITY

            st.markdown(
                '<div class="section-heading">◈ Recent Security Activity</div>',
                unsafe_allow_html=True
            )

            render_activity_table(df, 10)

            st.caption(
                "Analytics are calculated from your actual SQLite records. "
                "Charts are historical summaries, not live market data."
            )

    except requests.exceptions.RequestException as error:
        st.error("Cannot retrieve analytics from FastAPI.")
        st.code(str(error))


# =====================================================
# 8. SECURITY SCANNER
# =====================================================

elif page == "Security Scanner":

    st.markdown("## ◈ Security Scanner")
    st.caption("Analyze prompt intent, threats and risk.")

    c1, c2 = st.columns(2)

    with c1:
        user_id = st.text_input("User ID", "student_01")

    with c2:
        role = st.selectbox(
            "User Role",
            ["student", "user", "admin"]
        )

    prompt = st.text_area(
        "ENTER PROMPT",
        placeholder="Enter a prompt for security analysis...",
        height=170
    )

    if st.button(
        "🛡️ ANALYZE PROMPT",
        type="primary",
        use_container_width=True
    ):

        if not prompt.strip():
            st.warning("Please enter a prompt.")

        else:
            try:
                with st.spinner("Analyzing security..."):

                    response = requests.post(
                        SCAN_URL,
                        json={
                            "prompt": prompt,
                            "user_id": user_id,
                            "role": role
                        },
                        timeout=20
                    )

                    response.raise_for_status()

                    st.session_state["scan_result"] = response.json()

            except requests.exceptions.RequestException as error:
                st.error("FastAPI connection failed.")
                st.code(str(error))

    if "scan_result" in st.session_state:

        result = st.session_state["scan_result"]

        st.divider()
        st.markdown("### Security Analysis Report")

        a, b, c = st.columns(3)

        a.metric("Risk Score", f"{result['risk_score']}/100")
        b.metric("Decision", result["decision"])
        c.metric("Detected Threats", len(result.get("threats", [])))

        decision = result["decision"]

        if decision == "ALLOW":
            st.success("🟢 ALLOW — Passed current security rules.")
        elif decision == "WARN":
            st.warning("🟠 WARN — Additional attention required.")
        else:
            st.error("🔴 BLOCK — High-risk prompt detected.")

        left, right = st.columns(2)

        with left:
            st.markdown("### Threat Detection")

            for threat in result.get("threats", []):
                if isinstance(threat, dict):
                    st.warning(threat.get("category", "Unknown"))
                else:
                    st.warning(str(threat))

            if not result.get("threats"):
                st.success("No matching threats detected.")

        with right:
            st.markdown("### Risk Reasons")

            for reason in result.get("reasons", []):
                st.write("•", reason)

            st.markdown("### Intent")
            st.info(result.get("intent", "Unknown"))

        st.markdown("### 🤖 Gateway Response")

        safe_response = html.escape(
            str(result.get("response", "No response"))
        )

        st.markdown(
            f'<div class="panel">{safe_response}</div>',
            unsafe_allow_html=True
        )

        st.markdown("### 🔐 Output Protection")

        if result.get("redaction_detected"):
            st.warning("Sensitive information detected and redacted.")
        else:
            st.success("No matching sensitive information detected.")

        st.json(result.get("context", {}))


# =====================================================
# 9. SECURITY LOGS
# =====================================================


# =====================================================
# 9. SECURITY LOGS
# =====================================================

elif page == "Security Logs":

    st.markdown("## ◈ Security Event Monitoring")
    st.caption("Review and monitor recorded security events.")

    if st.button("🔄 REFRESH SECURITY LOGS", type="primary"):

        try:
            df = get_logs()

            if df.empty:
                st.info("No security logs available yet.")

            else:
                st.success(f"{len(df)} security events loaded.")

                # Search
                search = st.text_input(
                    "🔍 Search logs",
                    placeholder="Search user, decision, intent..."
                )

                if search:
                    mask = df.astype(str).apply(
                        lambda column: column.str.contains(
                            search, case=False, na=False
                        )
                    ).any(axis=1)

                    df = df[mask]

                # Display columns
                columns = [
                    col for col in [
                        "id",
                        "timestamp",
                        "user_id",
                        "intent",
                        "risk_score",
                        "decision",
                        "reasons",
                        "output_redacted"
                    ] if col in df.columns
                ]

                st.markdown("### 📋 Security Logs Table")

                st.dataframe(
                    df[columns],
                    use_container_width=True,
                    hide_index=True,
                    height=450,
                    column_config={
                        "id": "ID",
                        "timestamp": "Timestamp",
                        "user_id": "User",
                        "intent": "Intent",
                        "risk_score": st.column_config.NumberColumn(
                            "Risk Score",
                            format="%d / 100"
                        ),
                        "decision": "Decision",
                        "reasons": "Threat Details",
                        "output_redacted": st.column_config.CheckboxColumn(
                            "Data Redacted"
                        )
                    }
                )

        except requests.exceptions.RequestException as error:
            st.error("Unable to retrieve security logs.")
            st.code(str(error))


# =====================================================
# 10. ABOUT PROJECT
# =====================================================

elif page == "About Project":

    st.markdown("## ◈ About PromptShield")

    st.markdown("""
    <div class="panel">
        <h2>🛡️ Secure AI. Safer Tomorrow.</h2>
        <p>
        PromptShield is a defensive cybersecurity prototype
        designed to protect Large Language Model applications
        against suspicious prompts and sensitive information exposure.
        </p>
    </div>
    """, unsafe_allow_html=True)

    modules = [
        ("01", "Firewall Scanner", "Detects suspicious prompt patterns."),
        ("02", "Context Analyzer", "Evaluates intent and user history."),
        ("03", "Risk Engine", "Calculates risk and security decisions."),
        ("04", "Output Scanner", "Detects and redacts matching data."),
        ("05", "LLM Gateway", "Provides simulated AI responses."),
        ("06", "SQLite Database", "Stores security event records.")
    ]

    for number, name, description in modules:

        st.markdown(f"""
        <div class="panel">
            <span style="color:#16C8FF;font-weight:900">
                {number}
            </span>
            &nbsp;&nbsp;
            <b style="font-size:16px">{name}</b>
            <p style="margin:7px 0 0;color:#91A5C4">
                {description}
            </p>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("### Technology Stack")

    st.write(
        "Python  |  FastAPI  |  Streamlit  |  SQLite  |  "
        "Pandas  |  Plotly"
    )


# =====================================================
# 11. FOOTER
# =====================================================

st.divider()

st.markdown("""
<div style="text-align:center;padding:15px;color:#8298B8">
    🛡️ <b style="color:#EAF2FF">PROMPTSHIELD</b>
    &nbsp; | &nbsp; CONTEXT-AWARE LLM FIREWALL
    <br><br>
    <span style="color:#00D9A0">
        ● SECURITY INTERFACE READY
    </span>
    <br>
    <span style="font-size:11px">
        Defensive Cybersecurity Prototype
    </span>
</div>
""", unsafe_allow_html=True)
