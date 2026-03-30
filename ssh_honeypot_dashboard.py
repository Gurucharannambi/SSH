import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import random
from datetime import datetime, timedelta
import time

# ─── PAGE CONFIG ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="SSH Honeypot Intelligence",
    page_icon="🍯",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─── CUSTOM CSS ────────────────────────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap');

html, body, [class*="css"] {
    font-family: 'Rajdhani', sans-serif;
}

/* Dark terminal background */
.stApp {
    background: #0a0e1a;
    color: #e0e6f0;
}

/* Sidebar */
[data-testid="stSidebar"] {
    background: #0d1120;
    border-right: 1px solid #1e2d4a;
}

/* Metric cards */
[data-testid="metric-container"] {
    background: linear-gradient(135deg, #0d1829 0%, #0a1220 100%);
    border: 1px solid #1a3050;
    border-radius: 8px;
    padding: 16px;
    box-shadow: 0 0 20px rgba(0,200,255,0.05);
}

[data-testid="metric-container"] label {
    color: #4a7fa5 !important;
    font-family: 'Share Tech Mono', monospace !important;
    font-size: 0.7rem !important;
    letter-spacing: 2px;
    text-transform: uppercase;
}

[data-testid="metric-container"] [data-testid="stMetricValue"] {
    color: #00d4ff !important;
    font-family: 'Share Tech Mono', monospace !important;
    font-size: 1.8rem !important;
}

[data-testid="metric-container"] [data-testid="stMetricDelta"] {
    font-family: 'Share Tech Mono', monospace !important;
}

/* Headers */
h1, h2, h3 {
    font-family: 'Rajdhani', sans-serif !important;
    letter-spacing: 1px;
}

/* Section headers */
.section-header {
    font-family: 'Share Tech Mono', monospace;
    color: #00d4ff;
    font-size: 0.75rem;
    letter-spacing: 3px;
    text-transform: uppercase;
    border-bottom: 1px solid #1a3050;
    padding-bottom: 8px;
    margin-bottom: 16px;
}

/* Alert box */
.alert-box {
    background: linear-gradient(135deg, #1a0a0a, #200d0d);
    border: 1px solid #ff3333;
    border-left: 4px solid #ff3333;
    border-radius: 4px;
    padding: 12px 16px;
    margin: 8px 0;
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.78rem;
    color: #ff6666;
}

.alert-box span.time { color: #888; }
.alert-box span.ip   { color: #ff9900; }
.alert-box span.user { color: #00ff88; }
.alert-box span.pass { color: #ff6666; }
.alert-box span.country { color: #aaaaff; }

/* Info panels */
.info-panel {
    background: #0d1829;
    border: 1px solid #1a3050;
    border-radius: 6px;
    padding: 14px;
    margin: 6px 0;
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.75rem;
}

/* Status dot */
.dot-red    { display:inline-block; width:8px; height:8px; border-radius:50%; background:#ff3333; margin-right:6px; animation: pulse-red 1.5s infinite; }
.dot-green  { display:inline-block; width:8px; height:8px; border-radius:50%; background:#00ff88; margin-right:6px; }
.dot-yellow { display:inline-block; width:8px; height:8px; border-radius:50%; background:#ffcc00; margin-right:6px; }

@keyframes pulse-red {
    0%,100% { box-shadow: 0 0 0 0 rgba(255,51,51,0.6); }
    50%      { box-shadow: 0 0 0 6px rgba(255,51,51,0); }
}

/* Tables */
.dataframe { font-family: 'Share Tech Mono', monospace !important; font-size:0.75rem !important; }
.dataframe th { background: #0d1829 !important; color: #00d4ff !important; }
.dataframe td { background: #090d18 !important; color: #c0d0e0 !important; }

/* Plotly charts background override */
.js-plotly-plot .plotly .bg { fill: transparent !important; }
</style>
""", unsafe_allow_html=True)

# ─── SAMPLE DATA GENERATION ────────────────────────────────────────────────────
@st.cache_data
def generate_attack_data(n=3500):
    random.seed(42)
    np.random.seed(42)

    # Attacker IP pools by country
    ip_pools = {
        "China":         [f"218.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}" for _ in range(60)],
        "Russia":        [f"185.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}" for _ in range(40)],
        "Netherlands":   [f"45.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"  for _ in range(30)],
        "USA":           [f"104.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}" for _ in range(25)],
        "Brazil":        [f"189.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}" for _ in range(20)],
        "India":         [f"103.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}" for _ in range(18)],
        "Germany":       [f"78.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"  for _ in range(15)],
        "Vietnam":       [f"113.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}" for _ in range(14)],
        "France":        [f"91.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"  for _ in range(10)],
        "Ukraine":       [f"176.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}" for _ in range(10)],
        "Iran":          [f"5.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"   for _ in range(8)],
        "South Korea":   [f"211.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}" for _ in range(7)],
        "Turkey":        [f"88.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"  for _ in range(6)],
        "Indonesia":     [f"180.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}" for _ in range(5)],
        "Bangladesh":    [f"103.{random.randint(200,255)}.{random.randint(1,255)}.{random.randint(1,255)}" for _ in range(4)],
    }

    country_weights = {k: len(v) for k, v in ip_pools.items()}
    total_w = sum(country_weights.values())
    countries = list(country_weights.keys())
    weights   = [country_weights[c]/total_w for c in countries]

    # Common SSH usernames in bruteforce
    usernames = [
        "root","admin","ubuntu","user","guest","test","pi","oracle","postgres",
        "mysql","ftpuser","deploy","git","jenkins","vagrant","hadoop","tomcat",
        "www-data","nginx","docker","ec2-user","centos","debian","administrator",
        "support","backup","webmaster","info","mail","ftp","anonymous","nagios",
        "zabbix","monitor","operator","db2","temp","demo","student","hadoop",
    ]
    username_weights = [25,15,8,6,5,5,4,3,3,3,2,2,2,2,2,2,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]
    username_weights = username_weights[:len(usernames)]

    # Password dictionary
    passwords = [
        "123456","password","admin","root","12345","123456789","1234","qwerty",
        "abc123","letmein","monkey","1234567890","password1","iloveyou","admin123",
        "welcome","login","passw0rd","master","hello","shadow","sunshine","princess",
        "dragon","pass","test","root123","toor","alpine","raspberry","changeme",
        "system","manager","service","cisco","default","public","private","secret",
        "P@ssw0rd","Admin@123","!@#$%^","password123","qwerty123","abc@123",
    ]

    # Attack types
    attack_types = ["Brute Force", "Dictionary Attack", "Credential Stuffing", "Spray Attack"]
    attack_type_weights = [0.45, 0.30, 0.15, 0.10]

    # Outcomes
    outcomes = ["BLOCKED", "FAILED", "TIMEOUT", "SUCCESS"]
    outcome_weights = [0.55, 0.35, 0.08, 0.02]   # rare success for realism

    # Port variations (mostly 22, some others)
    ports = [22, 22, 22, 22, 22, 2222, 2222, 22222, 8022]

    # Generate timestamps over last 30 days
    end_dt   = datetime.now()
    start_dt = end_dt - timedelta(days=30)

    # Attack intensity varies by hour (peak at night UTC)
    timestamps = []
    for _ in range(n):
        day_offset = random.randint(0, 29)
        # Hour distribution: heavier 0-6 UTC and 12-16 UTC
        hour = random.choices(range(24), weights=[
            5,6,7,8,7,5,4,3,3,3,3,3,4,5,6,6,5,4,4,4,4,4,4,4
        ])[0]
        minute  = random.randint(0, 59)
        second  = random.randint(0, 59)
        ts = start_dt + timedelta(days=day_offset, hours=hour, minutes=minute, seconds=second)
        timestamps.append(ts)

    timestamps.sort()

    # Build dataframe
    rows = []
    for ts in timestamps:
        country   = random.choices(countries, weights=weights)[0]
        ip        = random.choice(ip_pools[country])
        username  = random.choices(usernames, weights=username_weights)[0]
        password  = random.choice(passwords)
        port      = random.choice(ports)
        atype     = random.choices(attack_types, weights=attack_type_weights)[0]
        outcome   = random.choices(outcomes, weights=outcome_weights)[0]
        attempts  = random.randint(1, 500) if atype == "Brute Force" else random.randint(1, 50)
        duration  = round(random.uniform(0.1, 45.0), 2)
        ssh_ver   = random.choice(["SSH-2.0-OpenSSH_7.4","SSH-2.0-libssh2_1.9.0",
                                   "SSH-2.0-Paramiko","SSH-2.0-Go","SSH-2.0-PuTTY"])
        rows.append({
            "timestamp":    ts,
            "ip":           ip,
            "country":      country,
            "username":     username,
            "password":     password,
            "port":         port,
            "attack_type":  atype,
            "outcome":      outcome,
            "attempts":     attempts,
            "duration_sec": duration,
            "ssh_client":   ssh_ver,
        })

    df = pd.DataFrame(rows)
    df["date"] = df["timestamp"].dt.date
    df["hour"] = df["timestamp"].dt.hour
    df["day_of_week"] = df["timestamp"].dt.day_name()
    df["week"] = df["timestamp"].dt.isocalendar().week.astype(int)
    return df

# ─── COUNTRY ISO MAP ───────────────────────────────────────────────────────────
COUNTRY_ISO = {
    "China":"CHN","Russia":"RUS","Netherlands":"NLD","USA":"USA","Brazil":"BRA",
    "India":"IND","Germany":"DEU","Vietnam":"VNM","France":"FRA","Ukraine":"UKR",
    "Iran":"IRN","South Korea":"KOR","Turkey":"TUR","Indonesia":"IDN","Bangladesh":"BGD",
}

# ─── LOAD DATA ─────────────────────────────────────────────────────────────────
df = generate_attack_data(3500)

# ─── SIDEBAR ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("""
    <div style='text-align:center; padding:10px 0 20px 0;'>
        <div style='font-size:2.5rem;'>🍯</div>
        <div style='font-family:"Share Tech Mono",monospace; color:#00d4ff; font-size:1rem; letter-spacing:2px;'>SSH HONEYPOT</div>
        <div style='font-family:"Share Tech Mono",monospace; color:#4a7fa5; font-size:0.65rem; letter-spacing:3px;'>THREAT INTELLIGENCE</div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown('<div class="section-header">⚙ FILTERS</div>', unsafe_allow_html=True)

    date_range = st.date_input(
        "Date Range",
        value=[df["timestamp"].min().date(), df["timestamp"].max().date()],
        min_value=df["timestamp"].min().date(),
        max_value=df["timestamp"].max().date(),
    )

    selected_countries = st.multiselect(
        "Filter by Country",
        options=sorted(df["country"].unique()),
        default=[],
        placeholder="All countries"
    )

    selected_outcomes = st.multiselect(
        "Filter by Outcome",
        options=df["outcome"].unique().tolist(),
        default=[],
        placeholder="All outcomes"
    )

    selected_attacks = st.multiselect(
        "Attack Type",
        options=df["attack_type"].unique().tolist(),
        default=[],
        placeholder="All types"
    )

    st.markdown("---")
    st.markdown('<div class="section-header">📡 HONEYPOT STATUS</div>', unsafe_allow_html=True)
    st.markdown('<div class="info-panel"><span class="dot-green"></span>Honeypot: <b style="color:#00ff88">ACTIVE</b></div>', unsafe_allow_html=True)
    st.markdown('<div class="info-panel"><span class="dot-red"></span>Threat Level: <b style="color:#ff3333">HIGH</b></div>', unsafe_allow_html=True)
    st.markdown(f'<div class="info-panel"><span class="dot-yellow"></span>Listening on: <b style="color:#ffcc00">0.0.0.0:22</b></div>', unsafe_allow_html=True)
    st.markdown('<div class="info-panel" style="font-size:0.7rem; color:#4a7fa5;">Node: honeypot-prod-01<br>IP: 192.168.1.100<br>Uptime: 30d 4h 22m</div>', unsafe_allow_html=True)

    st.markdown("---")
    st.caption("⚠️ Demo Data — Educational Use Only")

# ─── APPLY FILTERS ─────────────────────────────────────────────────────────────
filtered = df.copy()
if len(date_range) == 2:
    filtered = filtered[
        (filtered["timestamp"].dt.date >= date_range[0]) &
        (filtered["timestamp"].dt.date <= date_range[1])
    ]
if selected_countries:
    filtered = filtered[filtered["country"].isin(selected_countries)]
if selected_outcomes:
    filtered = filtered[filtered["outcome"].isin(selected_outcomes)]
if selected_attacks:
    filtered = filtered[filtered["attack_type"].isin(selected_attacks)]

# ─── HEADER ────────────────────────────────────────────────────────────────────
st.markdown("""
<div style='display:flex; align-items:center; gap:16px; margin-bottom:8px;'>
    <div>
        <h1 style='margin:0; color:#ffffff; font-size:2rem; letter-spacing:2px;'>🍯 SSH HONEYPOT DASHBOARD</h1>
        <p style='margin:2px 0 0 0; color:#4a7fa5; font-family:"Share Tech Mono",monospace; font-size:0.72rem; letter-spacing:2px;'>
            BRUTEFORCE ATTACK INTELLIGENCE PLATFORM &nbsp;|&nbsp; DEMO MODE
        </p>
    </div>
    <div style='margin-left:auto; font-family:"Share Tech Mono",monospace; font-size:0.7rem; color:#00d4ff; text-align:right;'>
        <span class="dot-red" style="display:inline-block; width:8px; height:8px; border-radius:50%; background:#ff3333; margin-right:4px;"></span>
        LIVE MONITORING<br>
        <span style='color:#4a7fa5;'>Last updated: """ + datetime.now().strftime("%Y-%m-%d %H:%M:%S") + """</span>
    </div>
</div>
<hr style='border-color:#1a3050; margin-bottom:20px;'>
""", unsafe_allow_html=True)

# ─── KPI METRICS ───────────────────────────────────────────────────────────────
col1, col2, col3, col4, col5, col6 = st.columns(6)
total_attacks     = len(filtered)
unique_ips        = filtered["ip"].nunique()
blocked_attacks   = len(filtered[filtered["outcome"] == "BLOCKED"])
successful        = len(filtered[filtered["outcome"] == "SUCCESS"])
top_country       = filtered["country"].value_counts().idxmax() if len(filtered) > 0 else "N/A"
total_attempts    = filtered["attempts"].sum()

prev = df[df["timestamp"].dt.date < date_range[0]] if len(date_range) == 2 else df
prev_attacks = max(len(prev), 1)

col1.metric("🎯 Total Attacks",     f"{total_attacks:,}",       f"+{total_attacks - prev_attacks:,}")
col2.metric("🌐 Unique IPs",        f"{unique_ips:,}",          f"+{unique_ips - df['ip'].nunique()//2}")
col3.metric("🚫 Blocked",           f"{blocked_attacks:,}",     f"{blocked_attacks/max(total_attacks,1)*100:.1f}%")
col4.metric("⚠️ Breached",          f"{successful:,}",          delta_color="inverse" if successful > 0 else "normal")
col5.metric("🌍 Top Origin",        top_country)
col6.metric("🔑 Total Attempts",    f"{total_attempts:,}")

st.markdown("<br>", unsafe_allow_html=True)

# ─── ROW 1: Timeline + World Map ───────────────────────────────────────────────
c1, c2 = st.columns([3, 2])

with c1:
    st.markdown('<div class="section-header">📈 ATTACK TIMELINE (DAILY)</div>', unsafe_allow_html=True)
    daily = filtered.groupby("date").size().reset_index(name="attacks")
    daily["date"] = pd.to_datetime(daily["date"])

    fig_timeline = go.Figure()
    fig_timeline.add_trace(go.Scatter(
        x=daily["date"], y=daily["attacks"],
        mode="lines",
        fill="tozeroy",
        fillcolor="rgba(0,212,255,0.08)",
        line=dict(color="#00d4ff", width=2),
        hovertemplate="<b>%{x|%b %d}</b><br>Attacks: %{y:,}<extra></extra>",
    ))

    # Add outcome breakdown
    for outcome, color in [("BLOCKED","#ff6600"),("SUCCESS","#ff3333"),("FAILED","#4a7fa5")]:
        sub = filtered[filtered["outcome"]==outcome].groupby("date").size().reset_index(name="count")
        sub["date"] = pd.to_datetime(sub["date"])
        fig_timeline.add_trace(go.Bar(
            x=sub["date"], y=sub["count"],
            name=outcome, marker_color=color, opacity=0.6,
            hovertemplate=f"<b>%{{x|%b %d}}</b><br>{outcome}: %{{y:,}}<extra></extra>",
        ))

    fig_timeline.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Share Tech Mono", color="#c0d0e0", size=11),
        margin=dict(l=10,r=10,t=10,b=10),
        height=280,
        xaxis=dict(gridcolor="#1a3050", linecolor="#1a3050", tickformat="%b %d"),
        yaxis=dict(gridcolor="#1a3050", linecolor="#1a3050"),
        legend=dict(bgcolor="rgba(0,0,0,0)", x=0, y=1),
        barmode="stack",
        hovermode="x unified",
    )
    st.plotly_chart(fig_timeline, use_container_width=True, config={"displayModeBar": False})

with c2:
    st.markdown('<div class="section-header">🌍 ATTACK ORIGINS</div>', unsafe_allow_html=True)
    country_counts = filtered["country"].value_counts().reset_index()
    country_counts.columns = ["country", "attacks"]
    country_counts["iso"] = country_counts["country"].map(COUNTRY_ISO)

    fig_map = go.Figure(go.Choropleth(
        locations=country_counts["iso"],
        z=country_counts["attacks"],
        colorscale=[[0,"#0a1a2e"],[0.3,"#003366"],[0.6,"#0066cc"],[1,"#ff3333"]],
        marker_line_color="#1a3050",
        marker_line_width=0.5,
        colorbar=dict(
            thickness=10, len=0.7,
            tickfont=dict(family="Share Tech Mono", color="#c0d0e0", size=9),
            bgcolor="rgba(0,0,0,0)",
        ),
        hovertemplate="<b>%{location}</b><br>Attacks: %{z:,}<extra></extra>",
    ))
    fig_map.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        geo=dict(
            bgcolor="rgba(0,0,0,0)",
            showframe=False, showcoastlines=True,
            coastlinecolor="#1a3050", landcolor="#0d1829",
            oceancolor="#080d18", showocean=True,
            lakecolor="#080d18",
            projection_type="natural earth",
        ),
        margin=dict(l=0,r=0,t=0,b=0),
        height=280,
        font=dict(family="Share Tech Mono", color="#c0d0e0"),
    )
    st.plotly_chart(fig_map, use_container_width=True, config={"displayModeBar": False})

# ─── ROW 2: Username, Password, Attack Type, Hour Heatmap ──────────────────────
c1, c2, c3, c4 = st.columns(4)

with c1:
    st.markdown('<div class="section-header">👤 TOP USERNAMES</div>', unsafe_allow_html=True)
    top_users = filtered["username"].value_counts().head(10).reset_index()
    top_users.columns = ["username","count"]
    fig_u = go.Figure(go.Bar(
        x=top_users["count"], y=top_users["username"],
        orientation="h",
        marker=dict(
            color=top_users["count"],
            colorscale=[[0,"#0d2040"],[1,"#00d4ff"]],
            line=dict(color="rgba(0,0,0,0)"),
        ),
        hovertemplate="<b>%{y}</b>: %{x:,}<extra></extra>",
    ))
    fig_u.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Share Tech Mono", color="#c0d0e0", size=10),
        margin=dict(l=0,r=10,t=5,b=5), height=280,
        xaxis=dict(gridcolor="#1a3050", showticklabels=False),
        yaxis=dict(gridcolor="rgba(0,0,0,0)", categoryorder="total ascending"),
    )
    st.plotly_chart(fig_u, use_container_width=True, config={"displayModeBar": False})

with c2:
    st.markdown('<div class="section-header">🔑 TOP PASSWORDS</div>', unsafe_allow_html=True)
    top_pass = filtered["password"].value_counts().head(10).reset_index()
    top_pass.columns = ["password","count"]
    fig_p = go.Figure(go.Bar(
        x=top_pass["count"], y=top_pass["password"],
        orientation="h",
        marker=dict(
            color=top_pass["count"],
            colorscale=[[0,"#200a0a"],[1,"#ff3333"]],
        ),
        hovertemplate="<b>%{y}</b>: %{x:,}<extra></extra>",
    ))
    fig_p.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Share Tech Mono", color="#c0d0e0", size=10),
        margin=dict(l=0,r=10,t=5,b=5), height=280,
        xaxis=dict(gridcolor="#1a3050", showticklabels=False),
        yaxis=dict(gridcolor="rgba(0,0,0,0)", categoryorder="total ascending"),
    )
    st.plotly_chart(fig_p, use_container_width=True, config={"displayModeBar": False})

with c3:
    st.markdown('<div class="section-header">⚡ ATTACK TYPES</div>', unsafe_allow_html=True)
    atypes = filtered["attack_type"].value_counts().reset_index()
    atypes.columns = ["type","count"]
    colors = ["#00d4ff","#ff6600","#ff3333","#ffcc00"]
    fig_at = go.Figure(go.Pie(
        labels=atypes["type"], values=atypes["count"],
        hole=0.55,
        marker=dict(colors=colors[:len(atypes)], line=dict(color="#0a0e1a", width=2)),
        textfont=dict(family="Share Tech Mono", color="#c0d0e0", size=9),
        hovertemplate="<b>%{label}</b><br>%{value:,} attacks (%{percent})<extra></extra>",
    ))
    fig_at.add_annotation(
        text=f"<b>{total_attacks:,}</b><br><span style='font-size:9px'>TOTAL</span>",
        font=dict(family="Share Tech Mono", color="#00d4ff", size=13),
        showarrow=False, x=0.5, y=0.5,
    )
    fig_at.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Share Tech Mono", color="#c0d0e0"),
        margin=dict(l=0,r=0,t=5,b=5), height=280,
        legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(size=9)),
        showlegend=True,
    )
    st.plotly_chart(fig_at, use_container_width=True, config={"displayModeBar": False})

with c4:
    st.markdown('<div class="section-header">🕐 HOURLY INTENSITY</div>', unsafe_allow_html=True)
    hourly = filtered["hour"].value_counts().sort_index().reset_index()
    hourly.columns = ["hour","count"]
    # Fill missing hours
    all_hours = pd.DataFrame({"hour": range(24)})
    hourly = all_hours.merge(hourly, on="hour", how="left").fillna(0)

    fig_h = go.Figure(go.Bar(
        x=hourly["hour"], y=hourly["count"],
        marker=dict(
            color=hourly["count"],
            colorscale=[[0,"#0d2040"],[0.5,"#006699"],[1,"#ff3333"]],
            line=dict(color="rgba(0,0,0,0)"),
        ),
        hovertemplate="<b>%{x}:00 UTC</b><br>Attacks: %{y:,.0f}<extra></extra>",
    ))
    fig_h.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Share Tech Mono", color="#c0d0e0", size=9),
        margin=dict(l=0,r=5,t=5,b=5), height=280,
        xaxis=dict(gridcolor="#1a3050", tickvals=list(range(0,24,4)),
                   ticktext=[f"{h:02d}h" for h in range(0,24,4)]),
        yaxis=dict(gridcolor="#1a3050"),
    )
    st.plotly_chart(fig_h, use_container_width=True, config={"displayModeBar": False})

# ─── ROW 3: Heatmap + Country Bar + SSH Clients ────────────────────────────────
c1, c2, c3 = st.columns([3, 2, 2])

with c1:
    st.markdown('<div class="section-header">🔥 ATTACK HEATMAP (Hour × Day)</div>', unsafe_allow_html=True)
    day_order = ["Monday","Tuesday","Wednesday","Thursday","Friday","Saturday","Sunday"]
    heat = filtered.groupby(["day_of_week","hour"]).size().reset_index(name="count")
    heat_pivot = heat.pivot(index="day_of_week", columns="hour", values="count").reindex(day_order).fillna(0)

    fig_heat = go.Figure(go.Heatmap(
        z=heat_pivot.values,
        x=[f"{h:02d}h" for h in range(24)],
        y=day_order,
        colorscale=[[0,"#080d18"],[0.3,"#0d2040"],[0.6,"#003399"],[0.85,"#cc3300"],[1,"#ff0000"]],
        hovertemplate="<b>%{y} %{x}</b><br>Attacks: %{z:,.0f}<extra></extra>",
        showscale=True,
        colorbar=dict(thickness=10, tickfont=dict(family="Share Tech Mono", color="#c0d0e0", size=8)),
    ))
    fig_heat.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Share Tech Mono", color="#c0d0e0", size=10),
        margin=dict(l=10,r=10,t=5,b=10), height=240,
        xaxis=dict(side="top"),
    )
    st.plotly_chart(fig_heat, use_container_width=True, config={"displayModeBar": False})

with c2:
    st.markdown('<div class="section-header">🌐 ATTACKS BY COUNTRY</div>', unsafe_allow_html=True)
    ctry = filtered["country"].value_counts().head(10).reset_index()
    ctry.columns = ["country","count"]
    fig_c = go.Figure(go.Bar(
        x=ctry["count"], y=ctry["country"],
        orientation="h",
        marker=dict(
            color=ctry["count"],
            colorscale=[[0,"#0d2040"],[1,"#ff6600"]],
        ),
        hovertemplate="<b>%{y}</b>: %{x:,}<extra></extra>",
    ))
    fig_c.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Share Tech Mono", color="#c0d0e0", size=10),
        margin=dict(l=0,r=10,t=5,b=5), height=240,
        xaxis=dict(gridcolor="#1a3050", showticklabels=False),
        yaxis=dict(gridcolor="rgba(0,0,0,0)", categoryorder="total ascending"),
    )
    st.plotly_chart(fig_c, use_container_width=True, config={"displayModeBar": False})

with c3:
    st.markdown('<div class="section-header">🖥 SSH CLIENT FINGERPRINTS</div>', unsafe_allow_html=True)
    clients = filtered["ssh_client"].value_counts().reset_index()
    clients.columns = ["client","count"]
    clients["short"] = clients["client"].str.replace("SSH-2.0-","",regex=False)
    fig_cl = go.Figure(go.Pie(
        labels=clients["short"], values=clients["count"],
        hole=0.4,
        marker=dict(colors=["#00d4ff","#ff6600","#ff3333","#ffcc00","#00ff88"],
                    line=dict(color="#0a0e1a", width=2)),
        textfont=dict(family="Share Tech Mono", color="#c0d0e0", size=8),
        hovertemplate="<b>%{label}</b><br>%{value:,}<extra></extra>",
    ))
    fig_cl.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Share Tech Mono", color="#c0d0e0"),
        margin=dict(l=0,r=0,t=5,b=5), height=240,
        legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(size=8)),
    )
    st.plotly_chart(fig_cl, use_container_width=True, config={"displayModeBar": False})

# ─── ROW 4: Outcome breakdown + Attempts distribution ──────────────────────────
c1, c2 = st.columns(2)

with c1:
    st.markdown('<div class="section-header">📊 OUTCOME BREAKDOWN OVER TIME</div>', unsafe_allow_html=True)
    outcome_daily = filtered.groupby(["date","outcome"]).size().reset_index(name="count")
    outcome_daily["date"] = pd.to_datetime(outcome_daily["date"])
    colors_map = {"BLOCKED":"#ff6600","FAILED":"#4a7fa5","TIMEOUT":"#ffcc00","SUCCESS":"#ff3333"}
    fig_od = go.Figure()
    for outcome in ["BLOCKED","FAILED","TIMEOUT","SUCCESS"]:
        sub = outcome_daily[outcome_daily["outcome"]==outcome]
        fig_od.add_trace(go.Scatter(
            x=sub["date"], y=sub["count"],
            name=outcome,
            mode="lines",
            stackgroup="one",
            fillcolor=colors_map.get(outcome,"#888") + "99",
            line=dict(color=colors_map.get(outcome,"#888"), width=1),
            hovertemplate=f"<b>%{{x|%b %d}}</b><br>{outcome}: %{{y:,}}<extra></extra>",
        ))
    fig_od.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Share Tech Mono", color="#c0d0e0", size=10),
        margin=dict(l=10,r=10,t=5,b=10), height=220,
        xaxis=dict(gridcolor="#1a3050", tickformat="%b %d"),
        yaxis=dict(gridcolor="#1a3050"),
        legend=dict(bgcolor="rgba(0,0,0,0)"),
        hovermode="x unified",
    )
    st.plotly_chart(fig_od, use_container_width=True, config={"displayModeBar": False})

with c2:
    st.markdown('<div class="section-header">🎲 ATTEMPT COUNT DISTRIBUTION</div>', unsafe_allow_html=True)
    fig_dist = go.Figure(go.Histogram(
        x=filtered["attempts"],
        nbinsx=50,
        marker=dict(
            color=filtered["attempts"].values,
            colorscale=[[0,"#003366"],[0.5,"#0066cc"],[1,"#ff3333"]],
            line=dict(color="rgba(0,0,0,0)"),
        ),
        hovertemplate="Attempts ~%{x}: %{y:,} sessions<extra></extra>",
    ))
    fig_dist.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Share Tech Mono", color="#c0d0e0", size=10),
        margin=dict(l=10,r=10,t=5,b=10), height=220,
        xaxis=dict(gridcolor="#1a3050", title="Attempts per Session"),
        yaxis=dict(gridcolor="#1a3050", title="# Sessions"),
        bargap=0.05,
    )
    st.plotly_chart(fig_dist, use_container_width=True, config={"displayModeBar": False})

# ─── ROW 5: LIVE ATTACK LOG ────────────────────────────────────────────────────
st.markdown('<div class="section-header">🔴 RECENT ATTACK LOG</div>', unsafe_allow_html=True)

# Build HTML live feed
recent = filtered.sort_values("timestamp", ascending=False).head(30)

log_html = ""
for _, row in recent.iterrows():
    outcome = row["outcome"]
    if outcome == "SUCCESS":
        badge_style = "background:#3a0000; color:#ff3333; border:1px solid #ff3333;"
        icon = "💀"
    elif outcome == "BLOCKED":
        badge_style = "background:#2a1500; color:#ff6600; border:1px solid #ff6600;"
        icon = "🚫"
    elif outcome == "TIMEOUT":
        badge_style = "background:#2a2000; color:#ffcc00; border:1px solid #ffcc00;"
        icon = "⏱"
    else:
        badge_style = "background:#0d1829; color:#4a7fa5; border:1px solid #1a3050;"
        icon = "❌"

    log_html += f"""
    <div style='display:flex; align-items:center; gap:12px; padding:7px 12px; 
                border-bottom:1px solid #0d1829; font-family:"Share Tech Mono",monospace; font-size:0.72rem;
                background:{"#1a0000" if outcome=="SUCCESS" else "#090d18"};'>
        <span style='color:#4a7fa5; min-width:130px;'>{row["timestamp"].strftime("%m/%d %H:%M:%S")}</span>
        <span style='color:#ff9900; min-width:130px;'>{row["ip"]}</span>
        <span style='color:#aaaaff; min-width:90px;'>{row["country"]}</span>
        <span style='color:#00ff88; min-width:90px;'>{row["username"]}</span>
        <span style='color:#ff6666; min-width:110px;'>{row["password"][:12]}{"…" if len(row["password"])>12 else ""}</span>
        <span style='color:#888; min-width:60px;'>:{row["port"]}</span>
        <span style='color:#aaa; min-width:120px;'>{row["attack_type"]}</span>
        <span style='padding:2px 8px; border-radius:3px; {badge_style}'>{icon} {outcome}</span>
    </div>
    """

header_html = """
<div style='display:flex; gap:12px; padding:8px 12px; background:#0d1829; 
            font-family:"Share Tech Mono",monospace; font-size:0.65rem; color:#4a7fa5;
            border-bottom:2px solid #1a3050; letter-spacing:2px; text-transform:uppercase;'>
    <span style='min-width:130px;'>Timestamp</span>
    <span style='min-width:130px;'>IP Address</span>
    <span style='min-width:90px;'>Country</span>
    <span style='min-width:90px;'>Username</span>
    <span style='min-width:110px;'>Password</span>
    <span style='min-width:60px;'>Port</span>
    <span style='min-width:120px;'>Attack Type</span>
    <span>Outcome</span>
</div>
"""

st.markdown(f"""
<div style='background:#090d18; border:1px solid #1a3050; border-radius:6px; overflow:hidden; max-height:380px; overflow-y:auto;'>
{header_html}{log_html}
</div>
""", unsafe_allow_html=True)

# ─── ROW 6: Top Attacker Details ───────────────────────────────────────────────
st.markdown("<br>", unsafe_allow_html=True)
st.markdown('<div class="section-header">🎯 TOP THREAT ACTORS</div>', unsafe_allow_html=True)

top_ips = (
    filtered.groupby("ip")
    .agg(
        attacks=("ip","count"),
        country=("country","first"),
        attempts=("attempts","sum"),
        last_seen=("timestamp","max"),
        usernames_tried=("username","nunique"),
        outcomes=("outcome", lambda x: ", ".join(x.value_counts().head(2).index.tolist())),
    )
    .sort_values("attacks", ascending=False)
    .head(15)
    .reset_index()
)
top_ips["last_seen"] = top_ips["last_seen"].dt.strftime("%Y-%m-%d %H:%M")

# Style the dataframe
def color_outcome(val):
    if "SUCCESS" in str(val): return "color: #ff3333; font-weight:bold"
    if "BLOCKED" in str(val): return "color: #ff6600"
    return "color: #4a7fa5"

st.dataframe(
    top_ips.rename(columns={
        "ip":"IP Address","attacks":"Total Attacks","country":"Country",
        "attempts":"Pwd Attempts","last_seen":"Last Seen",
        "usernames_tried":"Usernames Tried","outcomes":"Top Outcomes"
    }),
    use_container_width=True,
    height=420,
    hide_index=True,
)

# ─── ROW 7: Download Sample Data ───────────────────────────────────────────────
st.markdown("<br>", unsafe_allow_html=True)
st.markdown('<div class="section-header">📥 EXPORT DATA</div>', unsafe_allow_html=True)
dcol1, dcol2, dcol3 = st.columns(3)

with dcol1:
    csv_all = filtered.drop(columns=["date","hour","day_of_week","week"]).to_csv(index=False)
    st.download_button("⬇ Download Full Log (CSV)", csv_all, "ssh_honeypot_full.csv", "text/csv", use_container_width=True)

with dcol2:
    csv_top = top_ips.to_csv(index=False)
    st.download_button("⬇ Download Top Attackers (CSV)", csv_top, "top_attackers.csv", "text/csv", use_container_width=True)

with dcol3:
    breached = filtered[filtered["outcome"]=="SUCCESS"]
    csv_breach = breached.to_csv(index=False)
    st.download_button("⬇ Download Breach Events (CSV)", csv_breach, "breaches.csv", "text/csv", use_container_width=True)

# ─── FOOTER ────────────────────────────────────────────────────────────────────
st.markdown("""
<hr style='border-color:#1a3050; margin-top:30px;'>
<div style='text-align:center; font-family:"Share Tech Mono",monospace; font-size:0.65rem; color:#2a4060; padding:10px 0;'>
    SSH HONEYPOT INTELLIGENCE PLATFORM &nbsp;|&nbsp; DEMO / EDUCATIONAL USE ONLY &nbsp;|&nbsp;
    ALL DATA IS SYNTHETICALLY GENERATED &nbsp;|&nbsp; NO REAL SYSTEMS WERE INVOLVED
</div>
""", unsafe_allow_html=True)
