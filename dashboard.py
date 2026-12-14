import streamlit as st
import json
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime
import os
import time
import subprocess

st.set_page_config(
    page_title="NGFW-AI Dashboard",
    page_icon="shield",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700;900&family=Share+Tech+Mono&family=Rajdhani:wght@300;400;600;700&display=swap');
.stApp {
    background: linear-gradient(135deg, #0a0e1a 0%, #0d1b2a 50%, #0a1628 100%);
    color: #e0e6f0;
}
section[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #0d1b2a 0%, #0a1220 100%);
    border-right: 1px solid #1e3a5f;
}
.main-title {
    font-family: 'Orbitron', monospace;
    font-size: 2.2rem;
    font-weight: 900;
    background: linear-gradient(90deg, #00d4ff, #0088ff, #00ff88);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    text-align: center;
    letter-spacing: 3px;
    margin-bottom: 0;
}
.sub-title {
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.75rem;
    color: #4a9eff;
    text-align: center;
    letter-spacing: 5px;
    margin-top: 4px;
    opacity: 0.8;
}
.metric-card {
    background: linear-gradient(135deg, #0d1b2a 0%, #112233 100%);
    border: 1px solid #1e3a5f;
    border-radius: 12px;
    padding: 20px;
    text-align: center;
    position: relative;
    overflow: hidden;
    box-shadow: 0 4px 20px rgba(0, 100, 255, 0.1);
}
.metric-card::before {
    content: '';
    position: absolute;
    top: 0; left: 0; right: 0;
    height: 2px;
    background: linear-gradient(90deg, transparent, #00d4ff, transparent);
}
.metric-value {
    font-family: 'Orbitron', monospace;
    font-size: 2.5rem;
    font-weight: 900;
    line-height: 1;
}
.metric-label {
    font-family: 'Rajdhani', sans-serif;
    font-size: 0.8rem;
    letter-spacing: 2px;
    text-transform: uppercase;
    opacity: 0.7;
    margin-top: 8px;
}
.metric-blocked { color: #ff4444; }
.metric-alerts  { color: #ff8800; }
.metric-active  { color: #00ff88; }
.metric-normal  { color: #4a9eff; }
.section-header {
    font-family: 'Orbitron', monospace;
    font-size: 0.85rem;
    color: #4a9eff;
    letter-spacing: 3px;
    text-transform: uppercase;
    border-bottom: 1px solid #1e3a5f;
    padding-bottom: 8px;
    margin-bottom: 16px;
}
::-webkit-scrollbar { width: 4px; }
::-webkit-scrollbar-track { background: #0a0e1a; }
::-webkit-scrollbar-thumb { background: #1e3a5f; border-radius: 2px; }
</style>
""", unsafe_allow_html=True)

LOG_FILE = '/home/user/ngfw_ia.log'

def load_alerts():
    alerts = []
    if not os.path.exists(LOG_FILE):
        return pd.DataFrame()
    try:
        with open(LOG_FILE, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    parts = line.split('] ', 1)
                    if len(parts) < 2:
                        continue
                    timestamp = parts[0].replace('[', '')
                    content = parts[1]
                    alert = {
                        'timestamp': timestamp,
                        'type': 'INFO',
                        'src_ip': '',
                        'dest': '',
                        'details': content
                    }
                    if 'IP BLOQUEE' in content or 'BLOQUEE' in content:
                        alert['type'] = 'BLOCKED'
                        if ':' in content:
                            ip_part = content.split(':')
                            if len(ip_part) > 1:
                                alert['src_ip'] = ip_part[1].strip().split()[0]
                    elif 'ALERTE SURICATA' in content:
                        alert['type'] = 'ATTACK'
                        if '|' in content:
                            parts2 = content.split('|')
                            if len(parts2) > 1:
                                alert['details'] = parts2[1].strip()
                            if len(parts2) > 2:
                                flow = parts2[2].strip()
                                if '->' in flow:
                                    alert['src_ip'] = flow.split('->')[0].strip()
                                    alert['dest'] = flow.split('->')[1].strip()
                    elif 'IA DETECTE' in content or 'IA D' in content:
                        alert['type'] = 'AI_DETECT'
                        if '|' in content:
                            parts2 = content.split('|')
                            if len(parts2) > 1:
                                alert['details'] = parts2[1].strip()
                            if len(parts2) > 2:
                                flow = parts2[2].strip()
                                if '->' in flow:
                                    alert['src_ip'] = flow.split('->')[0].strip()
                    elif 'FLOW SUSPECT' in content:
                        alert['type'] = 'SUSPECT'
                    alerts.append(alert)
                except:
                    continue
    except:
        pass
    return pd.DataFrame(alerts) if alerts else pd.DataFrame()

def get_nft_blocked():
    try:
        result = subprocess.run(
            ['sudo', 'nft', 'list', 'ruleset'],
            capture_output=True, text=True
        )
        lines = result.stdout.split('\n')
        ips = []
        for line in lines:
            if 'saddr' in line and 'drop' in line:
                parts = line.strip().split()
                for i, p in enumerate(parts):
                    if p == 'saddr' and i+1 < len(parts):
                        ips.append(parts[i+1])
        return list(set(ips))
    except:
        return []

def check_suricata():
    try:
        result = subprocess.run(
            ['systemctl', 'is-active', 'suricata'],
            capture_output=True, text=True
        )
        return result.stdout.strip() == 'active'
    except:
        return False

with st.sidebar:
    st.markdown("""
    <div style='text-align:center; padding: 20px 0;'>
        <div style='font-family: Orbitron, monospace; font-size: 1.2rem;
                    color: #00d4ff; letter-spacing: 3px;'>NGFW-AI</div>
        <div style='font-family: Share Tech Mono, monospace; font-size: 0.65rem;
                    color: #4a9eff; letter-spacing: 2px; margin-top: 4px;'>
            NEXT-GEN FIREWALL</div>
    </div>
    """, unsafe_allow_html=True)
    st.markdown("---")
    st.markdown('<div class="section-header">Services</div>', unsafe_allow_html=True)
    suricata_ok = check_suricata()
    st.markdown(f"""
    <div style='display:flex; justify-content:space-between; align-items:center;
                padding: 8px 0; font-family: Rajdhani, sans-serif;'>
        <span style='color:#aaa;'>Suricata IDS</span>
        <span style='color:{"#00ff88" if suricata_ok else "#ff4444"}; font-weight:700;'>
            {"ACTIF" if suricata_ok else "INACTIF"}
        </span>
    </div>
    <div style='display:flex; justify-content:space-between; align-items:center;
                padding: 8px 0; font-family: Rajdhani, sans-serif;'>
        <span style='color:#aaa;'>nftables</span>
        <span style='color:#00ff88; font-weight:700;'>ACTIF</span>
    </div>
    <div style='display:flex; justify-content:space-between; align-items:center;
                padding: 8px 0; font-family: Rajdhani, sans-serif;'>
        <span style='color:#aaa;'>Module IA</span>
        <span style='color:#00ff88; font-weight:700;'>XGBoost</span>
    </div>
    """, unsafe_allow_html=True)
    st.markdown("---")
    st.markdown('<div class="section-header">Options</div>', unsafe_allow_html=True)
    auto_refresh = st.toggle("Auto-refresh (5s)", value=True)
    max_alerts = st.slider("Alertes affichees", 10, 200, 50)
    st.markdown("---")
    st.markdown("""
    <div style='font-family: Share Tech Mono, monospace; font-size: 0.6rem;
                color: #2a5a8a; text-align: center; padding: 10px;'>
        ENSI 2025/2026<br>
        Hcini Oumayma & Eya Ltifi<br>
        v1.0.0
    </div>
    """, unsafe_allow_html=True)

st.markdown("""
<div style='padding: 20px 0 30px 0;'>
    <div class='main-title'>NGFW INTELLIGENT</div>
    <div class='sub-title'>NEXT-GENERATION FIREWALL — AI-POWERED INTRUSION DETECTION</div>
</div>
""", unsafe_allow_html=True)

df = load_alerts()
blocked_ips = get_nft_blocked()
total_alerts  = len(df[df['type'] == 'ATTACK'])    if not df.empty else 0
total_blocked = len(blocked_ips)
ai_detections = len(df[df['type'] == 'AI_DETECT']) if not df.empty else 0
total_events  = len(df) if not df.empty else 0

col1, col2, col3, col4 = st.columns(4)
with col1:
    st.markdown(f"""
    <div class='metric-card'>
        <div class='metric-value metric-blocked'>{total_blocked}</div>
        <div class='metric-label'>IPs Bloquees</div>
    </div>""", unsafe_allow_html=True)
with col2:
    st.markdown(f"""
    <div class='metric-card'>
        <div class='metric-value metric-alerts'>{total_alerts}</div>
        <div class='metric-label'>Alertes Suricata</div>
    </div>""", unsafe_allow_html=True)
with col3:
    st.markdown(f"""
    <div class='metric-card'>
        <div class='metric-value metric-active'>{ai_detections}</div>
        <div class='metric-label'>Detections IA</div>
    </div>""", unsafe_allow_html=True)
with col4:
    st.markdown(f"""
    <div class='metric-card'>
        <div class='metric-value metric-normal'>{total_events}</div>
        <div class='metric-label'>Total Evenements</div>
    </div>""", unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)

st.markdown('<div class="section-header">🚨 Attaque en cours</div>', unsafe_allow_html=True)
if not df.empty:
    attacks = df[df['type'].isin(['ATTACK', 'BLOCKED', 'AI_DETECT'])]
    if not attacks.empty:
        last = attacks.iloc[-1]
        color = '#ff4444' if last['type'] == 'BLOCKED' else '#ff8800'
        st.markdown(f"""
        <div style='background: rgba(255,68,68,0.1);
                    border: 2px solid {color};
                    border-radius: 12px; padding: 20px;'>
            <div style='font-family: Orbitron, monospace;
                        color: {color}; font-size: 1.2rem;
                        font-weight: 900; letter-spacing: 2px;'>
                ⚠️ {last['details'][:80]}
            </div>
            <div style='font-family: Share Tech Mono, monospace;
                        color: #aaa; font-size: 0.8rem; margin-top: 10px;'>
                IP SOURCE : {last['src_ip']} &nbsp;|&nbsp;
                TYPE : {last['type']} &nbsp;|&nbsp;
                HEURE : {last['timestamp']}
            </div>
        </div>
        """, unsafe_allow_html=True)
    else:
        st.markdown("""
        <div style='background: rgba(0,255,136,0.05); border: 1px solid #00ff88;
                    border-radius: 12px; padding: 20px; text-align: center;'>
            <div style='font-family: Orbitron, monospace; color: #00ff88; font-size: 1rem;'>
                ✅ Aucune attaque detectee
            </div>
        </div>""", unsafe_allow_html=True)
else:
    st.markdown("""
    <div style='background: rgba(0,255,136,0.05); border: 1px solid #00ff88;
                border-radius: 12px; padding: 20px; text-align: center;'>
        <div style='font-family: Orbitron, monospace; color: #00ff88; font-size: 1rem;'>
            ✅ Aucune attaque detectee
        </div>
    </div>""", unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)

col_left, col_right = st.columns([2, 1])
with col_left:
    st.markdown('<div class="section-header">Activite reseau</div>', unsafe_allow_html=True)
    if not df.empty and 'timestamp' in df.columns:
        df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
        df_time = df.dropna(subset=['timestamp'])
        if not df_time.empty:
            df_time['minute'] = df_time['timestamp'].dt.floor('min')
            activity = df_time.groupby(['minute', 'type']).size().reset_index(name='count')
            fig = px.line(
                activity, x='minute', y='count', color='type',
                color_discrete_map={
                    'ATTACK': '#ff4444',
                    'BLOCKED': '#ff8800',
                    'AI_DETECT': '#00ff88',
                    'SUSPECT': '#4a9eff',
                    'INFO': '#aaaaaa'
                },
                template='plotly_dark'
            )
            fig.update_layout(
                paper_bgcolor='rgba(0,0,0,0)',
                plot_bgcolor='rgba(13,27,42,0.8)',
                font_family='Rajdhani',
                height=280,
                margin=dict(l=0, r=0, t=10, b=0),
                xaxis=dict(gridcolor='#1e3a5f', color='#4a9eff'),
                yaxis=dict(gridcolor='#1e3a5f', color='#4a9eff'),
            )
            st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("En attente de donnees...")

with col_right:
    st.markdown('<div class="section-header">Types evenements</div>', unsafe_allow_html=True)
    if not df.empty:
        type_counts = df['type'].value_counts()
        fig2 = go.Figure(data=[go.Pie(
            labels=type_counts.index,
            values=type_counts.values,
            hole=0.6,
            marker_colors=['#ff4444','#ff8800','#00ff88','#4a9eff','#aaa'],
        )])
        fig2.update_layout(
            paper_bgcolor='rgba(0,0,0,0)',
            font_family='Rajdhani',
            font_color='#e0e6f0',
            height=280,
            margin=dict(l=0, r=0, t=10, b=0),
        )
        st.plotly_chart(fig2, use_container_width=True)
    else:
        st.info("En attente de donnees...")

st.markdown('<div class="section-header">IPs Bloquees par nftables</div>', unsafe_allow_html=True)
if blocked_ips:
    cols = st.columns(min(len(blocked_ips), 4))
    for i, ip in enumerate(blocked_ips[:8]):
        with cols[i % 4]:
            st.markdown(f"""
            <div style='background: rgba(255,68,68,0.1); border: 1px solid #ff4444;
                        border-radius: 8px; padding: 12px; text-align: center; margin: 4px 0;'>
                <div style='font-family: Share Tech Mono, monospace; color: #ff4444; font-size: 0.9rem;'>
                    {ip}
                </div>
                <div style='font-family: Rajdhani, sans-serif; color: #888;
                            font-size: 0.7rem; margin-top: 4px;'>BLOQUEE</div>
            </div>""", unsafe_allow_html=True)
else:
    st.markdown("""
    <div style='background: rgba(0,255,136,0.05); border: 1px solid #00ff88;
                border-radius: 8px; padding: 16px; text-align: center;'>
        <span style='color: #00ff88; font-family: Rajdhani, sans-serif;'>
            Aucune IP bloquee pour le moment
        </span>
    </div>""", unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)
st.markdown('<div class="section-header">Journal des alertes</div>', unsafe_allow_html=True)

if not df.empty:
    display_df = df[['timestamp','type','src_ip','dest','details']].tail(max_alerts)
    display_df = display_df.rename(columns={
        'timestamp': 'Horodatage',
        'type': 'Type',
        'src_ip': 'IP Source',
        'dest': 'Destination',
        'details': 'Details'
    })
    st.dataframe(display_df, use_container_width=True, height=300)
else:
    st.markdown("""
    <div style='text-align:center; padding: 40px; color: #2a5a8a;
                font-family: Share Tech Mono, monospace;'>
        En attente d evenements...
    </div>""", unsafe_allow_html=True)

if auto_refresh:
    time.sleep(5)
    st.rerun()
