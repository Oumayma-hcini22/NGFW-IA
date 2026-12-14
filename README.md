# NGFW-IA: AI-powered next-generation firewall

A next-generation firewall that combines packet filtering (nftables), intrusion detection and prevention (Suricata) and a machine learning engine that classifies suspicious traffic and blocks malicious IP addresses automatically, with a real-time dashboard.

Team project (PCD), ENSI (Tunisia), by Oumayma Hcini and Eya Ltifi. My part: the AI detection module.

## Architecture

```mermaid
flowchart LR
    EXT[External zone] --> NFT[nftables<br/>default deny, rate limiting]
    NFT -->|NFQUEUE| SUR[Suricata<br/>inline IPS]
    SUR --> LAN[Protected LAN]
    SUR -->|eve.json: alerts and flows| AI[AI engine<br/>ngfw_ai.py]
    AI -->|drop rule for the source IP| NFT
    AI -->|ngfw_ia.log| DASH[Streamlit dashboard]
```

- **nftables**: default-deny policy, three zones (WAN, external, LAN), rate limiting of new connections against DoS, and NAT. Traffic from the external zone to the LAN goes through Suricata.
- **Suricata**: custom rules for SYN flood, SSH brute force and web attacks, and blocking of TCP, UDP and ICMP scans towards the LAN.
- **Dashboard**: Streamlit and Plotly, showing blocked IPs, Suricata alerts, AI detections and activity over time.

## How the AI engine works

`ngfw_ai.py` follows Suricata's `eve.json` file in real time:

1. **Suricata alerts**: the signature is mapped to an attack category (DoS/DDoS, port scan, brute force, web attack, ICMP flood, bot), and the source IP is blocked.
2. **Suspicious flows** (flows alerted or dropped by Suricata): the engine builds the 52-feature vector expected by the model from the Suricata flow record (packets, bytes, duration, rates). An XGBoost classifier trained on the CIC-IDS2017 dataset then predicts the attack type with a confidence score. Above 60% confidence, the source IP is blocked.
3. **Blocking**: a `drop` rule is added to nftables. A whitelist protects the internal and management addresses.
4. **Logging**: every event is written to `ngfw_ia.log`, which feeds the dashboard.

An Isolation Forest model for anomaly detection was also trained (in `models_final.zip`).

## Repository content

| File | Content |
|---|---|
| `ngfw_ai.py` | Real-time AI engine |
| `dashboard.py` | Streamlit dashboard |
| `xgb_model.pkl`, `scaler.pkl`, `label_encoder.pkl` | Models used by the engine |
| `models_final.zip` | Trained models: XGBoost, Isolation Forest, scaler, feature list |
| `nftables.conf` | Firewall rules |
| `local.rules` | Custom Suricata rules |
| `50-cloud-init.yaml` | Network interfaces of the firewall VM |

## Run it

On the firewall VM (Ubuntu Server, with Suricata in IPS mode):

```bash
pip install numpy scikit-learn xgboost streamlit pandas plotly
sudo nft -f nftables.conf
python3 ngfw_ai.py            # AI engine (needs sudo rights for nft)
streamlit run dashboard.py    # dashboard on port 8501
```

The paths in the scripts point to `/home/user` on the firewall VM. Adapt them to your environment.

## Tests

Attacks were simulated from a Kali Linux machine: Nmap scans, SSH brute force, SYN and ICMP floods, Nikto web scans and Metasploit.

## Tech stack

Python, XGBoost, scikit-learn, Suricata, nftables, Streamlit, Plotly, Ubuntu Server, Kali Linux, VirtualBox.
