#!/usr/bin/env python3
"""
NGFW-IA - Script d'integration XGBoost + firewall
"""

import json 
import pickle
import numpy as np
import subprocess
import time
import os
import sys
import warnings
from datetime import datetime

EVE_JSON   ='/var/log/suricata/eve.json'
LOG_FILE   ='/home/user/ngfw_ia.log'
BLOCKED_IPS = set()

WHITELIST = {
      '127.0.0.0',
      '192.168.2.1',
      '192.168.2.2',
      '10.0.2.15',
      '192.168.134.10',
}


FEATURES = [
    'Destination Port', 'Flow Duration', 'Total Fwd Packets',
    'Total Length of Fwd Packets', 'Fwd Packet Length Max',
    'Fwd Packet Length Min', 'Fwd Packet Length Mean',
    'Fwd Packet Length Std', 'Bwd Packet Length Max',
    'Bwd Packet Length Min', 'Bwd Packet Length Mean',
    'Bwd Packet Length Std', 'Flow Bytes/s', 'Flow Packets/s',
    'Flow IAT Mean', 'Flow IAT Std', 'Flow IAT Max', 'Flow IAT Min',
    'Fwd IAT Total', 'Fwd IAT Mean', 'Fwd IAT Std', 'Fwd IAT Max',
    'Fwd IAT Min', 'Bwd IAT Total', 'Bwd IAT Mean', 'Bwd IAT Std',
    'Bwd IAT Max', 'Bwd IAT Min', 'Fwd Header Length',
    'Bwd Header Length', 'Fwd Packets/s', 'Bwd Packets/s',
    'Min Packet Length', 'Max Packet Length', 'Packet Length Mean',
    'Packet Length Std', 'Packet Length Variance', 'FIN Flag Count',
    'PSH Flag Count', 'ACK Flag Count', 'Average Packet Size',
    'Subflow Fwd Bytes', 'Init_Win_bytes_forward',
    'Init_Win_bytes_backward', 'act_data_pkt_fwd',
    'min_seg_size_forward', 'Active Mean', 'Active Max',
    'Active Min', 'Idle Mean', 'Idle Max', 'Idle Min',
]

def load_models():
    print("Chargement des modèles IA...")
    try:
         with warnings.catch_warnings():
             warnings.simplefilter("ignore")
             with open('/home/user/xgb_model.pkl', 'rb') as f:
                 model = pickle.load(f)
             with open('/home/user/scaler.pkl', 'rb') as f:
                 scaler =pickle.load(f)
             with open('/home/user/label_encoder.pkl', 'rb') as f:
                  le = pickle.load(f)
             print("Modéles chargés !")
             print(f" Classes : {list(le.classes_)}")
             return model, scaler, le
    except Exception as e:
        print(f" Erreur chargement modèles : {e}")
        sys.exit(1)

def log_message(msg):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{timestamp}] {msg}"
    print(line, flush=True)
    try:
        with open(LOG_FILE, 'a') as f:
             f.write(line + '\n')
    except:
       pass

def block_ip(ip, attack_type):
    if ip in BLOCKED_IPS or ip in WHITELIST:
        return
    try:
         cmd = f"sudo nft add rule inet filter input ip saddr {ip} drop"
         result = subprocess.run(
             cmd, shell=True,
             capture_output=True,
             text=True
         )

         if result.returncode == 0:
              BLOCKED_IPS.add(ip)
              log_message(
                  f"IP BLOQUÉE : {ip} - "
                  f" Attaque : {attack_type}"
              )
         else:
              log_message(
                  f"Erreur blocage {ip}: "
                  f"{result.stderr.strip()}"
              )
    except Exception as e:
         log_message(f"Exception blocage {ip} : {e}")

def detect_from_signature(signature):
    sig = signature.upper()
    if any(x in sig for x in ['DOS', 'FLOOD', 'DDOS', 'SYN FLOOS']):
        return 'DoS/DDoS', 95.0
    elif any(x in sig for x in ['SCAN', 'NMAP', 'PORT SCAN', 'IPS BLOCK TCP']):
         return 'Port Scanning', 95.0
    elif any(x in sig for x in ['BRUTE', 'HYDRA', 'BRUTE FORCE']):
         return 'Brute Force', 95.0
    elif 'SSH' in sig and any(x in sig for x in ['BRUTE', 'FORCE', 'ATTEMPT']):
         return 'Brute Force SSH', 95.0
    elif any(x in sig for x in ['WEB', 'SQL', 'XSS', 'INJECTION', 'NIKTO']):
         return'Web Attacks', 90.0
    elif 'UDP' in sig and 'SCAN' in sig:
         return 'UDP Scan', 90.0
    elif any(x in sig for x in ['ICMP', 'PING FLOOD']):
         return 'ICMP Flood', 90.0
    elif 'IPS BLOCK' in sig:
         return 'Port Scanning', 99.0
    elif 'BOT' in sig:
         return 'Bots', 90.0
    else:
         return 'Unknown Attack', 85.0


def extract_features(event):
    flow          = event.get('flow', {})
    dest_port     = event.get('dest_port', 0)
    proto         = event.get('proto', 'TCP')

    pkts_srv      = flow.get('pkts_toserver', 0)
    bytes_srv     = flow.get('bytes_toserver', 0)
    pkts_cli      = flow.get('pkts_toclient', 0)
    bytes_cli     = flow.get('bytes_toclient', 0)
    duration      = max(flow.get('duration', 1), 1)

    total_pkts    = max(pkts_srv + pkts_cli, 1)
    total_bytes   = bytes_srv + bytes_cli

    features = np.zeros(len(FEATURES))

    features[0] = dest_port
    features[1] = duration * 1000000
    features[2] = pkts_srv
    features[3] = bytes_srv
    features[4] = bytes_srv /max(pkts_srv, 1)
    features[5] = 0
    features[6] = bytes_srv / max(pkts_srv, 1)
    features[7] = 0
    features[8] = bytes_cli / max(pkts_cli, 1)
    features[9] = 0
    features[10] = bytes_cli / max(pkts_cli, 1)
    features[11] = 0
    features[12] = total_bytes / duration
    features[13] = total_pkts / duration
    features[14] = duration / max(total_pkts, 1)
    features[30] = pkts_srv / duration
    features[31] = pkts_cli / duration
    features[33] = total_bytes / max(total_pkts, 1)
    features[34] = total_bytes / max(total_pkts, 1)
    features[37] = 1 if proto == 'TCP' else 0
    features[38] = 1
    features[39] = 1
    features[40] = total_bytes / max(total_pkts, 1)
    features[41] = bytes_srv
    return features
   


def predict_attack(features, model, scaler, le):
    try:
        with warnings.catch_warnings():
           warnings.simplefilter("ignore")
           features_scaled = scaler.transform([features])
           prediction = model.predict(features_scaled)[0]
           proba = model.predict_proba(features_scaled)[0]
           confidence = max(proba) * 100
           attack_type = le.classes_[prediction]
        return attack_type, confidence
    except Exception as e:
        log_message(f"Erreur prédiction : {e}")
        return 'Normal Trafic', 0.0


def process_event(event, model, scaler, le):
    event_type = event.get('event_type', '')
    src_ip     = event.get('src_ip', '')
    dest_ip    = event.get('dest_ip', '')
    dest_port  = event.get('dest_port', 0)
    proto      = event.get('proto', 'TCP')
    

    if event_type not in ['alert', 'flow']:
        return

    if not src_ip:
        return

    if src_ip in WHITELIST or src_ip.startswith('192.168.2.'):
         return
    if event_type == 'alert':
        alert     = event.get('alert', {})
        signature = alert.get('signature', 'Unknown')
        attack_type, confidence = detect_from_signature(signature)

        log_message(
            f" ALERTE SURICATA | {attack_type}"
            f"({confidence:.0f}%) | "
            f"{src_ip} -> {dest_ip}:{dest_port} | "
            f"{signature[:60]}"
        )
        if confidence >= 85.0:
            block_ip(src_ip, attack_type)
        return
    if event_type == 'flow':
        flow      = event.get('flow', {})
        alerted   = flow.get('alerted', False)
        action    = flow.get('action', '')

        if not alerted and action != 'drop':
            return
        features    = extract_features(event)
        attack_type, confidence = predict_attack(
            features, model, scaler, le
        )
        if attack_type != 'Normal Trafic' and confidence > 60:
            log_message(
                f"IA DÉTECTE | {attack_type}"
                f"({confidence:.1f}%) | "
                f" {src_ip} -> {dest_ip}:{dest_port}"
            )
            block_ip(src_ip, attack_type)
        elif alerted:
             log_message(
                 f"FLOW SUSPECT | "
                 f"{src_ip} -> {dest_ip}:{dest_port} | "
                 f"{proto}"
             )
             block_ip(src_ip, 'Suspicious Flow')


def monitor(model, scaler, le):
    while not os.path.exists(EVE_JSON):
        log_message("Attente de eve.json...")
        time.sleep(2)
    log_message("=" * 60)
    log_message("NGFW_IA DÉMARRÉ")
    log_message(f"  Surveillance : {EVE_JSON}")
    log_message(f"  Modèle IA    : XGBoost")
    log_message(f"  Classes      : {list(le.classes_)}")
    log_message(f"  Features     : {len(FEATURES)}")
    log_message("=" * 60)
    log_message("En écoute... (Ctrl+C pour arréter)")

    with open(EVE_JSON, 'r') as f:
         f.seek(0, 2)
         while True:
             line = f.readline()
             if not line:
                 time.sleep(0.05)
                 continue
             line = line.strip()
             if not line:
                 continue
             try:
                   event = json.loads(line)
                   process_event(event, model, scaler, le)
             except json.JSONDecodeError:
                   continue
             except Exception as e:
                 log_message(f"Erreur : {e}")
                 continue



if __name__ == '__main__':
    model, scaler, le= load_models()
    try:
          monitor(model, scaler, le)
    except KeyboardInterrupt:
         log_message("\n NGFW/IA arrété")
         log_message(f" IPs bloquées : {len(BLOCKED_IPS)}")
         if BLOCKED_IPS:
             for ip in BLOCKED_IPS:
                 log_message(f"   -> {ip}")
         sys.exit(0)




