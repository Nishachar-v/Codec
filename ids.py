import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from scapy.all import sniff, IP, TCP, UDP
import numpy as np

# -----------------------------------------
# Step 1: Load dataset (KDD Cup 99 / simulated)
# For simplicity, using a CSV with features like duration, protocol, src_bytes, dst_bytes, label
# Columns: duration, protocol_type, src_bytes, dst_bytes, label (0=normal,1=malicious)
# -----------------------------------------
try:
    data = pd.read_csv("network_data.csv")
except FileNotFoundError:
    print("Please provide 'network_data.csv' with traffic features for training.")
    exit()

# Encode protocol_type
data['protocol_type'] = data['protocol_type'].map({'tcp': 0, 'udp': 1, 'icmp': 2})
X = data[['duration', 'protocol_type', 'src_bytes', 'dst_bytes']]
y = data['label']

# Split into train/test
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# Train Random Forest classifier
clf = RandomForestClassifier(n_estimators=100)
clf.fit(X_train, y_train)

# Evaluate
y_pred = clf.predict(X_test)
print("Model Evaluation:")
print(classification_report(y_test, y_pred))

# -----------------------------------------
# Step 2: Real-time traffic monitoring (simplified)
# -----------------------------------------
def extract_features(packet):
    """Extract simplified features from packet for IDS"""
    duration = 1  # Placeholder, real duration tracking requires timestamps
    protocol_type = 0
    src_bytes = len(packet)
    dst_bytes = len(packet)
    
    if TCP in packet:
        protocol_type = 0
    elif UDP in packet:
        protocol_type = 1
    else:
        protocol_type = 2
    
    return [duration, protocol_type, src_bytes, dst_bytes]

def packet_callback(packet):
    features = extract_features(packet)
    features = np.array(features).reshape(1, -1)
    prediction = clf.predict(features)[0]
    if prediction == 1:
        print(f"[ALERT] Malicious packet detected: {packet.summary()}")
    else:
        print(f"Normal packet: {packet.summary()}")

# Capture live packets (requires admin/root)
print("Starting real-time IDS monitoring...")
sniff(prn=packet_callback, store=False)

