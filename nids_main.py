import streamlit as st
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, confusion_matrix

st.set_page_config(
    page_title="AI-Based Network Intrusion Detection System",
    layout="wide"
)

st.title("AI-Based Network Intrusion Detection System")
st.markdown("""
### Project Overview
This project uses a **Random Forest Machine Learning model**
to detect **network intrusions** using the **CIC-IDS2017 dataset**.
""")

# --------------------------------------------------
# LOAD & PREPROCESS DATA
# --------------------------------------------------
@st.cache_data
def load_data():
    df = pd.read_csv("Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv")

    features = [
        " Destination Port",
        " Flow Duration",
        " Total Fwd Packets",
        " Total Backward Packets",
        " Packet Length Mean",
        " Packet Length Std"
    ]

    df = df[features + [" Label"]]

    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)

    df[" Label"] = df[" Label"].apply(
        lambda x: 0 if x == "BENIGN" else 1
    )

    return df

df = load_data()

# --------------------------------------------------
# SIDEBAR
# --------------------------------------------------
st.sidebar.header("Control Panel")

train_size = st.sidebar.slider("Training Data Size (%)", 60, 90, 80)
n_estimators = st.sidebar.slider("Number of Trees", 50, 200, 100)
train_button = st.sidebar.button("Train Model")

# --------------------------------------------------
# TRAIN / TEST SPLIT
# --------------------------------------------------
X = df.drop(" Label", axis=1)
y = df[" Label"]

X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=(100 - train_size) / 100,
    random_state=42
)

# --------------------------------------------------
# SESSION STATE
# --------------------------------------------------
if "model" not in st.session_state:
    st.session_state.model = None
    st.session_state.acc = None
    st.session_state.cm = None

# --------------------------------------------------
# MODEL TRAINING
# --------------------------------------------------
st.divider()
col1, col2 = st.columns([1, 2])

with col1:
    st.subheader("1. Model Training")

    if train_button:
        with st.spinner("Training model..."):
            model = RandomForestClassifier(
                n_estimators=n_estimators,
                random_state=42
            )
            model.fit(X_train, y_train)

            preds = model.predict(X_test)

            st.session_state.model = model
            st.session_state.acc = accuracy_score(y_test, preds)
            st.session_state.cm = confusion_matrix(y_test, preds)

            st.success("Model trained successfully")

# --------------------------------------------------
# EVALUATION (FORCED SMALL CONFUSION MATRIX)
# --------------------------------------------------
with col2:
    st.subheader("2. Model Evaluation")

    if st.session_state.model is not None:
        st.metric("Accuracy", f"{st.session_state.acc * 100:.2f}%")

        st.write("### Confusion Matrix")

        # 🔥 FORCE VERY SMALL SIZE
        fig = plt.figure(figsize=(1.9, 1.6), dpi=120)
        ax = fig.add_subplot(111)

        sns.heatmap(
            st.session_state.cm,
            annot=True,
            fmt="d",
            cmap="Blues",
            cbar=False,
            annot_kws={"size": 7},
            xticklabels=["Normal", "Attack"],
            yticklabels=["Normal", "Attack"],
            linewidths=0.5,
            linecolor="gray",
            ax=ax
        )

        ax.set_xlabel("Predicted", fontsize=8)
        ax.set_ylabel("Actual", fontsize=8)
        ax.tick_params(axis="both", labelsize=7)

        plt.tight_layout(pad=0.3)
        st.pyplot(fig, use_container_width=False)

    else:
        st.warning("Train the model to view evaluation metrics.")

# --------------------------------------------------
# LIVE TRAFFIC TESTING
# --------------------------------------------------
st.divider()
st.subheader("3. Live Traffic Simulator")

c1, c2, c3, c4 = st.columns(4)

flow_duration = c1.number_input("Flow Duration", 0, 100000, 500)
total_fwd_packets = c2.number_input("Total Forward Packets", 0, 500, 100)
packet_length_mean = c3.number_input("Packet Length Mean", 0, 1500, 500)
packet_length_std = c4.number_input("Packet Length Std", 0, 1500, 50)

if st.button("Analyze Traffic"):
    if st.session_state.model is not None:
        sample = np.array([[
            80,
            flow_duration,
            total_fwd_packets,
            20,
            packet_length_mean,
            packet_length_std
        ]])

        result = st.session_state.model.predict(sample)[0]

        if result == 1:
            st.error("🚨 MALICIOUS TRAFFIC DETECTED")
        else:
            st.success("✅ BENIGN TRAFFIC")
    else:
        st.warning("Please train the model first.")
