# AI-Based Network Intrusion Detection System

This project is an AI-powered Network Intrusion Detection System (NIDS) developed as part of a virtual internship.

## Dataset Download
The CIC-IDS2017 dataset file is large and not included in this repository.

Download it from:
https://www.unb.ca/cic/datasets/ids-2017.html

File used:
Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv

# Project Overview
The system uses a Random Forest machine learning algorithm to detect malicious network traffic using features extracted from real-world network flow data.

## Dataset
- CIC-IDS2017 dataset (Canadian Institute for Cybersecurity)
- File used: Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
- Dataset is not included due to size limitations

## Technologies Used
- Python
- Random Forest (Scikit-learn)
- Streamlit
- Pandas, NumPy
- Matplotlib, Seaborn

## How to Run
```bash
pip install -r requirements.txt
streamlit run nids_main.py
