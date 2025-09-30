# Python Network Intrusion Detection System (IDS) with PyQt GUI

A real-time, multi-layer network intrusion detection system built with Python, Scapy, and PyQt6. This tool monitors network traffic, detects common cyberattacks, and presents live alerts in a user-friendly graphical interface.

![IDS Screenshot](https://i.imgur.com/your-screenshot-url.png) ---

## 🚀 Features

-   **Real-Time Packet Sniffing:** Captures and analyzes network traffic live using Scapy.
-   **Multi-Layer Attack Detection:** Operates at OSI Layers 2, 3, 4, and 7 to identify a wide range of threats.
-   **Specific Detections Implemented:**
    -   **Layer 2:** ARP Spoofing (Man-in-the-Middle attacks)
    -   **Layer 4:** TCP SYN Scans (stealth reconnaissance)
    -   **Layer 7:** SQL Injection attempts (inspecting HTTP payloads)
-   **Modern GUI Interface:** A user-friendly and responsive GUI built with PyQt6, featuring a dark theme.
-   **Automated Response:** Automatically blocks malicious IP addresses using the native firewall (Windows & Linux compatible).
-   **Highly Configurable:** Easily adjust detection thresholds, whitelist trusted IPs, and set patterns via an external `config.ini` file.

---

## 🛠️ Installation & Setup

1.  **Clone the repository:**
    ```bash
    git clone [https://github.com/your-username/your-repo-name.git](https://github.com/your-username/your-repo-name.git)
    cd your-repo-name
    ```

2.  **Install dependencies:**
    It's recommended to use a virtual environment.
    ```bash
    python -m venv venv
    source venv/bin/activate  # On Windows, use `venv\Scripts\activate`
    pip install -r requirements.txt
    ```

3.  **Customize Configuration:**
    Open the `config.ini` file and adjust the thresholds or add IP addresses to the whitelist as needed.

---

## ▶️ How to Run

**❗ Important:** This tool requires elevated privileges to capture network packets and modify firewall rules.

-   **On Linux or macOS:** Use `sudo`.
-   **On Windows:** Open Command Prompt or PowerShell as an **Administrator**.

```bash
# Run with default settings (listens on all available interfaces)
sudo python3 ids_pyqt_gui.py

# Specify a particular network interface to monitor
sudo python3 ids_pyqt_gui.py --interface eth0