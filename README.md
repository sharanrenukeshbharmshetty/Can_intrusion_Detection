# CyberTruck CAN-IDS | Intrusion Detection System

[![Static & Syntax Checks](https://github.com/sharanrenukeshbharmshetty/Can_intrusion_Detection/actions/workflows/ci.yml/badge.svg)](https://github.com/sharanrenukeshbharmshetty/Can_intrusion_Detection/actions/workflows/ci.yml)
![Project Banner](https://img.shields.io/badge/Status-Stable-success)
![Technology](https://img.shields.io/badge/Tech-Three.js%20%7C%20Vanilla%20JS-00d4ff)

**CyberTruck CAN-IDS** is a high-fidelity cybersecurity dashboard and simulation platform designed to monitor, visualize, and protect vehicle internal networks (CAN bus). It combines real-time network traffic analysis with a premium 3D visualization of a Volvo FH semi-truck to demonstrate how modern intrusion detection systems identify cyber-physical threats.

---

## 🚀 Key Features

### 1. Real-Time CAN Monitoring
* **Live Traffic Stream:** Visualizes raw CAN bus messages, IDs, and payloads as they traverse the vehicle network.
* **Network Statistics:** Tracks total message counts, message frequency (msg/s), and tracked unique IDs.
* **System Health:** Monitors core vehicle subsystems (Engine ECU, Transmission, Brakes, Steering) for anomalies.

### 2. Intrusion Detection System (IDS)
* **Anomaly Detection:** Employs logic to identify deviations from baseline network behavior.
* **Threat Scoring:** Calculates a real-time threat percentage based on detected irregularities.
* **Learning Mode:** Includes a baseline learning period to understand normal traffic patterns before activation.

### 3. Attack Laboratory
* **Simulated Attacks:** Inject various industry-standard CAN attacks to test system robustness:
    * **Flooding:** Overwhelming the bus with high-frequency traffic.
    * **Spoofing:** Impersonating legitimate IDs with malicious payloads.
    * **Replay:** Capturing and re-transmitting valid commands at unauthorized times.
    * **DoS (Denial of Service):** Disruptive traffic designed to halt communications.

### 4. Interactive 3D Visualizer
* **Three.js Engine:** A high-performance 3D environment featuring a detailed Volvo FH model.
* **Cyber-Physical Physics:** The vehicle reacts visually to the simulation state. Attacks can cause "physical" disturbances or motion changes in the 3D model.
* **Camera Controls:** Dynamic orbit controls and specific "Side Profile" views for deep inspection during transit.

---

## 🛠️ Technology Stack

*   **Frontend:** Semantic HTML5, Vanilla CSS3 (Custom Variables, Flex/Grid).
*   **Logic:** Modern JavaScript (ES6+).
*   **3D Graphics:** Three.js with GLTFLoader and OrbitControls.
*   **Animations:** WebGL for 3D physics and CSS keyframes for UI micro-animations.

---

## 📦 Getting Started

### Prerequisites
* A modern web browser (Chrome, Edge, or Firefox recommended for WebGL support).
* No installation required (uses CDN for Three.js).

### Installation
1. Clone the repository:
   ```bash
   git clone https://github.com/sharanrenukeshbharmshetty/Can_intrusion_Detection.git
   ```
2. Open the main application file in your browser:
   * **Main Entry:** `org_bd_test.html`

### Available Entry Points & Scripts
* `org_bd_test.html` — Main CAN-IDS dashboard entry point
* `cyber_login.html` — Cyber login gate leading into the dashboard view
* `car_model_viewer.html` — Standalone 3D truck visualizer
* `phone.html` & `phone-bridge-start.bat` — Mobile bridge UI and launcher
* `train_model.py` — Scikit-Learn `RandomForestClassifier` training script (loads CSV datasets from `archive/`)

### 🔐 Login Credentials
Access the dashboard (`cyber_login.html`) using the following default credentials:
* **Username:** `admin`
* **Password:** `cyber123`

### 📱 Phone Bridge Setup (Optional)
* **Requires:** Node.js `>=16.0.0` (uses the `ws` WebSocket package listed in `package.json`).
* Run `phone-bridge-start.bat` on Windows (or `npm start`) to launch `phone-bridge.js` on TCP port `8765`.
* Open `http://<PC_WIFI_IP>:8765` on your phone over the same WiFi network, or `http://localhost:8765` over USB when ADB port-forwarding is available.

---

## 📂 Project Structure

```text
├── dashboard/
│   ├── app.js                     # Dashboard script logic
│   ├── can_intrusion_detector.js  # IDS Logic & Anomaly detection
│   └── can_simulator.js           # CAN Traffic & Attack generation
├── assets/                        # 3D models and textures
├── ids-app.js                     # Main application controller
├── ids-theme.css                  # Modern UI design system
├── org_bd_test.html               # Main Dashboard Entry Point
├── cyber_login.html               # Authentication screen
├── car_model_viewer.html          # Standalone 3D truck viewer
├── phone.html & phone-bridge.js   # Mobile telemetry bridge
└── train_model.py                 # ML model training script
```

---

## 🎨 Aesthetics
The project follows a **Cyberpunk/High-Tech** design language:
* **Color Palette:** Deep obsidian backgrounds with neon cyan (`#00d4ff`) and warning red (`#ef4444`) accents.
* **Glassmorphism:** Frosted glass effects on cards and sidebars.
* **Micro-animations:** Smooth transitions between pages and interactive hover states.

---

## 📜 License
This project is for educational and research purposes in the field of automotive cybersecurity.
