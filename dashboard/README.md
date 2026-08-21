CyberTruck Intrusion Detection Dashboard

Files
- index.html — main dashboard page with gauges and prediction panel
- styles.css — visual theme and layout
- app.js — interactive mock data + predictor
- assets/ — place visual assets here (logo, cyber-eye PNG)

Quick start
1. Open `dashboard/index.html` in a browser (no server required).
2. Click "Run Prediction" to generate a mock intrusion probability.
3. Toggle Auto Predict to generate predictions automatically.

Notes & next steps
- Prediction is a mocked logistic function; integrate your ML model by replacing `predict` in `app.js`.
- Add high-resolution assets to `assets/` for stronger visuals (logo svg, cyber-eye image).
- For production, consider bundling and adding tests or integrating with a backend sensor stream.