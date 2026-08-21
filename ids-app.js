/* ================================================================
   CyberTruck CAN-IDS — Dashboard Application
   ================================================================ */
(function () {
  'use strict';

  // ── State ──
  const state = {
  loggedIn: false,
  activePage: 'overview',
  simRunning: false,
  detector: null,
  simulator: null,
  trafficData: [],
  anomalyCount: 0,
  totalMessages: 0,
  threatLevel: 0,
  uptime: 0,
  uptimeInterval: null,
  uiInterval: null,
  chartInterval: null,
  trackedIDs: 0,
  logs: [],
  maxLogs: 500,
  maxTrafficPts: 120,
  msgRate: 0,
  msgCounter: 0,
  lastRateCheck: Date.now(),
  latestPrediction: null,
  blockedIps: new Set(),
  _streamQueue: [],         // Batch stream entries
  _streamFlushTimer: null,  // Debounce stream flush
  _lastSystemsUpdate: 0,    // Throttle vehicle systems rebuild
  _lastAnomalyUpdate: 0,    // Throttle anomaly table rebuild
  suppressAlerts: true,
};

  // ── DOM refs ──
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => document.querySelectorAll(s);

  // ── Login ──
  function initLogin() {
    const form = $('#loginForm');
    const errEl = $('#loginError');
    if (!form) return;
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const u = $('#loginUser').value.trim();
      const p = $('#loginPass').value;
      if (u === 'admin' && p === 'cyber123') {
        $('.login-overlay').classList.add('hidden');
        $('.app').classList.add('active');
        state.loggedIn = true;
        startSystem();
      } else {
        errEl.textContent = 'ACCESS DENIED — Invalid credentials';
        setTimeout(() => errEl.textContent = '', 3000);
      }
    });
  }

  // ── Navigation ──
  function initNav() {
    $$('.nav-item[data-page]').forEach(item => {
      item.addEventListener('click', () => {
        const page = item.dataset.page;
        switchPage(page);
      });
    });
    const logoutBtn = $('#logoutBtn');
    if (logoutBtn) logoutBtn.addEventListener('click', doLogout);
  }

  function switchPage(page) {
    state.activePage = page;
    $$('.nav-item').forEach(n => n.classList.remove('active'));
    const activeNav = $(`.nav-item[data-page="${page}"]`);
    if (activeNav) activeNav.classList.add('active');
    $$('.page').forEach(p => p.classList.remove('active'));
    const activePage = $(`#page-${page}`);
    if (activePage) activePage.classList.add('active');
    const titles = { overview: 'Dashboard Overview', monitor: 'CAN Bus Monitor', attacks: 'Attack Laboratory', predictions: 'AI Prediction Engine', viewer: 'Vehicle 3D Model', logs: 'System Logs' };
    const tb = $('#topbarTitle');
    if (tb) tb.textContent = titles[page] || 'Dashboard';
    if (page === 'viewer') init3DViewer();
  }

  function doLogout() {
    stopSystem();
    state.loggedIn = false;
    $('.app').classList.remove('active');
    $('.login-overlay').classList.remove('hidden');
    $('#loginUser').value = '';
    $('#loginPass').value = '';
  }

  // ── System start/stop ──
  function startSystem() {
    if (typeof CANIntrusionDetector === 'undefined') { console.warn('CAN detector not loaded'); return; }
    state.detector = new CANIntrusionDetector({ learningPeriod: 500, frequencyThreshold: 0.3, timingThreshold: 0.2, entropyThreshold: 0.7 });
    state.simulator = new CANSimulator(state.detector);
    state.simulator.config.attackProbability = 0.08;
    state.simulator.onMessage = onCANMessage;
    state.simulator.onAttack = onCANAttack;
    state.uptime = 0;
    state.uptimeInterval = setInterval(() => { state.uptime++; updateUptime(); }, 1000);
    state.uiInterval = setInterval(updateUI, 1000);   // Slowed from 800ms to 1000ms
    state.chartInterval = setInterval(pushTrafficPoint, 1500); // Slowed from 1000ms to 1500ms
    updateClock();
    setInterval(updateClock, 1000);
    initCharts();
    initRadar();
    initNeuralNet();
    updateUI();
  }

  function stopSystem() {
    if (state.simulator) state.simulator.stop();
    clearInterval(state.uptimeInterval);
    clearInterval(state.uiInterval);
    clearInterval(state.chartInterval);
  }

  // ── CAN message handlers ──
  function onCANMessage(message, isAttack, result) {
    let isBlocked = false;

    // Check if the source IP is already blocked
    if (message.ip && state.blockedIps.has(message.ip)) {
      isBlocked = true;
    }

    state.totalMessages++;
    state.msgCounter++;
    if (result && result.predictions) {
      state.latestPrediction = result.predictions;
    }

    if (result && result.anomaly && !isBlocked) {
      state.anomalyCount++;
      updateAnomalyBadge();
      
      // IPS BLOCKING LOGIC
      if (result.threatLevel > 0.85) {
        isBlocked = true;
        if (message.ip) {
          state.blockedIps.add(message.ip);
        }
        
        // Cache the IPS status element lookup
        if (!state._ipsStatusEl) state._ipsStatusEl = $('#ipsStatus');
        const ipsStatus = state._ipsStatusEl;
        if (ipsStatus) {
           ipsStatus.textContent = "BLOCKING THREAT";
           ipsStatus.style.background = "rgba(239,68,68,0.2)";
           ipsStatus.style.color = "var(--accent-red)";
           ipsStatus.style.borderColor = "rgba(239,68,68,0.5)";
           
           if (state.ipsTimeout) clearTimeout(state.ipsTimeout);
           state.ipsTimeout = setTimeout(() => {
              ipsStatus.textContent = "ACTIVE (MONITORING)";
              ipsStatus.style.background = "rgba(16,185,129,0.1)";
              ipsStatus.style.color = "var(--accent-green)";
              ipsStatus.style.borderColor = "rgba(16,185,129,0.3)";
           }, 1000);
        }
      }

      // Fire alert for anomaly detection (throttled internally by showAlert)
      const idHex = '0x' + message.id.toString(16).toUpperCase().padStart(3, '0');
      const threat = result.threatLevel ? Math.round(result.threatLevel * 100) : 0;
      const detail = result.anomalies && result.anomalies[0] ? result.anomalies[0].message : 'Anomaly detected';
      const alertPayload = {
        type: isAttack ? 'attack' : 'anomaly',
        title: isAttack ? `⚠️ ATTACK DETECTED — ${message.attackType || 'Unknown'}` : '🔍 Anomaly Detected',
        body: `CAN ID: ${idHex} · Threat: ${threat}%`,
        detail: isBlocked ? `[IPS BLOCKED IP: ${message.ip || 'Unknown'}] ` + detail : detail,
        threat: threat
      };
      showAlert(alertPayload);
      // Forward to connected phone via bridge
      if (window._phoneForwardAlert) window._phoneForwardAlert(alertPayload);
    }
    if (isAttack || (result && result.anomaly)) {
      addLog(message, isAttack, result);
    }
    
    // Queue stream entries instead of immediate DOM insertion
    queueStreamEntry(message, isAttack, result, isBlocked);
  }

  function onCANAttack(message, attackType, result) {
    addLog(message, true, result, attackType);
  }

  // ── Simulation controls ──
  function initSimControls() {
    const startBtn = $('#simStart');
    const stopBtn = $('#simStop');
    const resetBtn = $('#simReset');
    const probSlider = $('#attackProb');
    const probVal = $('#attackProbVal');

    if (startBtn) startBtn.addEventListener('click', () => {
      if (!state.simulator) return;
      state.simulator.start();
      state.simRunning = true;
      startBtn.classList.add('btn-active');
      if (stopBtn) stopBtn.classList.remove('btn-active');
    });
    if (stopBtn) stopBtn.addEventListener('click', () => {
      if (!state.simulator) return;
      state.simulator.stop();
      state.simRunning = false;
      if (startBtn) startBtn.classList.remove('btn-active');
    });
    if (resetBtn) resetBtn.addEventListener('click', () => {
      if (state.simulator) state.simulator.stop();
      if (state.detector) state.detector.reset();
      state.simRunning = false;
      state.totalMessages = 0;
      state.anomalyCount = 0;
      state.threatLevel = 0;
      state.logs = [];
      state.trafficData = [];
      state.msgCounter = 0;
      const stream = $('#msgStream');
      if (stream) stream.innerHTML = '';
      const logBody = $('#logTableBody');
      if (logBody) logBody.innerHTML = '';
      updateUI();
    });
    if (probSlider) probSlider.addEventListener('input', (e) => {
      const v = parseFloat(e.target.value);
      if (state.simulator) state.simulator.config.attackProbability = v;
      if (probVal) probVal.textContent = Math.round(v * 100) + '%';
    });

    // Attack inject buttons — inject + show results on monitor page
    $$('.inject-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        if (!state.detector) return;
        const type = btn.dataset.attack;

        // --- Trigger Cyber-Physical Physics Animation ---
        if (window.truckState) {
          window.truckState.activeAttack = type;
          setTimeout(() => {
            if (window.truckState) window.truckState.activeAttack = null;
          }, 4000); // Recover after 4 seconds
        }

        const msgs = state.detector.generateAttack(type);
        let detectedCount = 0;
        let maxThreat = 0;
        msgs.forEach(msg => {
          const result = state.detector.processMessage(msg);
          if (result && result.anomaly) detectedCount++;
          if (result && result.threatLevel) maxThreat = Math.max(maxThreat, Math.round(result.threatLevel * 100));
          onCANMessage(msg, true, result);
        });
        // Show prominent result banner on the CAN Monitor page (This switches the tab!)
        showAttackResult(type, msgs.length, detectedCount, maxThreat);
      });
    });

    // 3D Viewer specific inject buttons — trigger physics but DO NOT switch tabs!
    $$('.inject-btn-3d').forEach(btn => {
      btn.addEventListener('click', () => {
        if (!state.detector) return;
        const type = btn.dataset.attack;

        // --- Trigger Cyber-Physical Physics Animation ---
        if (window.truckState) {
          window.truckState.activeAttack = type;
          setTimeout(() => {
            if (window.truckState) window.truckState.activeAttack = null;
          }, 4000); // Recover after 4 seconds
        }

        const msgs = state.detector.generateAttack(type);
        msgs.forEach(msg => {
          const result = state.detector.processMessage(msg);
          onCANMessage(msg, true, result);
        });

        // Show a brief in-page toast without switching tabs
        showAlert(`INJECTED: ${type.toUpperCase()}`, `Sent ${msgs.length} malicious packets.`, true);
      });
    });

    // Engine Controls (Drive / Stop)
    $$('.btn-engine').forEach(btn => {
      btn.addEventListener('click', () => {
        if (!window.truckState) return;
        const action = btn.dataset.action;
        window.truckState.isEngineOn = (action === 'start');

        if (action === 'start') {
          // Stop 360 rotation and show the side profile perfectly
          if (window.controls) window.controls.autoRotate = false;
          if (window.camera) {
            // Move camera to the right side of the truck to show its full length
            // The truck spans along the Z axis, so looking from the X axis gives a perfect side view
            window.camera.position.set(24, 6, 0);
          }
          if (window.controls) window.controls.update();
        } else {
          // Resume 360 auto-rotation showcase when parked
          if (window.controls) window.controls.autoRotate = true;
        }

        showAlert(`ENGINE ${action.toUpperCase()}`, `Vehicle physics engine set to ${action}.`, false);
      });
    });
  }

  // ── UI Updates ──
  function updateUI() {
    // Stats
    animateValue($('#statMessages'), state.totalMessages);
    animateValue($('#statAnomalies'), state.anomalyCount);
    animateValue($('#statIDs'), state.detector ? state.detector.baselineStats.size : 0);

    // Threat level
    if (state.detector) state.threatLevel = state.detector.threatLevel;
    const threatPct = Math.round(state.threatLevel * 100);
    const threatEl = $('#statThreat');
    if (threatEl) threatEl.textContent = threatPct + '%';
    const threatColor = threatPct < 33 ? 'var(--accent-green)' : threatPct < 66 ? 'var(--accent-amber)' : 'var(--accent-red)';
    if (threatEl) threatEl.style.color = threatColor;
    updateThreatGauge(threatPct);

    // Message rate
    const now = Date.now();
    const elapsed = (now - state.lastRateCheck) / 1000;
    if (elapsed >= 1) {
      state.msgRate = Math.round(state.msgCounter / elapsed);
      state.msgCounter = 0;
      state.lastRateCheck = now;
    }
    const rateEl = $('#msgRateVal');
    if (rateEl) rateEl.textContent = state.msgRate + ' msg/s';

    // Learning progress
    if (state.detector) {
      const prog = state.detector.learningMode ? Math.round((state.detector.learningMessages / state.detector.config.learningPeriod) * 100) : 100;
      const progBar = $('#learningProgress');
      if (progBar) progBar.style.width = prog + '%';
      const progLabel = $('#learningLabel');
      if (progLabel) progLabel.textContent = state.detector.learningMode ? `Learning: ${prog}%` : 'Detection Active';
    }

    // System status
    updateVehicleSystems();

    // Anomaly table on overview
    updateRecentAnomalies();
    
    // Predictions UI
    updatePredictionsUI();
  }

  function updatePredictionsUI() {
    if (state.activePage !== 'predictions' || !state.latestPrediction) return;
    
    const p = state.latestPrediction;
    
    // Update Feature Extraction Panel
    if (p.features) {
      const featFreq = $('#featFreq');
      const featTime = $('#featTime');
      const featEntropy = $('#featEntropy');
      const featUnknown = $('#featUnknown');
      const featPayload = $('#featPayload');
      
      if (featFreq) featFreq.textContent = p.features[0].toFixed(2) + 'x';
      if (featTime) featTime.textContent = p.features[1].toFixed(2) + 'x';
      if (featEntropy) featEntropy.textContent = p.features[2].toFixed(2);
      if (featUnknown) featUnknown.textContent = p.features[3] > 0 ? 'True' : 'False';
      if (featUnknown) featUnknown.style.color = p.features[3] > 0 ? 'var(--accent-red)' : 'var(--accent-green)';
      if (featPayload) featPayload.textContent = p.features[4].toFixed(2);
    }
    
    // Update Random Forest
    if (p.rf) {
      const rfClass = $('#rfPredictedClass');
      const rfConf = $('#rfPredictedConf');
      if (rfClass) {
        rfClass.textContent = p.rf.className.toUpperCase();
        rfClass.style.color = p.rf.className === 'normal' ? 'var(--accent-green)' : 'var(--accent-red)';
      }
      if (rfConf) rfConf.textContent = p.rf.confidence + '%';
    }
    
    // Update AdaBoost
    if (p.ab) {
      const abClass = $('#abPredictedClass');
      const abConf = $('#abPredictedConf');
      if (abClass) {
        abClass.textContent = p.ab.className.toUpperCase();
        abClass.style.color = p.ab.className === 'normal' ? 'var(--accent-green)' : 'var(--accent-red)';
      }
      if (abConf) abConf.textContent = p.ab.confidence + '%';
    }

    // Update TensorFlow.js Sequential Neural Network
    const tfStatus = $('#tfPredictorStatus') || { textContent: '' };
    const tfClass = $('#tfPredictedClass');
    const tfConf = $('#tfPredictedConf');
    if (p.tf) {
      tfStatus.textContent = "TF: Active Inference";
      if (tfClass) {
        tfClass.textContent = p.tf.className.toUpperCase();
        tfClass.style.color = p.tf.className === 'normal' ? 'var(--accent-green)' : 'var(--accent-red)';
      }
      if (tfConf) tfConf.textContent = p.tf.confidence + '%';
    } else {
      tfStatus.textContent = state.detector && state.detector.learningMode ? "TF: Learning Phase..." : "TF: Active";
      if (tfClass) tfClass.textContent = "COLLECTING BASELINE";
      if (tfClass) tfClass.style.color = "var(--text-muted)";
      if (tfConf) tfConf.textContent = "—";
    }

    // Update Confidence Ring
    const confCircle = $('#confidenceCircle');
    const confVal = $('#confidenceVal');
    if (confCircle && confVal && p.rf && p.ab) {
      const tfConfNum = p.tf ? p.tf.confidence : 50;
      const avgConf = Math.round((p.rf.confidence + p.ab.confidence + tfConfNum) / 3);
      confVal.textContent = avgConf + '%';
      
      const circumference = 2 * Math.PI * 45; // r=45
      confCircle.style.strokeDasharray = circumference;
      confCircle.style.strokeDashoffset = circumference - (avgConf / 100) * circumference;
      confCircle.style.transition = 'stroke-dashoffset 0.5s ease, stroke 0.5s ease';
      
      // If attack is detected, show higher confidence of threat
      const isThreat = p.rf.className !== 'normal' || p.ab.className !== 'normal' || (p.tf && p.tf.className !== 'normal');
      
      if (isThreat) {
        confVal.style.color = 'var(--accent-red)';
        confCircle.style.stroke = 'var(--accent-red)';
      } else {
        confVal.style.color = 'var(--accent-cyan)';
        confCircle.style.stroke = 'var(--accent-cyan)';
      }
    }

    // Draw Sweep Radar and Neural Net visualizations
    drawRadar(p);
    drawNeuralNet(p);

    // ── Populate RF Feature Importances ──
    const rfImportances = $('#rfFeatureImportances');
    if (rfImportances && p.features) {
      const featureNames = ['Freq Deviation', 'Timing Deviation', 'Shannon Entropy', 'Unknown ID', 'Payload Variation'];
      const featureColors = ['var(--accent-cyan)', 'var(--accent-amber)', 'var(--accent-purple)', 'var(--accent-red)', 'var(--accent-green)'];
      const importances = [0.30, 0.25, 0.20, 0.15, 0.10]; // RF approximate feature importance weights
      rfImportances.innerHTML = featureNames.map((name, i) => {
        const pct = Math.round(importances[i] * 100);
        return `<div style="margin-bottom:6px"><div style="display:flex;justify-content:space-between;font-size:10px;color:var(--text-secondary);margin-bottom:2px"><span>${name}</span><span style="color:${featureColors[i]}">${pct}%</span></div><div style="height:4px;background:rgba(255,255,255,0.06);border-radius:2px;overflow:hidden"><div style="height:100%;width:${pct}%;background:${featureColors[i]};border-radius:2px;transition:width 0.5s ease"></div></div></div>`;
      }).join('');
    }

    // ── Populate RF Tree Splits ──
    const rfSplits = $('#rfTreeSplits');
    if (rfSplits && p.rf && p.rf.paths) {
      rfSplits.innerHTML = p.rf.paths.map((path, i) => {
        const isAnomaly = !path.includes('Normal');
        return `<div style="padding:6px 8px;margin-bottom:4px;border-radius:6px;background:${isAnomaly ? 'rgba(239,68,68,0.08)' : 'rgba(16,185,129,0.06)'};border:1px solid ${isAnomaly ? 'rgba(239,68,68,0.15)' : 'rgba(16,185,129,0.12)'};font-size:10px;font-family:'JetBrains Mono',monospace;color:var(--text-secondary)"><span style="color:var(--accent-cyan);font-weight:bold">T${i + 1}</span> ${path}</div>`;
      }).join('');
    }

    // ── Populate AdaBoost Stump Votes ──
    const abStumps = $('#abStumpVotes');
    if (abStumps && p.ab && p.ab.stumpVotes) {
      abStumps.innerHTML = p.ab.stumpVotes.map(s => {
        const activeColor = s.active ? 'var(--accent-red)' : 'var(--accent-green)';
        return `<div style="padding:6px 8px;margin-bottom:4px;border-radius:6px;background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.06);font-size:10px;display:flex;justify-content:space-between;align-items:center"><div><span style="color:var(--accent-cyan);font-weight:bold">${s.featureName}</span> <span style="color:var(--text-muted)">${s.value.toFixed(2)} ${s.active ? '>' : '≤'} ${s.threshold}</span></div><div style="display:flex;gap:8px;align-items:center"><span style="color:${activeColor};font-weight:bold;text-transform:uppercase;font-size:9px">${s.vote}</span><span style="color:var(--text-muted);font-size:9px">α=${s.alpha.toFixed(2)}</span></div></div>`;
      }).join('');
    }

    // ── Populate AdaBoost Class Weights ──
    const abWeights = $('#abClassWeights');
    if (abWeights && p.ab && p.ab.classWeights) {
      const classNames = ['Normal', 'Flooding', 'Spoofing', 'Replay', 'DoS'];
      const classColors = ['var(--accent-green)', 'var(--accent-red)', 'var(--accent-amber)', 'var(--accent-purple)', 'var(--accent-pink)'];
      const totalWeight = Object.values(p.ab.classWeights).reduce((a, b) => a + b, 0) || 1;
      abWeights.innerHTML = classNames.map((name, i) => {
        const w = p.ab.classWeights[i] || 0;
        const pct = Math.round((w / totalWeight) * 100);
        return `<div style="margin-bottom:5px"><div style="display:flex;justify-content:space-between;font-size:10px;color:var(--text-secondary);margin-bottom:2px"><span>${name}</span><span style="color:${classColors[i]}">${pct}%</span></div><div style="height:4px;background:rgba(255,255,255,0.06);border-radius:2px;overflow:hidden"><div style="height:100%;width:${pct}%;background:${classColors[i]};border-radius:2px;transition:width 0.5s ease"></div></div></div>`;
      }).join('');
    }

    // ── Populate Entropy Spectrum ──
    const entropySpec = $('#entropySpectrum');
    if (entropySpec) {
      if (entropySpec.children.length === 0) {
        // Initialize 64 spectrum bars
        let barsHtml = '';
        for (let i = 0; i < 64; i++) {
          barsHtml += `<div class="spectrum-bar" style="flex:1;height:2px;background:var(--accent-cyan);border-radius:1px;transition:height 0.3s ease,background 0.3s ease;min-width:2px"></div>`;
        }
        entropySpec.innerHTML = barsHtml;
        entropySpec.style.display = 'flex';
        entropySpec.style.alignItems = 'flex-end';
        entropySpec.style.gap = '1px';
        entropySpec.style.height = '60px';
      }
      // Animate bars based on current entropy value
      const entropy = p.features ? p.features[2] : 0;
      const bars = entropySpec.children;
      for (let i = 0; i < bars.length; i++) {
        const noise = Math.random() * 0.3;
        const baseHeight = (entropy / 3.0) * 50 + noise * 30;
        const h = Math.max(2, Math.min(58, baseHeight + Math.sin(i * 0.5 + Date.now() / 500) * 8));
        bars[i].style.height = h + 'px';
        // Color shifts based on entropy level
        if (entropy > 1.5) {
          bars[i].style.background = `hsl(${0 + Math.random() * 30}, 80%, 55%)`; // Red spectrum
        } else if (entropy > 0.7) {
          bars[i].style.background = `hsl(${30 + Math.random() * 20}, 80%, 55%)`; // Amber spectrum
        } else {
          bars[i].style.background = `hsl(${190 + Math.random() * 20}, 80%, 55%)`; // Cyan spectrum
        }
      }
    }

    // ── Highlight MITRE ATT&CK Matrix ──
    const mitreTypes = { flooding: 'mitre-flooding', spoofing: 'mitre-spoofing', replay: 'mitre-replay', dos: 'mitre-dos' };
    // Reset all
    Object.values(mitreTypes).forEach(id => {
      const el = $('#' + id);
      if (el) { el.style.borderColor = 'rgba(255,255,255,0.06)'; el.style.background = ''; }
    });
    // Highlight active
    const activeType = p.rf && p.rf.className !== 'normal' ? p.rf.className : (p.ab && p.ab.className !== 'normal' ? p.ab.className : null);
    if (activeType && mitreTypes[activeType]) {
      const el = $('#' + mitreTypes[activeType]);
      if (el) {
        el.style.borderColor = 'var(--accent-red)';
        el.style.background = 'rgba(239,68,68,0.08)';
      }
    }
  }

  function updateClock() {
    const el = $('#topbarClock');
    if (el) el.textContent = new Date().toLocaleTimeString('en-US', { hour12: false });
  }

  function updateUptime() {
    const el = $('#statUptime');
    if (!el) return;
    const h = Math.floor(state.uptime / 3600);
    const m = Math.floor((state.uptime % 3600) / 60);
    const s = state.uptime % 60;
    el.textContent = `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  }

  function updateAnomalyBadge() {
    const badge = $('#anomalyBadge');
    if (badge) {
      badge.textContent = state.anomalyCount > 99 ? '99+' : state.anomalyCount;
      badge.style.display = state.anomalyCount > 0 ? 'block' : 'none';
    }
  }

  function animateValue(el, target) {
    if (!el) return;
    const current = parseInt(el.textContent.replace(/,/g, '')) || 0;
    if (current === target) return;
    el.textContent = target.toLocaleString();
  }

  // ── Traffic Chart (Canvas) ──
  let trafficCanvas, trafficCtx;
  function initCharts() {
    trafficCanvas = $('#trafficChart');
    if (trafficCanvas) {
      trafficCtx = trafficCanvas.getContext('2d');
      resizeChart();
      window.addEventListener('resize', resizeChart);
      drawTrafficChart();
    }
  }

  function resizeChart() {
    if (!trafficCanvas) return;
    const parent = trafficCanvas.parentElement;
    const dpr = window.devicePixelRatio || 1;
    trafficCanvas.width = parent.clientWidth * dpr;
    trafficCanvas.height = 200 * dpr;
    trafficCanvas.style.height = '200px';
    trafficCtx.scale(dpr, dpr);
  }

  function pushTrafficPoint() {
    state.trafficData.push(state.msgRate);
    if (state.trafficData.length > state.maxTrafficPts) state.trafficData.shift();
    drawTrafficChart();
  }

  function drawTrafficChart() {
    if (!trafficCtx || !trafficCanvas) return;
    const w = trafficCanvas.clientWidth;
    const h = 200;
    const ctx = trafficCtx;
    const dpr = window.devicePixelRatio || 1;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const data = state.trafficData;
    if (data.length < 2) return;

    const maxVal = Math.max(10, ...data) * 1.2;
    const stepX = w / (state.maxTrafficPts - 1);
    const padTop = 10, padBot = 30;
    const chartH = h - padTop - padBot;

    // Grid lines
    ctx.strokeStyle = 'rgba(255,255,255,0.04)';
    ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i++) {
      const y = padTop + (chartH / 4) * i;
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
      ctx.fillStyle = 'rgba(255,255,255,0.2)';
      ctx.font = '10px JetBrains Mono, monospace';
      ctx.textAlign = 'right';
      ctx.fillText(Math.round(maxVal - (maxVal / 4) * i), 30, y + 3);
    }

    // Line
    const offset = (state.maxTrafficPts - data.length) * stepX;
    ctx.beginPath();
    for (let i = 0; i < data.length; i++) {
      const x = offset + i * stepX;
      const y = padTop + chartH - (data[i] / maxVal) * chartH;
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    }
    ctx.strokeStyle = '#00d4ff';
    ctx.lineWidth = 2;
    ctx.stroke();

    // Gradient fill
    const lastX = offset + (data.length - 1) * stepX;
    ctx.lineTo(lastX, padTop + chartH);
    ctx.lineTo(offset, padTop + chartH);
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, padTop, 0, padTop + chartH);
    grad.addColorStop(0, 'rgba(0,212,255,0.15)');
    grad.addColorStop(1, 'rgba(0,212,255,0)');
    ctx.fillStyle = grad;
    ctx.fill();

    // X label
    ctx.fillStyle = 'rgba(255,255,255,0.25)';
    ctx.font = '10px Inter, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText('Time (seconds)', w / 2, h - 5);
  }

  // ── Threat Gauge (SVG) ──
  function updateThreatGauge(pct) {
    const arc = $('#threatArc');
    if (!arc) return;
    const circumference = 251; // ~2*PI*40
    const offset = circumference - (circumference * pct / 100);
    arc.style.strokeDashoffset = offset;
    const color = pct < 33 ? '#10b981' : pct < 66 ? '#f59e0b' : '#ef4444';
    arc.style.stroke = color;
    const valEl = $('#threatValue');
    if (valEl) { valEl.textContent = pct + '%'; valEl.style.fill = color; }
  }

  // ── Batched Message Stream (queues entries, flushes via rAF) ──
  function queueStreamEntry(message, isAttack, result, isBlocked) {
    state._streamQueue.push({ message, isAttack, result, isBlocked });
    // Debounce: flush once per animation frame
    if (!state._streamFlushTimer) {
      state._streamFlushTimer = requestAnimationFrame(flushStream);
    }
  }

  function flushStream() {
    state._streamFlushTimer = null;
    const stream = $('#msgStream');
    if (!stream || state._streamQueue.length === 0) return;

    // Clear placeholder text on first message
    if (stream.children.length === 1 && stream.querySelector('[style*="text-align"]')) {
      stream.innerHTML = '';
    }

    // Build all entries in a document fragment for single reflow
    const frag = document.createDocumentFragment();
    const entries = state._streamQueue.splice(0); // Take all queued entries
    for (const { message, isAttack, result, isBlocked } of entries) {
      const div = document.createElement('div');
      let cls = 'msg-entry';
      if (isBlocked) cls += ' blocked';
      else if (isAttack) cls += ' attack';
      else if (result && result.anomaly) cls += ' anomaly';
      div.className = cls;

      const time = new Date(message.timestamp).toLocaleTimeString('en-US', { hour12: false });
      const idHex = '0x' + message.id.toString(16).toUpperCase().padStart(3, '0');
      let tags = '';
      if (isBlocked) tags += '<span class="msg-tag tag-critical">[BLOCKED]</span>';
      else if (isAttack) tags += '<span class="msg-tag tag-attack">[ATTACK]</span>';
      else if (result && result.anomaly) tags += '<span class="msg-tag tag-anomaly">[ANOMALY]</span>';
      
      const hexDisplay = isBlocked ? `<span style="text-decoration:line-through;opacity:0.5">${message.hex}</span>` : message.hex;
      const ipDisplay = message.ip ? `<span class="msg-ip" style="color:var(--text-muted);font-size:11px;margin-right:8px;">[${message.ip}]</span>` : '';
      
      div.innerHTML = `<span class="msg-time">${time}</span>${ipDisplay}<span class="msg-id">${idHex}</span><span class="msg-data">${hexDisplay}</span>${tags}`;
      frag.prepend(div);
    }
    stream.prepend(frag);
    // Cap at 150 entries (reduced from 200)
    while (stream.children.length > 150) stream.removeChild(stream.lastChild);
  }

  // Keep old addToStream as fallback for direct calls
  function addToStream(message, isAttack, result, isBlocked = false) {
    queueStreamEntry(message, isAttack, result, isBlocked);
  }

  // ── Attack Result Banner ──
  function showAttackResult(attackType, totalMsgs, detectedCount, maxThreat) {
    // Auto-switch to monitor page so user sees the results
    switchPage('monitor');

    // Remove any existing banner
    const existing = $('#attackResultBanner');
    if (existing) existing.remove();

    const banner = document.createElement('div');
    banner.id = 'attackResultBanner';
    const threatColor = maxThreat < 33 ? 'var(--accent-green)' : maxThreat < 66 ? 'var(--accent-amber)' : 'var(--accent-red)';
    const threatLabel = maxThreat < 33 ? 'LOW' : maxThreat < 66 ? 'MEDIUM' : 'HIGH';
    banner.style.cssText = `padding:16px 20px;background:rgba(239,68,68,0.08);border:1px solid rgba(239,68,68,0.2);border-radius:12px;margin-bottom:16px;display:flex;align-items:center;justify-content:space-between;gap:16px;animation:fadeIn 300ms ease;`;
    banner.innerHTML = `
      <div style="display:flex;align-items:center;gap:12px">
        <div style="width:40px;height:40px;border-radius:10px;background:rgba(239,68,68,0.15);display:flex;align-items:center;justify-content:center">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#ef4444" stroke-width="2" stroke-linecap="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
        </div>
        <div>
          <div style="font-weight:700;font-size:14px;color:var(--accent-red);text-transform:uppercase;letter-spacing:1px">${attackType.toUpperCase()} Attack Injected</div>
          <div style="font-size:12px;color:var(--text-secondary);margin-top:2px">${totalMsgs} messages sent · ${detectedCount} anomalies detected</div>
        </div>
      </div>
      <div style="display:flex;align-items:center;gap:16px">
        <div style="text-align:center">
          <div style="font-size:24px;font-weight:800;font-family:'JetBrains Mono',monospace;color:${threatColor}">${maxThreat}%</div>
          <div style="font-size:10px;color:var(--text-muted);text-transform:uppercase">Threat: ${threatLabel}</div>
        </div>
        <button onclick="this.parentElement.parentElement.remove()" style="width:28px;height:28px;border-radius:6px;background:rgba(255,255,255,0.06);display:flex;align-items:center;justify-content:center;cursor:pointer;border:none;color:var(--text-muted);font-size:16px">✕</button>
      </div>`;

    // Insert before the monitor card
    const monitorPage = $('#page-monitor');
    if (monitorPage) monitorPage.prepend(banner);

    // Auto-dismiss after 10 seconds
    setTimeout(() => { if (banner.parentElement) banner.remove(); }, 10000);
  }

  // ── Logs ──
  function addLog(message, isAttack, result, attackType) {
    const entry = {
      time: new Date(message.timestamp).toLocaleTimeString('en-US', { hour12: false }),
      id: '0x' + message.id.toString(16).toUpperCase().padStart(3, '0'),
      ip: message.ip || '—',
      type: isAttack ? (attackType || message.attackType || 'attack') : 'anomaly',
      severity: !result ? 'low' : result.threatLevel < 0.33 ? 'low' : result.threatLevel < 0.66 ? 'medium' : 'high',
      details: result && result.anomalies ? result.anomalies.map(a => a.message).join('; ') : (isAttack ? 'Attack detected' : '—'),
      threatLevel: result ? Math.round(result.threatLevel * 100) : 0
    };
    state.logs.unshift(entry);
    if (state.logs.length > state.maxLogs) state.logs.pop();
    addLogRow(entry);
  }

  function addLogRow(entry) {
    const tbody = $('#logTableBody');
    if (!tbody) return;
    const tr = document.createElement('tr');
    const sevClass = entry.severity === 'high' ? 'badge-high' : entry.severity === 'medium' ? 'badge-medium' : 'badge-low';
    const typeClass = entry.type.includes('flood') || entry.type.includes('dos') ? 'badge-critical' : entry.type === 'attack' ? 'badge-high' : 'badge-info';
    tr.innerHTML = `<td>${entry.time}</td><td><span style="color:var(--text-secondary);font-size:11px">${entry.ip}</span></td><td><span style="color:var(--accent-cyan)">${entry.id}</span></td><td><span class="badge ${typeClass}">${entry.type}</span></td><td><span class="badge ${sevClass}">${entry.severity}</span></td><td>${entry.threatLevel}%</td><td style="max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${entry.details}</td>`;
    tbody.prepend(tr);
    while (tbody.children.length > 100) tbody.removeChild(tbody.lastChild);
  }

  function updateRecentAnomalies() {
    const container = $('#recentAnomalies');
    if (!container || state.activePage !== 'overview') return;
    // Throttle: only rebuild every 2 seconds
    const now = Date.now();
    if (now - state._lastAnomalyUpdate < 2000) return;
    state._lastAnomalyUpdate = now;

    const recent = state.logs.slice(0, 8);
    if (recent.length === 0) { container.innerHTML = '<div style="padding:20px;color:var(--text-muted);text-align:center;font-size:13px">No anomalies detected yet — start the simulation</div>'; return; }
    let html = '<table class="log-table"><thead><tr><th>Time</th><th>CAN ID</th><th>Type</th><th>Severity</th><th>Threat</th></tr></thead><tbody>';
    recent.forEach(e => {
      const sevClass = e.severity === 'high' ? 'badge-high' : e.severity === 'medium' ? 'badge-medium' : 'badge-low';
      html += `<tr><td>${e.time}</td><td style="color:var(--accent-cyan)">${e.id}</td><td>${e.type}</td><td><span class="badge ${sevClass}">${e.severity}</span></td><td>${e.threatLevel}%</td></tr>`;
    });
    html += '</tbody></table>';
    container.innerHTML = html;
  }

  // ── Vehicle Systems ──
  function updateVehicleSystems() {
    if (!state.detector || !state.simulator) return;
    // Throttle: only rebuild every 3 seconds
    const now = Date.now();
    if (now - state._lastSystemsUpdate < 3000) return;
    state._lastSystemsUpdate = now;

    const systems = [
      { name: 'Engine ECU', ids: [0x100, 0x101, 0x102], icon: '⚙️' },
      { name: 'Transmission', ids: [0x200, 0x201], icon: '🔧' },
      { name: 'Brake System', ids: [0x300, 0x301, 0x302], icon: '🛑' },
      { name: 'Steering', ids: [0x400, 0x401], icon: '🎯' },
      { name: 'Body Control', ids: [0x500, 0x501, 0x502, 0x503], icon: '🚗' },
      { name: 'Diagnostics', ids: [0x700, 0x701, 0x702], icon: '📡' }
    ];
    const container = $('#vehicleSystems');
    if (!container) return;
    container.innerHTML = systems.map(sys => {
      const hasAnomaly = sys.ids.some(id => {
        const recent = state.detector.anomalies.slice(-20);
        return recent.some(a => a.message && a.message.id === id);
      });
      const statusCls = hasAnomaly ? 'warn' : 'ok';
      const statusText = hasAnomaly ? 'Anomaly' : 'Normal';
      return `<div class="system-item"><div class="system-dot ${statusCls}"></div><div><div class="sys-name">${sys.icon} ${sys.name}</div><div class="sys-detail">${statusText} · IDs: ${sys.ids.map(id => '0x' + id.toString(16).toUpperCase()).join(', ')}</div></div></div>`;
    }).join('');
  }

  // ── 3D Viewer — Procedural Scania-Style Truck ──
  let viewerInitialized = false;
  function init3DViewer() {
    if (viewerInitialized) return;
    if (typeof THREE === 'undefined') return;
    viewerInitialized = true;
    const container = $('#viewer3d');
    if (!container) return;
    const infoEl = $('#viewerInfo');

    // === Scene Setup ===
    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x1a1a2e);
    scene.fog = new THREE.FogExp2(0x1a1a2e, 0.012);

    const camera = new THREE.PerspectiveCamera(45, container.clientWidth / container.clientHeight, 0.1, 500);
    camera.position.set(12, 6, 18);

    const renderer = new THREE.WebGLRenderer({ antialias: true });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    renderer.setSize(container.clientWidth, container.clientHeight);
    renderer.shadowMap.enabled = true;
    renderer.shadowMap.type = THREE.PCFSoftShadowMap;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.2;
    renderer.outputEncoding = THREE.sRGBEncoding;
    container.appendChild(renderer.domElement);

    // === OrbitControls ===
    const controls = new THREE.OrbitControls(camera, renderer.domElement);
    window.camera = camera;
    window.controls = controls;
    controls.enableDamping = true;
    controls.dampingFactor = 0.06;
    controls.autoRotate = true;
    controls.autoRotateSpeed = 1.2;
    controls.minDistance = 8;
    controls.maxDistance = 40;
    controls.maxPolarAngle = Math.PI / 2.05;
    controls.target.set(0, 2.5, 0);
    controls.update();

    // === Lighting & High-End Environment Map ===
    const ambientLight = new THREE.AmbientLight(0xb0c4de, 0.45);
    scene.add(ambientLight);

    const hemiLight = new THREE.HemisphereLight(0xddeeff, 0x0d1117, 0.5);
    scene.add(hemiLight);

    const keyLight = new THREE.DirectionalLight(0xffffff, 1.2);
    keyLight.position.set(10, 15, 12);
    keyLight.castShadow = true;
    keyLight.shadow.mapSize.set(2048, 2048);
    keyLight.shadow.camera.left = -20;
    keyLight.shadow.camera.right = 20;
    keyLight.shadow.camera.top = 15;
    keyLight.shadow.camera.bottom = -15;
    keyLight.shadow.bias = -0.001;
    scene.add(keyLight);

    const fillLight = new THREE.DirectionalLight(0x8ec8f8, 0.5);
    fillLight.position.set(-10, 10, -10);
    scene.add(fillLight);

    const rimLight = new THREE.DirectionalLight(0xffd4a0, 0.6);
    rimLight.position.set(0, 5, -20);
    scene.add(rimLight);

    // Generate Procedural Studio HDRI for Insane Reflections
    const pmremGenerator = new THREE.PMREMGenerator(renderer);
    pmremGenerator.compileEquirectangularShader();

    const envCanvas = document.createElement('canvas');
    envCanvas.width = 1024; envCanvas.height = 512;
    const ctx = envCanvas.getContext('2d');

    // Smooth gradient background
    const grd = ctx.createLinearGradient(0, 0, 0, 512);
    grd.addColorStop(0.0, '#020205');
    grd.addColorStop(0.4, '#1a1a2e');
    grd.addColorStop(0.5, '#ffffff'); // bright horizon line
    grd.addColorStop(0.52, '#0d1117');
    grd.addColorStop(1.0, '#000000');
    ctx.fillStyle = grd;
    ctx.fillRect(0, 0, 1024, 512);

    // Draw bright studio softboxes for crisp reflections
    ctx.fillStyle = '#ffffff';
    ctx.shadowColor = '#ffffff';
    ctx.shadowBlur = 20;
    ctx.fillRect(200, 100, 150, 40);  // Left top light
    ctx.fillRect(700, 80, 120, 60);   // Right top light
    ctx.fillRect(450, 40, 80, 80);    // Overhead fill
    ctx.fillStyle = '#88ccff';
    ctx.fillRect(300, 200, 400, 20);  // Long blue strip

    const envTexture = new THREE.CanvasTexture(envCanvas);
    envTexture.mapping = THREE.EquirectangularReflectionMapping;
    const envMap = pmremGenerator.fromEquirectangular(envTexture).texture;
    scene.environment = envMap; // This makes MeshPhysicalMaterial look incredible
    envTexture.dispose();
    pmremGenerator.dispose();

    // === Ground ===
    const groundGeo = new THREE.PlaneGeometry(100, 100);
    // Dark glossy floor
    const groundMat = new THREE.MeshStandardMaterial({ color: 0x0a0c10, roughness: 0.2, metalness: 0.8 });
    const ground = new THREE.Mesh(groundGeo, groundMat);
    ground.rotation.x = -Math.PI / 2;
    ground.receiveShadow = true;
    scene.add(ground);

    const grid = new THREE.GridHelper(100, 100, 0x00d4ff, 0x00d4ff);
    grid.material.opacity = 0.15;
    grid.material.transparent = true;
    ground.position.y = -0.01;
    scene.add(grid);

    // === Realistic Road ===
    const roadGroup = new THREE.Group();

    // Asphalt base
    const roadWidth = 8;
    const roadLength = 120;
    const asphaltMat = new THREE.MeshStandardMaterial({ color: 0x1a1a1a, roughness: 0.95, metalness: 0.1 });
    const roadMesh = new THREE.Mesh(new THREE.PlaneGeometry(roadWidth, roadLength), asphaltMat);
    roadMesh.rotation.x = -Math.PI / 2;
    roadMesh.receiveShadow = true;
    roadMesh.position.set(-2, 0.005, 0); // Offset so truck is in the right lane
    roadGroup.add(roadMesh);

    // Edge lines (Solid White)
    const edgeLineMat = new THREE.MeshStandardMaterial({ color: 0xe0e0e0, roughness: 0.8 });
    const edgeGeo = new THREE.PlaneGeometry(0.2, roadLength);

    const leftEdge = new THREE.Mesh(edgeGeo, edgeLineMat);
    leftEdge.rotation.x = -Math.PI / 2;
    leftEdge.position.set(-5.8, 0.01, 0); // Left edge of the road
    leftEdge.receiveShadow = true;
    roadGroup.add(leftEdge);

    const rightEdge = new THREE.Mesh(edgeGeo, edgeLineMat);
    rightEdge.rotation.x = -Math.PI / 2;
    rightEdge.position.set(1.8, 0.01, 0); // Right edge of the road
    rightEdge.receiveShadow = true;
    roadGroup.add(rightEdge);

    // Center Dashed Lines (Moving White)
    const dashGroup = new THREE.Group();
    const dashLength = 3.0;
    const dashGap = 3.0;
    const dashTotal = dashLength + dashGap;
    const numDashes = Math.ceil(roadLength / dashTotal) + 2;
    const centerLineMat = new THREE.MeshStandardMaterial({ color: 0xffffff, roughness: 0.8 });
    const centerLineGeo = new THREE.PlaneGeometry(0.15, dashLength);

    for (let i = 0; i < numDashes; i++) {
      const dash = new THREE.Mesh(centerLineGeo, centerLineMat);
      dash.rotation.x = -Math.PI / 2;
      dash.position.set(-2.0, 0.01, -roadLength / 2 + i * dashTotal); // Center line dividing the two lanes
      dash.receiveShadow = true;
      dashGroup.add(dash);
    }
    roadGroup.add(dashGroup);
    window.roadDashGroup = dashGroup;
    window.roadDashTotal = dashTotal;

    scene.add(roadGroup);

    // === Materials (High Realism) ===
    // Cyberpunk/Gen Z Aesthetic: Sleek obsidian black with a high clearcoat and cyan metallic flakes
    const cabPaint = new THREE.MeshPhysicalMaterial({
      color: 0x0a0a0f, roughness: 0.1, metalness: 0.9,
      clearcoat: 1.0, clearcoatRoughness: 0.05,
      emissive: 0x001122, emissiveIntensity: 0.5
    });
    
    // Chrome
    const chromeMat = new THREE.MeshPhysicalMaterial({
      color: 0xe0e0e0, roughness: 0.05, metalness: 1.0,
      clearcoat: 0.5
    });

    // Professional Transparent Grey Glass
    const glassMat = new THREE.MeshPhysicalMaterial({
      color: 0x22222a, roughness: 0.05, metalness: 0.6,
      transparent: true, opacity: 0.85,
      clearcoat: 1.0, clearcoatRoughness: 0.05
    });

    const trailerBlue = new THREE.MeshPhysicalMaterial({
      color: 0x2b5b84, roughness: 0.4, metalness: 0.1,
      clearcoat: 0.2
    });

    const trailerFrame = new THREE.MeshStandardMaterial({ color: 0x888899, roughness: 0.5, metalness: 0.6 });
    const chassisMat = new THREE.MeshStandardMaterial({ color: 0x22222a, roughness: 0.7, metalness: 0.5 });
    const tireMat = new THREE.MeshStandardMaterial({ color: 0x050505, roughness: 0.7, metalness: 0.1 });
    const rimMat = new THREE.MeshPhysicalMaterial({ color: 0xffffff, roughness: 0.05, metalness: 1.0, clearcoat: 1.0 });
    const nutMat = new THREE.MeshStandardMaterial({ color: 0xff0000, emissive: 0xff0000, emissiveIntensity: 2.0 });

    const headlightMat = new THREE.MeshStandardMaterial({ color: 0xffffff, emissive: 0xffeedd, emissiveIntensity: 1.0, roughness: 0.1, metalness: 0.3 });
    const tailLightMat = new THREE.MeshStandardMaterial({ color: 0xff2222, emissive: 0xff0000, emissiveIntensity: 0.6, roughness: 0.2 });
    const orangeMat = new THREE.MeshStandardMaterial({ color: 0xff8800, emissive: 0xff6600, emissiveIntensity: 0.5, roughness: 0.3 });
    const darkPlastic = new THREE.MeshStandardMaterial({ color: 0x1a1a24, roughness: 0.8, metalness: 0.1 });
    const grilleMat = new THREE.MeshStandardMaterial({ color: 0x111116, roughness: 0.5, metalness: 0.8 });

    const truckGroup = new THREE.Group();

    // ===== CAB =====
    const cab = new THREE.Group();

    // 1. Boxy Volvo Cab Body (Robust structure with smooth edges)
    const cabShape = new THREE.Shape();
    cabShape.moveTo(-1.25, 1.0);
    cabShape.lineTo(1.25, 1.0);
    cabShape.lineTo(1.25, 2.6);
    cabShape.lineTo(1.15, 3.8);
    cabShape.quadraticCurveTo(0, 4.0, -1.15, 3.8);
    cabShape.lineTo(-1.25, 2.6);
    cabShape.lineTo(-1.25, 1.0);

    const extrudeSettings = { depth: 2.4, bevelEnabled: true, bevelSegments: 4, steps: 2, bevelSize: 0.05, bevelThickness: 0.05 };
    const cabGeo = new THREE.ExtrudeGeometry(cabShape, extrudeSettings);
    cabGeo.translate(0, 0, -1.2);
    cabGeo.rotateY(-Math.PI / 2);

    const pos = cabGeo.attributes.position;
    for (let i = 0; i < pos.count; i++) {
      let x = pos.getX(i);
      let y = pos.getY(i);
      let z = pos.getZ(i);
      if (z > 0.5) {
        z += Math.cos((x / 1.25) * Math.PI / 2) * 0.1; // slight realistic curve
      }
      pos.setXYZ(i, x, y, z);
    }
    cabGeo.computeVertexNormals();

    const cabBody = new THREE.Mesh(cabGeo, cabPaint);
    cabBody.castShadow = true;
    cabBody.receiveShadow = true;
    cab.add(cabBody);

    // 2. Volvo Windshield with Black Border (Matching side window)
    const wsGeo = new THREE.PlaneGeometry(2.2, 1.0, 16, 1);
    const wP = wsGeo.attributes.position;
    for (let i = 0; i < wP.count; i++) {
      let x = wP.getX(i);
      let z = wP.getZ(i);
      z += Math.cos((x / 1.25) * Math.PI / 2) * 0.1; // Perfect fit curve matching cab
      wP.setXYZ(i, x, wP.getY(i), z);
    }
    wsGeo.computeVertexNormals();

    const wsBorderGeo = new THREE.PlaneGeometry(2.3, 1.1, 16, 1);
    const bP = wsBorderGeo.attributes.position;
    for (let i = 0; i < bP.count; i++) {
      let x = bP.getX(i);
      let z = bP.getZ(i);
      z += Math.cos((x / 1.25) * Math.PI / 2) * 0.1;
      bP.setXYZ(i, x, bP.getY(i), z);
    }
    wsBorderGeo.computeVertexNormals();

    const windshield = new THREE.Mesh(wsGeo, glassMat);
    windshield.position.set(0, 3.2, 1.355); // Perfect flush fit
    windshield.rotation.x = -0.083; // Perfect tilt matching cab face
    cab.add(windshield);

    const border = new THREE.Mesh(wsBorderGeo, darkPlastic);
    border.position.set(0, 3.2, 1.352);
    border.rotation.x = -0.083;
    cab.add(border);

    // Clean dark interior panel behind the glass (Matching side windows)
    const fakeInteriorGeo = new THREE.PlaneGeometry(2.1, 0.9, 16, 1);
    const fiP = fakeInteriorGeo.attributes.position;
    for (let i = 0; i < fiP.count; i++) {
      let x = fiP.getX(i); let z = fiP.getZ(i);
      z += Math.cos((x / 1.25) * Math.PI / 2) * 0.1;
      fiP.setXYZ(i, x, fiP.getY(i), z);
    }
    const fakeInterior = new THREE.Mesh(fakeInteriorGeo, new THREE.MeshBasicMaterial({ color: 0x050505 }));
    fakeInterior.position.set(0, 3.2, 1.350);
    fakeInterior.rotation.x = -0.083;
    cab.add(fakeInterior);

    // Side Windows, Rubber Seals, Doors, and Large Mirrors
    [-1.26, 1.26].forEach(side => {
      // Thick rubber seal around side window
      const sideSeal = new THREE.Mesh(new THREE.PlaneGeometry(1.2, 1.0), darkPlastic);
      sideSeal.position.set(side, 3.2, 0.5);
      sideSeal.rotation.y = (side > 0) ? Math.PI / 2 : -Math.PI / 2;
      cab.add(sideSeal);

      // Side Glass
      const sideGlass = new THREE.Mesh(new THREE.PlaneGeometry(1.1, 0.9), glassMat);
      sideGlass.position.set(side + Math.sign(side) * 0.02, 3.2, 0.5);
      sideGlass.rotation.y = (side > 0) ? Math.PI / 2 : -Math.PI / 2;
      cab.add(sideGlass);

      // Fake dark interior behind side glass
      const sideInterior = new THREE.Mesh(new THREE.PlaneGeometry(1.0, 0.8), new THREE.MeshBasicMaterial({ color: 0x050505 }));
      sideInterior.position.set(side + Math.sign(side) * 0.01, 3.2, 0.5);
      sideInterior.rotation.y = (side > 0) ? Math.PI / 2 : -Math.PI / 2;
      cab.add(sideInterior);

      // Cab Door seams and functional cutouts
      const doorSeam = new THREE.Mesh(new THREE.BoxGeometry(0.02, 2.6, 1.3), darkPlastic);
      doorSeam.position.set(side - Math.sign(side) * 0.01, 2.3, 0.5);
      cab.add(doorSeam);
      // Paint over inner box to leave a thin black seam outline
      const doorPanel = new THREE.Mesh(new THREE.BoxGeometry(0.03, 2.56, 1.26), cabPaint);
      doorPanel.position.set(side, 2.3, 0.5);
      cab.add(doorPanel);

      // Heavy Door Hinges
      [-0.6, 0.6].forEach(yOffset => {
        const hinge = new THREE.Mesh(new THREE.BoxGeometry(0.04, 0.15, 0.04), chromeMat);
        hinge.position.set(side + Math.sign(side) * 0.01, 2.3 + yOffset, 1.13);
        cab.add(hinge);
      });

      // Large Cab Side Mirrors (Main + Blindspot)
      const mirrorGroup = new THREE.Group();
      const mainMirror = new THREE.Mesh(new THREE.BoxGeometry(0.15, 0.6, 0.25), darkPlastic);
      mirrorGroup.add(mainMirror);
      const blindMirror = new THREE.Mesh(new THREE.BoxGeometry(0.15, 0.2, 0.25), darkPlastic);
      blindMirror.position.set(0, -0.45, 0);
      mirrorGroup.add(blindMirror);

      // Reflective Mirror Glass
      const glass1 = new THREE.Mesh(new THREE.PlaneGeometry(0.2, 0.55), chromeMat);
      glass1.position.set(Math.sign(side) * -0.08, 0, 0);
      glass1.rotation.y = (side > 0) ? -Math.PI / 2 : Math.PI / 2;
      mirrorGroup.add(glass1);
      const glass2 = new THREE.Mesh(new THREE.PlaneGeometry(0.2, 0.15), chromeMat);
      glass2.position.set(Math.sign(side) * -0.08, -0.45, 0);
      glass2.rotation.y = (side > 0) ? -Math.PI / 2 : Math.PI / 2;
      mirrorGroup.add(glass2);

      // Sturdy mounting arms
      const arm1 = new THREE.Mesh(new THREE.CylinderGeometry(0.02, 0.02, 0.4), darkPlastic);
      arm1.rotation.z = Math.PI / 2;
      arm1.position.set(Math.sign(side) * -0.2, 0.2, 0.1);
      mirrorGroup.add(arm1);
      const arm2 = new THREE.Mesh(new THREE.CylinderGeometry(0.02, 0.02, 0.4), darkPlastic);
      arm2.rotation.z = Math.PI / 2;
      arm2.position.set(Math.sign(side) * -0.2, -0.2, 0.1);
      mirrorGroup.add(arm2);

      mirrorGroup.position.set(side + Math.sign(side) * 0.3, 3.2, 1.0);
      mirrorGroup.rotation.y = (side > 0) ? -0.1 : 0.1;
      cab.add(mirrorGroup);
    });

    // 3. Branding (VOLVO text)
    const logoCanvas = document.createElement('canvas');
    logoCanvas.width = 512; logoCanvas.height = 128;
    const lctx = logoCanvas.getContext('2d');
    lctx.fillStyle = '#ffffff';
    lctx.fillRect(0, 0, 512, 128);
    lctx.fillStyle = '#222222';
    lctx.font = 'bold 80px "Arial Black", sans-serif';
    lctx.textAlign = 'center';
    lctx.fillText('V O L V O', 256, 95);
    const logoTex = new THREE.CanvasTexture(logoCanvas);
    const logoMat = new THREE.MeshBasicMaterial({ map: logoTex });

    const panelGeo = new THREE.PlaneGeometry(2.3, 0.4, 16, 1);
    const pP = panelGeo.attributes.position;
    for (let i = 0; i < pP.count; i++) {
      let x = pP.getX(i);
      let z = pP.getZ(i);
      z += Math.cos((x / 1.15) * Math.PI / 2) * 0.1;
      pP.setXYZ(i, x, pP.getY(i), z);
    }
    panelGeo.computeVertexNormals();
    const brandPanel = new THREE.Mesh(panelGeo, logoMat);
    brandPanel.position.set(0, 2.45, 1.43);
    cab.add(brandPanel);

    // 4. Volvo Grille (Honeycomb mesh pattern with horizontal sections & diagonal line)
    const grilleBox = new THREE.Mesh(new THREE.BoxGeometry(2.2, 1.2, 0.1), grilleMat);
    grilleBox.position.set(0, 1.6, 1.39);
    cab.add(grilleBox);

    // Horizontal trims
    for (let i = 0; i < 3; i++) {
      const trim = new THREE.Mesh(new THREE.BoxGeometry(2.1, 0.04, 0.15), chromeMat);
      trim.position.set(0, 1.9 - (i * 0.35), 1.37);
      cab.add(trim);
    }

    // Diagonal Volvo Slash & Logo
    const slashGeo = new THREE.BoxGeometry(2.0, 0.04, 0.16);
    const slash = new THREE.Mesh(slashGeo, chromeMat);
    slash.position.set(0, 1.9, 1.37);
    slash.rotation.z = 0.25;
    cab.add(slash);

    const circle = new THREE.Mesh(new THREE.TorusGeometry(0.12, 0.03, 16, 32), chromeMat);
    circle.position.set(0, 1.9, 1.46);
    cab.add(circle);
    const logoBar = new THREE.Mesh(new THREE.BoxGeometry(0.24, 0.04, 0.02), darkPlastic);
    logoBar.position.set(0, 1.9, 1.46);
    cab.add(logoBar);

    // 5. Headlights (Modern multi-section)
    [-1.0, 1.0].forEach(side => {
      const hlGroup = new THREE.Group();

      // Angular housing
      const hlShape = new THREE.Shape();
      hlShape.moveTo(-0.25, -0.2);
      hlShape.lineTo(0.25, -0.2);
      hlShape.lineTo(0.25, 0.2);
      hlShape.lineTo(-0.25, 0.4);
      hlShape.lineTo(-0.25, -0.2);
      const hlGeo = new THREE.ShapeGeometry(hlShape);
      const hlHousing = new THREE.Mesh(hlGeo, darkPlastic);
      if (side > 0) hlHousing.scale.x = -1; // mirror shape for right side
      hlHousing.position.z = 0.01;
      hlGroup.add(hlHousing);

      // Lamps
      const lamp1 = new THREE.Mesh(new THREE.CylinderGeometry(0.06, 0.06, 0.05), headlightMat);
      lamp1.rotation.x = Math.PI / 2;
      lamp1.position.set(side * -0.1, 0.0, 0.03);
      hlGroup.add(lamp1);

      const lamp2 = new THREE.Mesh(new THREE.CylinderGeometry(0.05, 0.05, 0.05), headlightMat);
      lamp2.rotation.x = Math.PI / 2;
      lamp2.position.set(side * 0.1, 0.0, 0.03);
      hlGroup.add(lamp2);

      // V-Shape DRL indicator strip
      const drl = new THREE.Mesh(new THREE.BoxGeometry(0.35, 0.02, 0.05), headlightMat);
      drl.position.set(0, -0.1, 0.03);
      drl.rotation.z = side * 0.2;
      hlGroup.add(drl);

      // Realistic SpotLight for Headlights
      const spotLight = new THREE.SpotLight(0xffffff, 8); // Bright white light
      spotLight.angle = Math.PI / 5;
      spotLight.penumbra = 0.5;
      spotLight.decay = 2;
      spotLight.distance = 60;
      spotLight.castShadow = true;
      spotLight.position.set(0, 0, 0.2);

      const targetObject = new THREE.Object3D();
      targetObject.position.set(0, -0.5, 10); // Point slightly down and forward
      hlGroup.add(targetObject);
      spotLight.target = targetObject;
      hlGroup.add(spotLight);

      hlGroup.position.set(side, 1.15, 1.40);
      hlGroup.rotation.y = side * 0.1;
      cab.add(hlGroup);
    });

    // 6. Bumper & Lower Vents
    const bumper = new THREE.Mesh(new THREE.BoxGeometry(2.4, 0.4, 0.2), chassisMat);
    bumper.position.set(0, 0.75, 1.39);
    cab.add(bumper);

    const lowerVent = new THREE.Mesh(new THREE.BoxGeometry(1.2, 0.15, 0.25), grilleMat);
    lowerVent.position.set(0, 0.75, 1.37);
    cab.add(lowerVent);

    // --- CYBERPUNK NEON ENHANCEMENTS ---
    // Neon glowing strip across the bumper
    const neonStripMat = new THREE.MeshBasicMaterial({ color: 0x00d4ff });
    const neonStrip = new THREE.Mesh(new THREE.BoxGeometry(2.4, 0.04, 0.22), neonStripMat);
    neonStrip.position.set(0, 0.85, 1.39);
    cab.add(neonStrip);

    // Neon underglow light
    const underGlow = new THREE.PointLight(0x00d4ff, 3, 10);
    underGlow.position.set(0, 0.2, 0);
    cab.add(underGlow);
    
    // Red underglow at the back of cab
    const backGlow = new THREE.PointLight(0xff0055, 2, 8);
    backGlow.position.set(0, 0.2, -2.0);
    cab.add(backGlow);
    // -----------------------------------

    // 7. Roof Marker Lights
    [-1.0, 1.0].forEach(side => {
      const marker = new THREE.Mesh(new THREE.SphereGeometry(0.05, 8, 8), orangeMat);
      marker.position.set(side, 4.0, 1.30);
      cab.add(marker);
    });

    // 9. Ultra-Detailed Cab Accessories
    // Roof Air Horns (Detailed Double Trumpet)
    [-0.6, 0.6].forEach(side => {
      const hornGroup = new THREE.Group();
      const hornBase = new THREE.Mesh(new THREE.BoxGeometry(0.1, 0.1, 0.1), chromeMat);
      hornGroup.add(hornBase);
      const trumpet1 = new THREE.Mesh(new THREE.CylinderGeometry(0.08, 0.02, 0.6), chromeMat);
      trumpet1.rotation.x = Math.PI / 2;
      trumpet1.position.set(-0.06, 0.05, 0.2);
      hornGroup.add(trumpet1);
      const trumpet2 = new THREE.Mesh(new THREE.CylinderGeometry(0.08, 0.02, 0.5), chromeMat);
      trumpet2.rotation.x = Math.PI / 2;
      trumpet2.position.set(0.06, 0.05, 0.15);
      hornGroup.add(trumpet2);
      hornGroup.position.set(side, 4.05, 0.2);
      cab.add(hornGroup);
    });

    // Windshield Wipers (Physically touching glass)
    [-0.5, 0.5].forEach(side => {
      const wiperArm = new THREE.Mesh(new THREE.BoxGeometry(0.02, 0.4, 0.02), darkPlastic);
      wiperArm.position.set(side, 2.9, 1.39);
      wiperArm.rotation.x = -0.083; // perfectly parallel to glass
      wiperArm.rotation.z = side * 0.5;
      cab.add(wiperArm);

      const wiperBlade = new THREE.Mesh(new THREE.BoxGeometry(0.6, 0.03, 0.02), darkPlastic);
      wiperBlade.position.set(side + (side * 0.2), 3.05, 1.38);
      wiperBlade.rotation.x = -0.083; // perfectly parallel to glass
      wiperBlade.rotation.z = 0.1 * side;
      cab.add(wiperBlade);
    });

    // Sun Visor over windshield
    const visorGeo = new THREE.BoxGeometry(2.4, 0.2, 0.3);
    const visor = new THREE.Mesh(visorGeo, cabPaint);
    visor.position.set(0, 3.8, 0.6);
    visor.rotation.x = -0.2;
    cab.add(visor);

    // Dual Exhaust Stacks behind cab
    [-1.2, 1.2].forEach(side => {
      const exhaust = new THREE.Mesh(new THREE.CylinderGeometry(0.1, 0.1, 3.5, 16), chromeMat);
      exhaust.position.set(side, 2.5, -1.5);
      cab.add(exhaust);
      // Heat shield grid
      const shield = new THREE.Mesh(new THREE.CylinderGeometry(0.13, 0.13, 1.5, 16), grilleMat);
      shield.position.set(side, 1.5, -1.5);
      cab.add(shield);
    });

    // Aerodynamic Wind Deflectors (Roof Shield & Side Fairings)
    const roofDeflector = new THREE.Mesh(new THREE.BoxGeometry(2.4, 1.6, 0.05), cabPaint);
    roofDeflector.position.set(0, 4.5, -0.6);
    roofDeflector.rotation.x = -0.5; // Angle back towards the trailer
    cab.add(roofDeflector);

    [-1.22, 1.22].forEach(side => {
      const sideFairing = new THREE.Mesh(new THREE.BoxGeometry(0.05, 3.0, 0.8), cabPaint);
      sideFairing.position.set(side, 2.5, -1.3);
      sideFairing.rotation.y = (side > 0) ? -0.2 : 0.2; // Angle inward slightly
      cab.add(sideFairing);
    });

    // 10. Cabin Interior & Chassis Details
    const dashGeo = new THREE.BoxGeometry(2.2, 0.4, 0.6);
    const dash = new THREE.Mesh(dashGeo, darkPlastic);
    dash.position.set(0, 2.3, 0.7);
    cab.add(dash);

    // Steering wheel
    const steeringCol = new THREE.Mesh(new THREE.CylinderGeometry(0.04, 0.04, 0.4), darkPlastic);
    steeringCol.position.set(-0.6, 2.5, 0.4);
    steeringCol.rotation.x = Math.PI / 4;
    cab.add(steeringCol);

    const steeringWheel = new THREE.Mesh(new THREE.TorusGeometry(0.2, 0.03, 16, 32), darkPlastic);
    steeringWheel.position.set(-0.6, 2.6, 0.6);
    steeringWheel.rotation.x = -Math.PI / 4;
    cab.add(steeringWheel);

    // Seats
    [-0.6, 0.6].forEach(x => {
      const seatBase = new THREE.Mesh(new THREE.BoxGeometry(0.6, 0.3, 0.6), darkPlastic);
      seatBase.position.set(x, 1.6, -0.2);
      cab.add(seatBase);
      const seatBack = new THREE.Mesh(new THREE.BoxGeometry(0.6, 0.8, 0.15), darkPlastic);
      seatBack.position.set(x, 2.1, -0.45);
      seatBack.rotation.x = -0.1;
      cab.add(seatBack);
      const headRest = new THREE.Mesh(new THREE.BoxGeometry(0.4, 0.2, 0.1), darkPlastic);
      headRest.position.set(x, 2.6, -0.5);
      cab.add(headRest);
    });

    // Main Drive Shaft under chassis
    const driveshaft = new THREE.Mesh(new THREE.CylinderGeometry(0.08, 0.08, 4.0, 16), chassisMat);
    driveshaft.position.set(0, 0.5, -2.0);
    driveshaft.rotation.x = Math.PI / 2;
    cab.add(driveshaft);

    cab.position.set(0, 0, 5.5);
    truckGroup.add(cab);

    // ===== TRAILER =====
    const trailer = new THREE.Group();

    // Trailer body — dry van (white/light blue panels as in image)
    const trailerLength = 13.6;
    const trailerH = 2.75; // Total height 4.0m minus 1.25m ground clearance
    const trailerW = 2.55;

    // High-tech Cyberpunk Hex Texture for Trailer
    const texCanvas = document.createElement('canvas');
    texCanvas.width = 512; texCanvas.height = 512;
    const tCtx = texCanvas.getContext('2d');
    tCtx.fillStyle = '#0a0a0f'; // Dark base
    tCtx.fillRect(0, 0, 512, 512);
    tCtx.strokeStyle = '#00d4ff'; // Neon cyan grid
    tCtx.lineWidth = 2;
    for (let i = 0; i <= 512; i += 64) {
      tCtx.beginPath(); tCtx.moveTo(i, 0); tCtx.lineTo(i, 512); tCtx.stroke();
      tCtx.beginPath(); tCtx.moveTo(0, i); tCtx.lineTo(512, i); tCtx.stroke();
    }
    tCtx.fillStyle = '#ff0055'; // Magenta accent dots
    for (let x = 0; x <= 512; x += 64) {
      for (let y = 0; y <= 512; y += 64) {
        tCtx.beginPath(); tCtx.arc(x, y, 4, 0, Math.PI * 2); tCtx.fill();
      }
    }
    const cyberTexture = new THREE.CanvasTexture(texCanvas);
    cyberTexture.wrapS = THREE.RepeatWrapping;
    cyberTexture.wrapT = THREE.RepeatWrapping;
    cyberTexture.repeat.set(6, 2);

    const trailerPanelMat = new THREE.MeshStandardMaterial({
      color: 0x111111,
      map: cyberTexture,
      roughness: 0.3,
      metalness: 0.7
    });

    const trailerBody = new THREE.Mesh(new THREE.BoxGeometry(trailerW, trailerH, trailerLength), trailerPanelMat);
    trailerBody.position.set(0, 2.625, -trailerLength / 2 + 3.5);
    trailerBody.castShadow = true;
    trailer.add(trailerBody);

    // --- Add Stylish Name "SHARAN" on Trailer Sides ---
    const nameCanvas = document.createElement('canvas');
    nameCanvas.width = 1024;
    nameCanvas.height = 256;
    const nCtx = nameCanvas.getContext('2d');
    nCtx.clearRect(0, 0, 1024, 256);

    // Sleek Professional Red Style
    nCtx.fillStyle = '#ff1111'; // Pure sharp red
    nCtx.font = 'italic bold 150px "Times New Roman", "Georgia", serif';
    nCtx.textAlign = 'center';
    nCtx.textBaseline = 'middle';
    nCtx.shadowColor = '#ff0000';
    nCtx.shadowBlur = 30;
    nCtx.fillText('S h a r a n', 512, 128);

    const nameTex = new THREE.CanvasTexture(nameCanvas);
    const nameMat = new THREE.MeshBasicMaterial({ map: nameTex, transparent: true, side: THREE.DoubleSide });

    // Position on Right Side
    const namePlaneR = new THREE.Mesh(new THREE.PlaneGeometry(8, 2), nameMat);
    namePlaneR.position.set(1.29, 2.8, -3.3); // Perfectly centered on trailer side
    namePlaneR.rotation.y = Math.PI / 2;
    trailer.add(namePlaneR);

    // Position on Left Side
    const namePlaneL = new THREE.Mesh(new THREE.PlaneGeometry(8, 2), nameMat);
    namePlaneL.position.set(-1.29, 2.8, -3.3);
    namePlaneL.rotation.y = -Math.PI / 2;
    trailer.add(namePlaneL);

    // Trailer roof (smooth white)
    const trailerRoof = new THREE.Mesh(new THREE.BoxGeometry(trailerW + 0.02, 0.06, trailerLength + 0.02), new THREE.MeshStandardMaterial({ color: 0xffffff }));
    trailerRoof.position.set(0, 4.0, -trailerLength / 2 + 3.5);
    trailer.add(trailerRoof);

    // Aluminum frame edges
    const frameGeo = new THREE.BoxGeometry(trailerW + 0.04, trailerH, trailerLength + 0.04);
    const frameEdges = new THREE.LineSegments(
      new THREE.EdgesGeometry(frameGeo),
      new THREE.LineBasicMaterial({ color: 0xcccccc, linewidth: 2 })
    );
    frameEdges.position.set(0, 2.625, -trailerLength / 2 + 3.5);
    trailer.add(frameEdges);

    // Reflective tape (yellow stripe along bottom)
    const reflectiveTape = new THREE.Mesh(new THREE.PlaneGeometry(trailerLength, 0.05), new THREE.MeshBasicMaterial({ color: 0xffff00 }));
    reflectiveTape.position.set(1.28, 1.3, -trailerLength / 2 + 3.5);
    reflectiveTape.rotation.y = Math.PI / 2;
    trailer.add(reflectiveTape);
    const reflectiveTapeL = new THREE.Mesh(new THREE.PlaneGeometry(trailerLength, 0.05), new THREE.MeshBasicMaterial({ color: 0xffff00 }));
    reflectiveTapeL.position.set(-1.28, 1.3, -trailerLength / 2 + 3.5);
    reflectiveTapeL.rotation.y = -Math.PI / 2;
    trailer.add(reflectiveTapeL);

    // Side panel vertical separation lines (rivets/panel gaps)
    for (let i = 1; i <= 5; i++) {
      const gap = new THREE.Mesh(new THREE.BoxGeometry(2.56, trailerH, 0.02), trailerFrame);
      gap.position.set(0, 2.625, 3.5 - i * (trailerLength / 6));
      trailer.add(gap);
    }

    // Corner protectors (Aluminum angle irons on the 4 corners)
    [-1.28, 1.28].forEach(x => {
      [3.52, -trailerLength + 3.48].forEach(z => {
        const corner = new THREE.Mesh(new THREE.BoxGeometry(0.06, trailerH, 0.06), chromeMat);
        corner.position.set(x, 2.625, z);
        trailer.add(corner);
      });
    });

    // Nuts and bolts along side chassis
    for (let i = 0; i < 15; i++) {
      [-1.28, 1.28].forEach(side => {
        const rivet = new THREE.Mesh(new THREE.SphereGeometry(0.015, 8, 8), chromeMat);
        rivet.position.set(side, 1.35, 3.5 - i * 0.9);
        trailer.add(rivet);
      });
    }

    // Rear double doors with locking bars and handles
    [-0.6, 0.6].forEach(x => {
      const door = new THREE.Mesh(new THREE.BoxGeometry(1.2, 2.7, 0.08), new THREE.MeshStandardMaterial({ color: 0xeeeeee }));
      door.position.set(x, 2.625, -trailerLength + 3.48);
      trailer.add(door);

      // Rubber seals (Thick overlapping as requested)
      const seal = new THREE.Mesh(new THREE.BoxGeometry(1.25, 2.75, 0.04), darkPlastic);
      seal.position.set(x, 2.625, -trailerLength + 3.46);
      trailer.add(seal);
    });

    // Realistic Door Lock Bars (4 bars total as requested)
    [-0.9, -0.4, 0.4, 0.9].forEach(x => {
      const lockBar = new THREE.Mesh(new THREE.CylinderGeometry(0.025, 0.025, 2.6), chromeMat);
      lockBar.rotation.x = 0;
      lockBar.position.set(x, 2.625, -trailerLength + 3.53);
      trailer.add(lockBar);

      // Lock handles and center bracket
      const handleBracket = new THREE.Mesh(new THREE.BoxGeometry(0.12, 0.08, 0.03), chromeMat);
      handleBracket.position.set(x + (Math.sign(x) * 0.03), 1.8, -trailerLength + 3.52);
      trailer.add(handleBracket);
      const handle = new THREE.Mesh(new THREE.BoxGeometry(0.1, 0.03, 0.03), chromeMat);
      handle.position.set(x + (Math.sign(x) * 0.08), 1.8, -trailerLength + 3.54);
      trailer.add(handle);

      // Hinges with 4 bolts
      if (Math.abs(x) > 0.8) {
        [-1.0, 0, 1.0].forEach(y => {
          const hingeGroup = new THREE.Group();
          const hingeBase = new THREE.Mesh(new THREE.BoxGeometry(0.12, 0.15, 0.02), chromeMat);
          hingeGroup.add(hingeBase);
          const hingePin = new THREE.Mesh(new THREE.CylinderGeometry(0.02, 0.02, 0.15), chromeMat);
          hingePin.position.x = 0.06;
          hingeGroup.add(hingePin);
          // 4 bolts
          [-0.03, 0.03].forEach(bx => {
            [-0.04, 0.04].forEach(by => {
              const bolt = new THREE.Mesh(new THREE.CylinderGeometry(0.008, 0.008, 0.04), chromeMat);
              bolt.rotation.x = Math.PI / 2;
              bolt.position.set(bx - 0.02, by, 0.01);
              hingeGroup.add(bolt);
            });
          });
          hingeGroup.position.set(Math.sign(x) * 1.22, 2.625 + y, -trailerLength + 3.51);
          trailer.add(hingeGroup);
        });
      }
    });

    // Rear bumper & tail lights
    const rearBumper = new THREE.Mesh(new THREE.BoxGeometry(2.55, 0.2, 0.2), chassisMat);
    rearBumper.position.set(0, 1.1, -trailerLength + 3.4);
    trailer.add(rearBumper);

    // License Plate (European Style "ABC 1234") with black frame
    const lpFrame = new THREE.Mesh(new THREE.BoxGeometry(0.66, 0.2, 0.02), darkPlastic);
    lpFrame.position.set(0, 1.1, -trailerLength + 3.49);
    trailer.add(lpFrame);

    const lpCanvas = document.createElement('canvas');
    lpCanvas.width = 256; lpCanvas.height = 64;
    const lpCtx = lpCanvas.getContext('2d');
    lpCtx.fillStyle = '#ffffff'; lpCtx.fillRect(0, 0, 256, 64);
    lpCtx.fillStyle = '#0044cc'; lpCtx.fillRect(0, 0, 32, 64); // EU blue strip
    lpCtx.fillStyle = '#000000'; lpCtx.font = 'bold 44px "Courier New"'; lpCtx.fillText('ABC 1234', 45, 45);
    const lpTex = new THREE.CanvasTexture(lpCanvas);
    const lpMesh = new THREE.Mesh(new THREE.PlaneGeometry(0.6, 0.15), new THREE.MeshBasicMaterial({ map: lpTex }));
    lpMesh.position.set(0, 1.1, -trailerLength + 3.51);
    trailer.add(lpMesh);

    [-1.0, 1.0].forEach(side => {
      // Rear Light Cluster Housing
      const clusterHousing = new THREE.Mesh(new THREE.BoxGeometry(0.4, 0.15, 0.04), darkPlastic);
      clusterHousing.position.set(side, 1.1, -trailerLength + 3.51);
      trailer.add(clusterHousing);

      // 3 Lenses (Red Brake, Red Marker, White/Amber Reverse)
      [-0.12, 0, 0.12].forEach((lx, i) => {
        const lensMat = i === 2 ? new THREE.MeshStandardMaterial({ color: 0xffffff, emissive: 0xaaaaaa }) : tailLightMat;
        const lens = new THREE.Mesh(new THREE.CylinderGeometry(0.04, 0.04, 0.02, 16), lensMat);
        lens.rotation.x = Math.PI / 2;
        lens.position.set(side + lx, 1.1, -trailerLength + 3.53);
        trailer.add(lens);
      });

      // Red top marker lights (Pill shaped using scaled sphere for r128 compatibility)
      const topGeo = new THREE.SphereGeometry(0.03, 8, 8);
      const topMarker = new THREE.Mesh(topGeo, tailLightMat);
      topMarker.scale.x = 2.5; // Stretch into a pill shape
      topMarker.position.set(side * 1.25, 3.95, -trailerLength + 3.51);
      trailer.add(topMarker);
    });

    // Heavy Duty Landing Gear
    [-0.9, 0.9].forEach(x => {
      const leg = new THREE.Mesh(new THREE.BoxGeometry(0.15, 1.25, 0.15), chassisMat);
      leg.position.set(x, 0.625, 1.5);
      trailer.add(leg);
      const foot = new THREE.Mesh(new THREE.BoxGeometry(0.3, 0.05, 0.3), darkPlastic);
      foot.position.set(x, 0.025, 1.5);
      trailer.add(foot);
    });
    // Landing gear cross brace
    const brace = new THREE.Mesh(new THREE.BoxGeometry(1.8, 0.1, 0.05), chassisMat);
    brace.position.set(0, 0.5, 1.5);
    trailer.add(brace);

    // Side underride guard (distinct rails between landing gear and wheels)
    [-1.25, 1.25].forEach(side => {
      const guardGeo = new THREE.BoxGeometry(0.05, 0.4, 5.0);
      const guard = new THREE.Mesh(guardGeo, chassisMat);
      guard.position.set(side, 0.8, -1.5);
      trailer.add(guard);

      // Amber side markers along guard (Black housing with amber light)
      for (let i = 0; i < 4; i++) {
        const mHousing = new THREE.Mesh(new THREE.BoxGeometry(0.08, 0.04, 0.12), darkPlastic);
        mHousing.position.set(side + Math.sign(side) * 0.02, 0.8, -3.5 + i * 1.3);
        trailer.add(mHousing);
        const marker = new THREE.Mesh(new THREE.BoxGeometry(0.09, 0.02, 0.08), orangeMat);
        marker.position.set(side + Math.sign(side) * 0.02, 0.8, -3.5 + i * 1.3);
        trailer.add(marker);
      }
    });

    // Mud flaps with logo (behind rear trailer wheels)
    [-1.1, 1.1].forEach(x => {
      const flap = new THREE.Mesh(new THREE.PlaneGeometry(0.6, 0.7), darkPlastic);
      flap.position.set(x, 0.5, -trailerLength + 4.2); // Just behind last axle
      flap.rotation.y = Math.PI;
      trailer.add(flap);
    });

    // Front headboard features requested by prompt
    // 1. Smooth front headboard
    const frontHeadboard = new THREE.Mesh(new THREE.BoxGeometry(trailerW, trailerH, 0.05), new THREE.MeshStandardMaterial({ color: 0xffffff }));
    frontHeadboard.position.set(0, 2.625, 3.52);
    trailer.add(frontHeadboard);

    // 2. Air horn on top front headboard (Detailed Double Trumpet)
    const hornGroup = new THREE.Group();
    const hornBase = new THREE.Mesh(new THREE.BoxGeometry(0.1, 0.1, 0.1), chromeMat);
    hornGroup.add(hornBase);
    const trumpet1 = new THREE.Mesh(new THREE.CylinderGeometry(0.08, 0.02, 0.6), chromeMat);
    trumpet1.rotation.x = Math.PI / 2;
    trumpet1.position.set(-0.06, 0.05, 0.2);
    hornGroup.add(trumpet1);
    const trumpet2 = new THREE.Mesh(new THREE.CylinderGeometry(0.08, 0.02, 0.5), chromeMat);
    trumpet2.rotation.x = Math.PI / 2;
    trumpet2.position.set(0.06, 0.05, 0.15);
    hornGroup.add(trumpet2);
    hornGroup.position.set(0, 4.05, 3.4);
    trailer.add(hornGroup);

    // 3. Side mirrors on front headboard (Dual mirrors)
    [-1.35, 1.35].forEach(side => {
      const mirrorGroup = new THREE.Group();
      const mainMirror = new THREE.Mesh(new THREE.BoxGeometry(0.1, 0.35, 0.15), darkPlastic);
      mirrorGroup.add(mainMirror);
      const blindMirror = new THREE.Mesh(new THREE.BoxGeometry(0.1, 0.15, 0.15), darkPlastic);
      blindMirror.position.set(0, -0.3, 0);
      mirrorGroup.add(blindMirror);
      const tArm = new THREE.Mesh(new THREE.CylinderGeometry(0.02, 0.02, 0.2), darkPlastic);
      tArm.rotation.z = Math.PI / 2;
      tArm.position.set(Math.sign(side) * 0.1, 0, 0);
      mirrorGroup.add(tArm);
      mirrorGroup.position.set(side, 2.5, 3.4);
      trailer.add(mirrorGroup);
    });

    trailer.position.set(0, 0, 1.0);
    truckGroup.add(trailer);

    // Cyberpunk Neon Underglow
    const underglowColor = 0x00d4ff; // Neon cyan
    const underglowCab = new THREE.PointLight(underglowColor, 8, 10);
    underglowCab.position.set(0, 0.2, 5.5); // Under cab
    truckGroup.add(underglowCab);

    const underglowTrailer = new THREE.PointLight(underglowColor, 15, 20);
    underglowTrailer.position.set(0, 0.5, -3.0); // Under trailer
    truckGroup.add(underglowTrailer);

    // ===== ANIMATION STATE =====
    window.activeWheels = [];
    window.truckState = { speed: 0.04, steer: 0, shake: 0, activeAttack: null, isEngineOn: true };

    // ===== WHEELS =====
    function createWheel(x, y, z, isDual) {
      const wheelGroup = new THREE.Group();

      // Bigger, beefier tires (Total radius: 0.65m)
      const tireGeo = new THREE.TorusGeometry(0.45, 0.2, 24, 64);
      const treadGeo = new THREE.TorusGeometry(0.64, 0.015, 8, 64);
      const rimGeo = new THREE.CylinderGeometry(0.45, 0.45, 0.35, 48);
      const innerRimGeo = new THREE.CylinderGeometry(0.35, 0.45, 0.2, 48);
      const hubGeo = new THREE.CylinderGeometry(0.16, 0.16, 0.4, 24);

      function buildSingleTire(offset, isDeepDish) {
        const tGroup = new THREE.Group();

        const tire = new THREE.Mesh(tireGeo, tireMat);
        tire.castShadow = true;
        tGroup.add(tire);

        // Add 4 tread grooves (dark inset rings around the tire)
        for (let i = 0; i < 4; i++) {
          const groove = new THREE.Mesh(treadGeo, darkPlastic);
          groove.position.z = -0.1 + (i * 0.066);
          tGroup.add(groove);
        }

        const rim = new THREE.Mesh(rimGeo, rimMat);
        rim.rotation.x = Math.PI / 2;
        tGroup.add(rim);

        if (isDeepDish) {
          const innerRim = new THREE.Mesh(innerRimGeo, rimMat);
          innerRim.rotation.x = Math.PI / 2;
          innerRim.position.z = Math.sign(x) * 0.12; // push in
          tGroup.add(innerRim);
        }

        // Add 10 glowing heavy-duty lug nuts
        for (let i = 0; i < 10; i++) {
          const angle = (i / 10) * Math.PI * 2;
          const nut = new THREE.Mesh(new THREE.CylinderGeometry(0.03, 0.03, 0.4, 8), nutMat);
          nut.rotation.x = Math.PI / 2;
          nut.position.set(Math.cos(angle) * 0.25, Math.sin(angle) * 0.25, 0);
          tGroup.add(nut);
        }

        // Add 6 sleek professional alloy spokes
        for (let i = 0; i < 6; i++) {
          const angle = (i / 6) * Math.PI * 2;
          const spoke = new THREE.Mesh(new THREE.BoxGeometry(0.12, 0.45, 0.08), rimMat);
          spoke.position.set(Math.cos(angle) * 0.22, Math.sin(angle) * 0.22, 0.05);
          spoke.rotation.z = angle;
          tGroup.add(spoke);
        }

        // Add 10 decorative rim vents/holes (dark inset cylinders to fake holes)
        for (let i = 0; i < 10; i++) {
          const angle = ((i + 0.5) / 10) * Math.PI * 2;
          const vent = new THREE.Mesh(new THREE.CylinderGeometry(0.05, 0.05, 0.33, 16), darkPlastic);
          vent.rotation.x = Math.PI / 2;
          vent.position.set(Math.cos(angle) * 0.35, Math.sin(angle) * 0.35, 0);
          tGroup.add(vent);
        }

        tGroup.position.x = offset;
        tGroup.rotation.y = Math.PI / 2;
        return tGroup;
      }

      // European Volvo axle width configuration
      if (isDual) {
        wheelGroup.add(buildSingleTire(-0.22, true));
        wheelGroup.add(buildSingleTire(0.22, false));

        const hub = new THREE.Mesh(hubGeo, chromeMat);
        hub.rotation.z = Math.PI / 2;
        wheelGroup.add(hub);
      } else {
        wheelGroup.add(buildSingleTire(0, false));

        const hub = new THREE.Mesh(hubGeo, chromeMat);
        hub.rotation.z = Math.PI / 2;
        // Extend front hub out slightly like a real steering axle
        hub.position.x = Math.sign(x) * 0.05;
        wheelGroup.add(hub);
      }

      wheelGroup.position.set(x, y, z);
      window.activeWheels.push(wheelGroup);
      return wheelGroup;
    }

    // Cab front steering axle (single tires, wider stance)
    [-1.45, 1.45].forEach(side => {
      truckGroup.add(createWheel(side, 0.65, 6.2, false));
    });

    // Cab rear axle (dual tires, wider stance)
    [-1.3, 1.3].forEach(side => {
      truckGroup.add(createWheel(side, 0.65, 4.2, true));
    });

    // Trailer axles (wider stance)
    for (let axle = 0; axle < 3; axle++) {
      const zPos = -5.5 - axle * 1.3;
      [-1.3, 1.3].forEach(side => {
        truckGroup.add(createWheel(side, 0.65, zPos, true));

        // Realistic leaf spring suspension
        const springGroup = new THREE.Group();
        for (let i = 0; i < 4; i++) {
          const leaf = new THREE.Mesh(new THREE.BoxGeometry(0.1, 0.02, 1.0 - (i * 0.2)), darkPlastic);
          leaf.position.y = 0.65 + (i * 0.02);
          springGroup.add(leaf);
        }
        // U-bolt connection
        const uBolt = new THREE.Mesh(new THREE.BoxGeometry(0.12, 0.2, 0.1), chromeMat);
        uBolt.position.y = 0.65;
        springGroup.add(uBolt);
        springGroup.position.set(side * 0.85, 0, zPos);
        truckGroup.add(springGroup);
      });
    }

    // Wheels: 6 + 1 Spare (Mounted under chassis)
    const spareGroup = new THREE.Group();
    // Match the new 0.65m radius size
    const spareTire = new THREE.Mesh(new THREE.TorusGeometry(0.45, 0.2, 24, 64), tireMat);
    const spareRim = new THREE.Mesh(new THREE.CylinderGeometry(0.45, 0.45, 0.35, 48), rimMat);
    spareRim.rotation.x = Math.PI / 2;
    spareGroup.add(spareTire);
    spareGroup.add(spareRim);
    spareGroup.position.set(0, 0.6, -3.0);
    spareGroup.rotation.z = Math.PI / 2; // Flat under frame
    truckGroup.add(spareGroup);

    // Fifth wheel / coupling plate
    const fifthWheel = new THREE.Mesh(new THREE.CylinderGeometry(0.5, 0.5, 0.15, 16), chassisMat);
    fifthWheel.position.set(0, 1.15, 4.0);
    truckGroup.add(fifthWheel);

    // === Position entire truck ===
    truckGroup.position.set(0, 0, 0);
    scene.add(truckGroup);

    // Count vertices
    let totalVerts = 0;
    truckGroup.traverse(c => { if (c.isMesh && c.geometry?.attributes?.position) totalVerts += c.geometry.attributes.position.count; });
    if (infoEl) infoEl.textContent = `Vertices: ${totalVerts.toLocaleString()} | Procedural Truck Model | Drag to rotate`;

    // === Crash Particle System ===
    const sparkGeo = new THREE.BufferGeometry();
    const sparkCount = 300; // Heavy debris/sparks
    const sparkPositions = new Float32Array(sparkCount * 3);
    const sparkVelocities = [];
    for (let i = 0; i < sparkCount; i++) {
      sparkPositions[i * 3] = 0;
      sparkPositions[i * 3 + 1] = -100; // Hidden initially
      sparkPositions[i * 3 + 2] = 0;
      sparkVelocities.push(new THREE.Vector3());
    }
    sparkGeo.setAttribute('position', new THREE.BufferAttribute(sparkPositions, 3));
    const sparkMat = new THREE.PointsMaterial({
      color: 0xffaa00,
      size: 0.12,
      transparent: true,
      opacity: 0.8,
      blending: THREE.AdditiveBlending
    });
    const sparks = new THREE.Points(sparkGeo, sparkMat);
    scene.add(sparks);
    let hasCrashed = false;

    function triggerCrashSparks() {
      if (hasCrashed) return;
      hasCrashed = true;
      const posAttr = sparks.geometry.attributes.position;
      for (let i = 0; i < sparkCount; i++) {
        // Spawn sparks scattered along the side of the truck where it slams into the ground
        const x = truckGroup.position.x - 1.5 + (Math.random() * 0.5); // Truck fell to its left/right side
        const y = -0.5; // Ground level impact
        const z = truckGroup.position.z + (Math.random() * 14 - 4); // Spread along length of truck and trailer
        posAttr.setXYZ(i, x, y, z);

        // Violent explosive outward velocity
        sparkVelocities[i].set(
          (Math.random() - 0.5) * 0.4 - 0.2, // Shoot outward away from truck
          (Math.random() * 0.6) + 0.1, // Shoot upward
          (Math.random() - 0.5) * 0.4
        );
      }
      posAttr.needsUpdate = true;
    }

    // === SMOOTH FADE-IN SYSTEM ===
    let introRunning = true;
    truckGroup.visible = true;
    grid.visible = true;
    roadGroup.visible = true;

    // Fade-in overlay for Three.js scene
    const overlayGeo = new THREE.PlaneGeometry(2, 2);
    const overlayMat = new THREE.MeshBasicMaterial({ color: 0x000000, transparent: true, opacity: 1 });
    const overlay = new THREE.Mesh(overlayGeo, overlayMat);
    overlay.position.z = -0.1; // Right in front of camera
    camera.add(overlay);
    scene.add(camera);

    const introStartTime = Date.now();

    function updateSceneFade() {
      const elapsed = (Date.now() - introStartTime) / 1000;

      // Smoothly fade out the black overlay
      overlayMat.opacity = Math.max(1 - elapsed * 0.8, 0);
      if (overlayMat.opacity <= 0) {
        overlay.visible = false;
        introRunning = false;
      }
    }

    // === Animation Loop ===
    function animate() {
      requestAnimationFrame(animate);

      if (introRunning) {
        updateSceneFade();
      }

      // --- TRUCK MOVEMENT LOGIC ---
      if (window.truckState) {
        if (window.truckState.activeAttack === 'spoofing') {
          // Spoofing: Erratic speeding and violent shaking (loss of engine/suspension control)
          window.truckState.speed = Math.min(window.truckState.speed + 0.005, 1.2);
          window.truckState.shake = (Math.random() - 0.5) * 0.15;
          window.truckState.steer = Math.sin(Date.now() / 150) * 0.4;
        } else if (window.truckState.activeAttack === 'dos') {
          // DoS: "Snake" left and right aggressively (loss of steering control)
          window.truckState.speed = 0.15; // Maintain speed
          window.truckState.shake = 0;
          // Extremely wide, rhythmic snake pattern
          window.truckState.steer = Math.sin(Date.now() / 200) * 2.5;
        } else if (window.truckState.activeAttack === 'flooding') {
          // Flooding: System crash, truck completely tips over and falls
          window.truckState.speed = Math.max(window.truckState.speed - 0.01, 0); // Grind to a halt
          window.truckState.shake = 0;
          // Roll over drastically on its side until it hits the ground
          truckGroup.rotation.z = Math.max(truckGroup.rotation.z - 0.05, -Math.PI / 2);
          truckGroup.position.y = Math.max(truckGroup.position.y - 0.02, -0.6); // Hit the ground and stop sinking

          // Trigger particle explosion when it hits the floor
          if (truckGroup.rotation.z <= -Math.PI / 2 + 0.05) {
            triggerCrashSparks();
          }
        } else if (window.truckState.activeAttack === 'replay') {
          // Replay: Sudden, jerky braking and reversing (replaying old stop commands)
          if (Date.now() % 1000 < 500) {
            window.truckState.speed = -0.1; // Reverse gear
            window.truckState.shake = 0.05; // shudder
          } else {
            window.truckState.speed = 0.4; // Lurch forward
            window.truckState.shake = 0;
          }
          window.truckState.steer = 0;
        } else if (window.truckState.activeAttack === 'fuzzing') {
          // Fuzzing: Extremely high-frequency jitter/vibration in all directions + rapid color/emissive lighting flickering to signify sensor & bus madness
          window.truckState.speed = 0.08;
          window.truckState.shake = (Math.random() - 0.5) * 0.25; // High frequency shaking
          window.truckState.steer = (Math.random() - 0.5) * 0.8; // Random steering jitter
        } else {
          // Normal behavior (Cruising or Stopped)
          let targetSpeed = window.truckState.isEngineOn ? 0.04 : 0; // Slower, more realistic grid movement
          // Smoothly accelerate or brake to target speed
          window.truckState.speed += (targetSpeed - window.truckState.speed) * 0.05;

          window.truckState.shake = 0;
          window.truckState.steer *= 0.9; // Smoothly return to center

          // Smoothly right the truck if it tipped over
          truckGroup.rotation.z *= 0.9;
          truckGroup.position.y *= 0.9;

          // Reset crash state and hide sparks
          if (hasCrashed) {
            hasCrashed = false;
            const posAttr = sparks.geometry.attributes.position;
            for (let i = 0; i < sparkCount; i++) posAttr.setXYZ(i, 0, -100, 0);
            posAttr.needsUpdate = true;
          }
        }

        // Apply physical shake and steer to truck group (unless falling over)
        if (window.truckState.activeAttack !== 'flooding') {
          truckGroup.position.x = window.truckState.steer;
          truckGroup.position.y = window.truckState.shake;
          truckGroup.rotation.z = window.truckState.shake * 0.2;
          truckGroup.rotation.y = -window.truckState.steer * 0.05;
        }

        // Move the environment (Grid) backwards to simulate forward movement
        grid.position.z -= window.truckState.speed;
        if (grid.position.z > 1) grid.position.z -= 1;
        if (grid.position.z < 0) grid.position.z += 1; // Handle reverse

        // Move the road dashed lines
        if (window.roadDashGroup) {
          window.roadDashGroup.position.z -= window.truckState.speed;
          if (window.roadDashGroup.position.z < -window.roadDashTotal) {
            window.roadDashGroup.position.z += window.roadDashTotal;
          } else if (window.roadDashGroup.position.z > window.roadDashTotal) {
            window.roadDashGroup.position.z -= window.roadDashTotal; // Handle reverse
          }
        }

        // Spin wheels mathematically based on speed and radius (0.65m)
        window.activeWheels.forEach(w => {
          w.rotation.x += window.truckState.speed / 0.65;
        });
      }

      // === Update Crash Physics Particles ===
      if (hasCrashed) {
        const posAttr = sparks.geometry.attributes.position;
        for (let i = 0; i < sparkCount; i++) {
          const y = posAttr.getY(i);
          if (y > -10) {
            const x = posAttr.getX(i);
            const z = posAttr.getZ(i);

            // Apply physics gravity
            sparkVelocities[i].y -= 0.025;

            posAttr.setXYZ(i, x + sparkVelocities[i].x, y + sparkVelocities[i].y, z + sparkVelocities[i].z);

            // Ground collision bounce
            if (y + sparkVelocities[i].y < -0.5) {
              sparkVelocities[i].y *= -0.5; // Bounce energy loss
              sparkVelocities[i].x *= 0.8; // Ground friction
              sparkVelocities[i].z *= 0.8;
            }
          }
        }
        posAttr.needsUpdate = true;
        // Flicker effect for realism
        sparks.material.opacity = 0.4 + Math.random() * 0.6;
      }

      controls.update();
      renderer.render(scene, camera);
    }
    animate();

    // === Resize ===
    window.addEventListener('resize', () => {
      if (!container.clientWidth) return;
      camera.aspect = container.clientWidth / container.clientHeight;
      camera.updateProjectionMatrix();
      renderer.setSize(container.clientWidth, container.clientHeight);
    });
  }

  // ── Threat Sweep Radar Visualization ──
  let radarCanvas, radarCtx, radarAngle = 0;
  function initRadar() {
    radarCanvas = $('#threatRadar');
    if (radarCanvas) {
      radarCtx = radarCanvas.getContext('2d');
    }
  }

  function drawRadar(pred) {
    if (!radarCtx || !radarCanvas) return;
    const ctx = radarCtx;
    const w = radarCanvas.width;
    const h = radarCanvas.height;
    const cx = w / 2;
    const cy = h / 2;
    const r = Math.min(w, h) / 2 - 5;

    ctx.clearRect(0, 0, w, h);

    // Draw grid rings
    ctx.strokeStyle = 'rgba(0, 212, 255, 0.1)';
    ctx.lineWidth = 1;
    for (let i = 1; i <= 3; i++) {
      ctx.beginPath();
      ctx.arc(cx, cy, (r / 3) * i, 0, Math.PI * 2);
      ctx.stroke();
    }

    // Draw crosshair axes
    ctx.beginPath();
    ctx.moveTo(cx - r, cy); ctx.lineTo(cx + r, cy);
    ctx.moveTo(cx, cy - r); ctx.lineTo(cx, cy + r);
    ctx.stroke();

    // Rotate sweep beam
    radarAngle += 0.05;
    if (radarAngle > Math.PI * 2) radarAngle = 0;

    // Draw sweep gradient beam
    ctx.save();
    ctx.translate(cx, cy);
    ctx.rotate(radarAngle);
    const sweepGrad = ctx.createRadialGradient(0, 0, 0, 0, 0, r);
    sweepGrad.addColorStop(0, 'rgba(0, 212, 255, 0.4)');
    sweepGrad.addColorStop(1, 'rgba(0, 212, 255, 0)');
    ctx.fillStyle = sweepGrad;
    ctx.beginPath();
    ctx.moveTo(0, 0);
    ctx.arc(0, 0, r, -0.4, 0);
    ctx.lineTo(0, 0);
    ctx.fill();
    ctx.restore();

    // Plot blip if threat is detected
    const isThreat = pred.rf.className !== 'normal' || pred.ab.className !== 'normal' || (pred.tf && pred.tf.className !== 'normal');
    if (isThreat) {
      const blipRadius = 5 + Math.sin(Date.now() / 100) * 2;
      ctx.fillStyle = 'rgba(239, 68, 68, 0.8)';
      ctx.beginPath();
      ctx.arc(cx + Math.cos(radarAngle - 0.4) * (r * 0.6), cy + Math.sin(radarAngle - 0.4) * (r * 0.6), blipRadius, 0, Math.PI * 2);
      ctx.fill();
      
      ctx.strokeStyle = 'rgba(239, 68, 68, 0.3)';
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(cx + Math.cos(radarAngle - 0.4) * (r * 0.6), cy + Math.sin(radarAngle - 0.4) * (r * 0.6), blipRadius * 2, 0, Math.PI * 2);
      ctx.stroke();
    }
  }

  // ── Neural Network Visualization ──
  let nnCanvas, nnCtx;
  function initNeuralNet() {
    nnCanvas = $('#neuralNetwork');
    if (nnCanvas) {
      nnCtx = nnCanvas.getContext('2d');
    }
  }

  function drawNeuralNet(pred) {
    if (!nnCtx || !nnCanvas) return;
    const ctx = nnCtx;
    const w = nnCanvas.width;
    const h = nnCanvas.height;

    ctx.clearRect(0, 0, w, h);

    // Structure dimensions: 3 Layers (5 inputs, 4 hidden nodes, 5 output classes)
    const layerSizes = [5, 4, 5];
    const columnSpacing = w / (layerSizes.length + 1);
    
    // Node positions
    const nodes = [];
    for (let l = 0; l < layerSizes.length; l++) {
      const layerNodes = [];
      const numNodes = layerSizes[l];
      const rowSpacing = h / (numNodes + 1);
      const x = columnSpacing * (l + 1);
      for (let n = 0; n < numNodes; n++) {
        layerNodes.push({ x: x, y: rowSpacing * (n + 1) });
      }
      nodes.push(layerNodes);
    }

    // Draw active connections with pulses/animation
    ctx.lineWidth = 1;
    const timeFactor = (Date.now() / 200) % 100;
    
    for (let l = 0; l < nodes.length - 1; l++) {
      const currentLayer = nodes[l];
      const nextLayer = nodes[l + 1];
      for (let i = 0; i < currentLayer.length; i++) {
        for (let j = 0; j < nextLayer.length; j++) {
          const from = currentLayer[i];
          const to = nextLayer[j];
          
          // Color based on active predictions
          const isThreat = pred.rf.className !== 'normal' || pred.ab.className !== 'normal';
          ctx.strokeStyle = isThreat ? 'rgba(239, 68, 68, 0.15)' : 'rgba(0, 212, 255, 0.15)';
          
          ctx.beginPath();
          ctx.moveTo(from.x, from.y);
          ctx.lineTo(to.x, to.y);
          ctx.stroke();

          // Flow signal pulse
          ctx.fillStyle = isThreat ? 'rgba(239, 68, 68, 0.4)' : 'rgba(0, 212, 255, 0.4)';
          const pulseX = from.x + (to.x - from.x) * (timeFactor / 100);
          const pulseY = from.y + (to.y - from.y) * (timeFactor / 100);
          ctx.beginPath();
          ctx.arc(pulseX, pulseY, 2, 0, Math.PI * 2);
          ctx.fill();
        }
      }
    }

    // Draw nodes
    for (let l = 0; l < nodes.length; l++) {
      const layer = nodes[l];
      for (let n = 0; n < layer.length; n++) {
        const node = layer[n];
        ctx.fillStyle = '#080d1a';
        ctx.beginPath();
        ctx.arc(node.x, node.y, 6, 0, Math.PI * 2);
        ctx.fill();

        ctx.strokeStyle = l === 0 ? 'var(--accent-cyan)' : l === 1 ? 'var(--accent-purple)' : 'var(--accent-amber)';
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.arc(node.x, node.y, 6, 0, Math.PI * 2);
        ctx.stroke();
      }
    }
  }

  // ── Background Canvas ──
  function initBgCanvas() {
    const c = $('#bgCanvas');
    if (!c) return;
    const ctx = c.getContext('2d');
    const dpr = window.devicePixelRatio || 1;
    function resize() { c.width = innerWidth * dpr; c.height = innerHeight * dpr; }
    resize(); window.addEventListener('resize', resize);
    const nodes = Array.from({ length: 20 }, () => ({
      x: Math.random() * c.width, y: Math.random() * c.height,
      vx: (Math.random() - 0.5) * 0.4, vy: (Math.random() - 0.5) * 0.4,
      r: 4 + Math.random() * 14
    }));
    function frame() {
      ctx.clearRect(0, 0, c.width, c.height);
      ctx.globalCompositeOperation = 'lighter';
      for (const n of nodes) {
        n.x += n.vx; n.y += n.vy;
        if (n.x < 0 || n.x > c.width) n.vx *= -1;
        if (n.y < 0 || n.y > c.height) n.vy *= -1;
        const g = ctx.createRadialGradient(n.x, n.y, 0, n.x, n.y, n.r * 2);
        g.addColorStop(0, 'rgba(0,212,255,0.04)'); g.addColorStop(1, 'rgba(0,212,255,0)');
        ctx.fillStyle = g; ctx.beginPath(); ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2); ctx.fill();
      }
      requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }

  // ── Alert / Toast Notification System ──
  let alertQueue = [];
  let alertThrottle = 0;
  const ALERT_COOLDOWN = 800; // ms between alerts to avoid spam

  function showAlert({ type, title, body, detail, threat }) {
  if (state.suppressAlerts) return;
    const now = Date.now();
    // Throttle alerts to avoid flooding the screen
    if (now - alertThrottle < ALERT_COOLDOWN) {
      return;
    }
    alertThrottle = now;

    const container = document.getElementById('alertContainer');
    if (!container) return;

    // Screen flash for high threats
    if (threat >= 50) {
      const flash = document.getElementById('screenFlash');
      if (flash) {
        flash.style.opacity = '1';
        setTimeout(() => { flash.style.opacity = '0'; }, 200);
      }
    }

    // Determine colors
    const isAttack = type === 'attack';
    const borderColor = isAttack ? '#ef4444' : '#f59e0b';
    const bgColor = isAttack ? 'rgba(239,68,68,0.06)' : 'rgba(245,158,11,0.06)';
    const iconBg = isAttack ? 'rgba(239,68,68,0.15)' : 'rgba(245,158,11,0.15)';
    const threatColor = threat < 33 ? '#10b981' : threat < 66 ? '#f59e0b' : '#ef4444';

    const alert = document.createElement('div');
    alert.style.cssText = `
      pointer-events:auto;background:rgba(8,13,26,0.95);backdrop-filter:blur(16px);
      border:1px solid ${borderColor};border-left:4px solid ${borderColor};
      border-radius:12px;padding:14px 16px;min-width:360px;
      box-shadow:0 8px 32px rgba(0,0,0,0.5),0 0 20px ${bgColor};
      animation:slideInRight 0.3s ease;display:flex;align-items:flex-start;gap:12px;
    `;

    alert.innerHTML = `
      <div style="width:36px;height:36px;border-radius:8px;background:${iconBg};display:flex;align-items:center;justify-content:center;flex-shrink:0;margin-top:2px">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="${borderColor}" stroke-width="2" stroke-linecap="round">
          ${isAttack
        ? '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>'
        : '<path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>'
      }
        </svg>
      </div>
      <div style="flex:1;min-width:0">
        <div style="font-size:13px;font-weight:700;color:${borderColor};margin-bottom:3px">${title}</div>
        <div style="font-size:12px;color:#e8ecf4;font-family:'JetBrains Mono',monospace">${body}</div>
        <div style="font-size:11px;color:#7b8ca8;margin-top:3px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${detail}</div>
      </div>
      <div style="text-align:center;flex-shrink:0">
        <div style="font-size:18px;font-weight:800;font-family:'JetBrains Mono',monospace;color:${threatColor}">${threat}%</div>
        <div style="font-size:9px;color:#4b5c78;text-transform:uppercase;letter-spacing:0.5px">THREAT</div>
      </div>
      <button onclick="this.parentElement.remove()" style="position:absolute;top:8px;right:8px;width:20px;height:20px;background:none;border:none;color:#4b5c78;font-size:14px;cursor:pointer;pointer-events:auto">✕</button>
    `;
    alert.style.position = 'relative';

    container.appendChild(alert);

    // Auto-remove after 5 seconds
    setTimeout(() => {
      if (alert.parentElement) {
        alert.style.animation = 'slideOutRight 0.3s ease forwards';
        setTimeout(() => { if (alert.parentElement) alert.remove(); }, 300);
      }
    }, 5000);

    // Max 4 alerts visible
    while (container.children.length > 4) {
      container.removeChild(container.firstChild);
    }
  }

  // ── Init ──
  document.addEventListener('DOMContentLoaded', () => {
    initLogin();
    initNav();
    initSimControls();
    initBgCanvas();

    // Add alert animation keyframes
    const style = document.createElement('style');
    style.textContent = `
      @keyframes slideInRight {
        from { transform: translateX(100%); opacity: 0; }
        to { transform: translateX(0); opacity: 1; }
      }
      @keyframes slideOutRight {
        from { transform: translateX(0); opacity: 1; }
        to { transform: translateX(100%); opacity: 0; }
      }
    `;
    document.head.appendChild(style);
  });

  // ================================================================
  //  NEW PANELS — CAN ID Heatmap · ECU Topology · Anomaly Timeline
  //               Zero-Day Risk Score
  // ================================================================

  // ── State for new panels ──
  const heatmapState = new Array(256).fill(0);           // per CAN-ID heat
  const anomalyTimeline = new Array(60).fill(0);         // rolling 60-point
  let ecuTopologyRaf = null;

  // ECU node definitions
  const ECU_NODES = [
    { id: 'BCM',   label: 'BCM',    desc: 'Body Control',    x: 0.5,  y: 0.12 },
    { id: 'ENG',   label: 'ENGINE', desc: 'Engine Control',  x: 0.15, y: 0.4  },
    { id: 'ABS',   label: 'ABS',    desc: 'Anti-lock Brake', x: 0.85, y: 0.4  },
    { id: 'AIRBAG',label: 'AIRBAG', desc: 'Safety System',   x: 0.5,  y: 0.55 },
    { id: 'STEER', label: 'STEER',  desc: 'Power Steering',  x: 0.15, y: 0.8  },
    { id: 'TCU',   label: 'TCU',    desc: 'Transmission',    x: 0.85, y: 0.8  },
  ];
  const ECU_EDGES = [
    ['BCM','ENG'],['BCM','ABS'],['BCM','AIRBAG'],
    ['ENG','AIRBAG'],['ABS','AIRBAG'],
    ['AIRBAG','STEER'],['AIRBAG','TCU'],
    ['STEER','TCU'],
  ];
  const ecuStatus = {};  // id → 'ok' | 'warn' | 'attack'
  ECU_NODES.forEach(n => { ecuStatus[n.id] = 'ok'; });

  // ── Build heatmap cells ──
  function initHeatmap() {
    const grid = document.getElementById('canHeatmap');
    if (!grid) return;
    grid.innerHTML = '';
    for (let i = 0; i < 256; i++) {
      const cell = document.createElement('div');
      cell.id = `hm-${i}`;
      cell.title = `CAN ID 0x${i.toString(16).toUpperCase().padStart(2,'0')}`;
      cell.style.cssText = `
        height:14px;border-radius:2px;
        background:rgba(0,212,255,0.06);
        border:1px solid rgba(0,212,255,0.08);
        transition:background 0.4s ease,transform 0.2s ease;
        cursor:default;
      `;
      grid.appendChild(cell);
    }
  }

  function updateHeatmap(canId, isAttack, isAnomaly) {
    const idx = canId & 0xFF;
    if (isAttack) heatmapState[idx] = Math.min(heatmapState[idx] + 0.9, 1);
    else if (isAnomaly) heatmapState[idx] = Math.min(heatmapState[idx] + 0.4, 1);
    else heatmapState[idx] = Math.max(heatmapState[idx] - 0.02, 0);

    const cell = document.getElementById(`hm-${idx}`);
    if (!cell) return;
    const v = heatmapState[idx];
    if (v < 0.15) {
      cell.style.background = 'rgba(0,212,255,0.06)';
    } else if (v < 0.5) {
      const a = 0.15 + v * 0.7;
      cell.style.background = `rgba(245,158,11,${a})`;
    } else {
      const a = 0.5 + v * 0.5;
      cell.style.background = `rgba(239,68,68,${a})`;
    }
    if (v > 0.5) cell.style.transform = 'scale(1.15)';
    else cell.style.transform = 'scale(1)';
  }

  // Decay heatmap every second
  function decayHeatmap() {
    for (let i = 0; i < 256; i++) {
      if (heatmapState[i] > 0) {
        heatmapState[i] = Math.max(0, heatmapState[i] - 0.03);
        const cell = document.getElementById(`hm-${i}`);
        if (cell) {
          const v = heatmapState[i];
          if (v < 0.05) cell.style.background = 'rgba(0,212,255,0.06)';
        }
      }
    }
  }

  // ── ECU Topology canvas ──
  function drawEcuTopology() {
    const canvas = document.getElementById('ecuTopologyCanvas');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const W = canvas.clientWidth || canvas.width;
    const H = canvas.clientHeight || canvas.height;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = W * dpr;
    canvas.height = H * dpr;
    ctx.scale(dpr, dpr);

    ctx.clearRect(0, 0, W, H);

    // Draw edges
    ECU_EDGES.forEach(([a, b]) => {
      const na = ECU_NODES.find(n => n.id === a);
      const nb = ECU_NODES.find(n => n.id === b);
      if (!na || !nb) return;
      const ax = na.x * W, ay = na.y * H;
      const bx = nb.x * W, by = nb.y * H;
      const statusA = ecuStatus[a], statusB = ecuStatus[b];
      let edgeColor = 'rgba(0,212,255,0.15)';
      if (statusA === 'attack' || statusB === 'attack') edgeColor = 'rgba(239,68,68,0.5)';
      else if (statusA === 'warn' || statusB === 'warn') edgeColor = 'rgba(245,158,11,0.4)';
      ctx.beginPath();
      ctx.moveTo(ax, ay);
      ctx.lineTo(bx, by);
      ctx.strokeStyle = edgeColor;
      ctx.lineWidth = 1.5;
      ctx.stroke();
    });

    // Draw nodes
    ECU_NODES.forEach(node => {
      const x = node.x * W, y = node.y * H;
      const status = ecuStatus[node.id];
      const colors = {
        ok:     { fill: 'rgba(16,185,129,0.2)', stroke: '#10b981', text: '#10b981' },
        warn:   { fill: 'rgba(245,158,11,0.2)', stroke: '#f59e0b', text: '#f59e0b' },
        attack: { fill: 'rgba(239,68,68,0.25)', stroke: '#ef4444', text: '#ef4444' },
      };
      const c = colors[status] || colors.ok;

      // Glow
      const grd = ctx.createRadialGradient(x, y, 0, x, y, 24);
      grd.addColorStop(0, c.fill);
      grd.addColorStop(1, 'transparent');
      ctx.fillStyle = grd;
      ctx.beginPath(); ctx.arc(x, y, 24, 0, Math.PI * 2); ctx.fill();

      // Circle
      ctx.beginPath(); ctx.arc(x, y, 16, 0, Math.PI * 2);
      ctx.fillStyle = c.fill;
      ctx.fill();
      ctx.strokeStyle = c.stroke;
      ctx.lineWidth = 1.5;
      ctx.stroke();

      // Label
      ctx.fillStyle = c.text;
      ctx.font = `bold 9px JetBrains Mono, monospace`;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(node.label, x, y);

      // Status dot
      const dotColor = status === 'attack' ? '#ef4444' : status === 'warn' ? '#f59e0b' : '#10b981';
      ctx.beginPath(); ctx.arc(x + 12, y - 12, 4, 0, Math.PI * 2);
      ctx.fillStyle = dotColor; ctx.fill();
    });

    ecuTopologyRaf = requestAnimationFrame(drawEcuTopology);
  }

  function stopEcuTopology() {
    if (ecuTopologyRaf) { cancelAnimationFrame(ecuTopologyRaf); ecuTopologyRaf = null; }
  }

  // ── Anomaly Timeline Canvas ──
  function drawAnomalyTimeline() {
    const canvas = document.getElementById('anomalyTimelineCanvas');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const W = canvas.clientWidth || 600;
    const H = 120;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = W * dpr;
    canvas.height = H * dpr;
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, W, H);

    const data = anomalyTimeline;
    const maxV = Math.max(1, ...data);
    const stepX = W / (data.length - 1);

    // Gradient fill
    const grad = ctx.createLinearGradient(0, 0, 0, H);
    grad.addColorStop(0, 'rgba(0,212,255,0.3)');
    grad.addColorStop(1, 'rgba(0,212,255,0)');

    ctx.beginPath();
    ctx.moveTo(0, H);
    data.forEach((v, i) => {
      const x = i * stepX;
      const y = H - (v / maxV) * (H - 10) - 4;
      if (i === 0) ctx.lineTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.lineTo(W, H);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();

    // Line
    ctx.beginPath();
    data.forEach((v, i) => {
      const x = i * stepX;
      const y = H - (v / maxV) * (H - 10) - 4;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = '#00d4ff';
    ctx.lineWidth = 2;
    ctx.stroke();

    // Spike dots for high values
    data.forEach((v, i) => {
      if (v > maxV * 0.6) {
        const x = i * stepX;
        const y = H - (v / maxV) * (H - 10) - 4;
        ctx.beginPath(); ctx.arc(x, y, 3, 0, Math.PI * 2);
        ctx.fillStyle = v > maxV * 0.85 ? '#ef4444' : '#f59e0b';
        ctx.fill();
      }
    });

    // Grid lines
    ctx.strokeStyle = 'rgba(255,255,255,0.04)';
    ctx.lineWidth = 1;
    [0.25, 0.5, 0.75].forEach(pct => {
      const y = H * pct;
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke();
    });
  }

  // ── Zero-Day Risk Gauge ──
  function updateRiskGauge(threatLevel, features) {
    const arc = document.getElementById('riskArc');
    const needle = document.getElementById('riskNeedle');
    const score = document.getElementById('riskScore');
    const riskFreqEl = document.getElementById('riskFreq');
    const riskEntropyEl = document.getElementById('riskEntropy');
    const riskPatternEl = document.getElementById('riskPattern');
    if (!arc) return;

    const pct = Math.min(Math.round(threatLevel * 100), 100);
    const dashoffset = 188 - (pct / 100) * 188;
    arc.style.strokeDashoffset = dashoffset;

    // Needle rotates from -90deg (0%) to +90deg (100%)
    const angle = -90 + (pct / 100) * 180;
    if (needle) needle.style.transform = `rotate(${angle}deg)`;

    if (score) {
      score.textContent = pct + '%';
      score.style.color = pct < 33 ? 'var(--accent-green)' : pct < 66 ? 'var(--accent-amber)' : 'var(--accent-red)';
    }

    if (features) {
      if (riskFreqEl) riskFreqEl.textContent = Math.round((features.freqDev || 0) * 100) + '%';
      if (riskEntropyEl) riskEntropyEl.textContent = Math.round((features.entropy || 0) * 100) + '%';
      if (riskPatternEl) riskPatternEl.textContent = Math.round((features.pattern || 0) * 100) + '%';
    }
  }

  // ── Wire into existing system lifecycle ──
  const _origStartSystem = startSystem;
  startSystem = function() {
    _origStartSystem.apply(this, arguments);
    initHeatmap();
    drawEcuTopology();
    setInterval(() => {
      decayHeatmap();
      drawAnomalyTimeline();
    }, 1000);
  };

  // Hook into onCANMessage to feed the new panels
  const _origOnCANMessage = onCANMessage;
  onCANMessage = function(message, isAttack, result) {
    _origOnCANMessage.apply(this, arguments);

    // Feed heatmap
    updateHeatmap(message.id, isAttack, result && result.anomaly);

    // Feed anomaly timeline
    if (result && result.anomaly) {
      anomalyTimeline[anomalyTimeline.length - 1]++;
    }

    // Advance timeline point on every N messages
    if (state.totalMessages % 30 === 0) {
      anomalyTimeline.push(0);
      if (anomalyTimeline.length > 60) anomalyTimeline.shift();
    }

    // Update ECU status based on attack type
    if (isAttack && message.attackType) {
      const type = message.attackType.toLowerCase();
      const targetEcu = type.includes('steer') ? 'STEER'
        : type.includes('engine') || type.includes('dos') ? 'ENG'
        : type.includes('brake') || type.includes('abs') ? 'ABS'
        : type.includes('flood') ? 'BCM'
        : 'AIRBAG';
      ecuStatus[targetEcu] = 'attack';
      // Update health label
      const lbl = document.getElementById('ecuHealthLabel');
      if (lbl) { lbl.textContent = `⚠ ${targetEcu} UNDER ATTACK`; lbl.style.color = 'var(--accent-red)'; }
      setTimeout(() => {
        ecuStatus[targetEcu] = 'ok';
        const lbl2 = document.getElementById('ecuHealthLabel');
        if (lbl2) { lbl2.textContent = 'ALL HEALTHY'; lbl2.style.color = 'var(--accent-green)'; }
      }, 4000);
    } else if (result && result.anomaly) {
      // Mark a random ECU as warn
      const warnEcu = ECU_NODES[Math.floor(Math.random() * ECU_NODES.length)].id;
      ecuStatus[warnEcu] = 'warn';
      setTimeout(() => { ecuStatus[warnEcu] = 'ok'; }, 2000);
    }

    // Update risk gauge
    const threatLvl = (result && result.threatLevel) || 0;
    const features = {
      freqDev: message.frequencyDeviation || 0,
      entropy: (result && result.entropy) || 0,
      pattern: threatLvl * 0.8,
    };
    updateRiskGauge(threatLvl, features);
  };


})();

/* ================================================================
   PHONE BRIDGE CONNECTOR — Extension Module
   Connects to phone-bridge.js via WebSocket and bridges commands
   between the Android phone chatbot and the CAN-IDS system.
   ================================================================ */
(function() {
  'use strict';

  const BRIDGE_WS_URL  = 'ws://localhost:8765';
  const RECONNECT_MS   = 4000;
  const ALERT_THROTTLE = 2000; // min ms between forwarded alerts

  const $ = (s) => document.querySelector(s);

  // ── State ───────────────────────────────────────────────────
  const phoneState = {
    ws:           null,
    connected:    false,
    phonesOnline: 0,
    commandCount: 0,
    alertCount:   0,
    lastAlertTs:  0,
    reconnTimer:  null,
  };

  // ── Connect to bridge ────────────────────────────────────────
  function connectBridge() {
    if (phoneState.ws &&
        (phoneState.ws.readyState === WebSocket.OPEN ||
         phoneState.ws.readyState === WebSocket.CONNECTING)) return;

    try {
      phoneState.ws = new WebSocket(BRIDGE_WS_URL);
    } catch(e) {
      scheduleReconnect();
      return;
    }

    phoneState.ws.onopen = () => {
      phoneState.connected = true;
      clearTimeout(phoneState.reconnTimer);
      phoneState.ws.send(JSON.stringify({ type: 'REGISTER', role: 'dashboard' }));
      updateBridgeUI(true);
      log('📱 Phone bridge connected');
    };

    phoneState.ws.onmessage = (ev) => {
      let msg;
      try { msg = JSON.parse(ev.data); } catch { return; }
      handleBridgeMessage(msg);
    };

    phoneState.ws.onclose = () => {
      phoneState.connected  = false;
      phoneState.phonesOnline = 0;
      updateBridgeUI(false);
      scheduleReconnect();
    };

    phoneState.ws.onerror = () => {
      phoneState.connected = false;
    };
  }

  function scheduleReconnect() {
    clearTimeout(phoneState.reconnTimer);
    phoneState.reconnTimer = setTimeout(connectBridge, RECONNECT_MS);
  }

  function sendToBridge(msg) {
    if (phoneState.ws && phoneState.ws.readyState === WebSocket.OPEN) {
      phoneState.ws.send(JSON.stringify(msg));
    }
  }

  // ── Handle messages from bridge ──────────────────────────────
  function handleBridgeMessage(msg) {
    switch (msg.type) {

      case 'BRIDGE_READY':
        phoneState.phonesOnline = msg.phones || 0;
        updatePhoneCountUI(phoneState.phonesOnline);
        break;

      case 'PHONE_CONNECTED':
        phoneState.phonesOnline = msg.count || 1;
        updatePhoneCountUI(phoneState.phonesOnline);
        addPhoneLogEntry('system', `📱 Phone connected (${phoneState.phonesOnline} total)`, 'info');
        updatePhoneBadge(true);
        break;

      case 'PHONE_DISCONNECTED':
        phoneState.phonesOnline = msg.count || 0;
        updatePhoneCountUI(phoneState.phonesOnline);
        addPhoneLogEntry('system', `📴 Phone disconnected (${phoneState.phonesOnline} remaining)`, 'warn');
        if (phoneState.phonesOnline === 0) updatePhoneBadge(false);
        break;

      // ── Commands from phone ──────────────────────────────────
      case 'PHONE_COMMAND':
        handlePhoneCommand(msg.command, msg.confirmed);
        break;
    }
  }

  // ── Execute commands received from phone ─────────────────────
  function handlePhoneCommand(command, confirmed) {
    phoneState.commandCount++;
    updateCommandCount();
    const ts = new Date().toLocaleTimeString('en-US', { hour12: false });

    switch (command) {

      case 'CONNECT':
        addPhoneLogEntry('connect', '🔗 connect', 'info');
        // Send back current status
        sendStatusToPhone();
        break;

      case 'BLOCK_ALL_THREATS':
        addPhoneLogEntry('block', '🛡️ stop hackers → IPS block mode ACTIVATED', 'block');
        // Set attack probability to 0 (block everything)
        if (window.state && window.state.simulator) {
          window.state.simulator.setAttackProbability(0);
        }
        // Force IPS to blocking state
        const ipsEl = document.getElementById('ipsStatus');
        if (ipsEl) {
          ipsEl.textContent = 'BLOCKING ALL (PHONE CMD)';
          ipsEl.style.background = 'rgba(239,68,68,0.2)';
          ipsEl.style.color = 'var(--accent-red)';
          ipsEl.style.borderColor = 'rgba(239,68,68,0.5)';
          setTimeout(() => {
            ipsEl.textContent = 'ACTIVE (MONITORING)';
            ipsEl.style.background = 'rgba(16,185,129,0.1)';
            ipsEl.style.color = 'var(--accent-green)';
            ipsEl.style.borderColor = 'rgba(16,185,129,0.3)';
          }, 5000);
        }
        break;

      case 'STOP_TRUCK':
        if (!confirmed) break;
        addPhoneLogEntry('stop', '🛑 STOP TRUCK → immobilizer injected (SIMULATOR)', 'stop');
        // Inject a "stop" simulation event (engine ECU shutdown signal)
        if (window.state && window.state.detector) {
          // Halt engine in the 3D viewer
          if (window.truckState) {
            window.truckState.isEngineOn = false;
            window.truckState.activeAttack = 'dos'; // visual disturbance
            setTimeout(() => {
              if (window.truckState) window.truckState.activeAttack = null;
            }, 3000);
          }
          // Inject a DoS burst to simulate the immobilizer overwhelming the CAN bus
          const msgs = window.state.detector.generateAttack('dos');
          msgs.slice(0, 5).forEach(m => {
            m.attackType = 'immobilizer';
            window.state.detector.processMessage(m);
          });
        }
        // Flash screen red
        flashDashboard();
        break;

      case 'EMERGENCY_STOP':
        if (!confirmed) break;
        handlePhoneCommand('STOP_TRUCK', true);
        break;

      case 'START_SIM':
        addPhoneLogEntry('cmd', '▶️ start sim (phone cmd)', 'info');
        if (window.state && window.state.simulator) {
          window.state.simulator.start();
          window.state.simRunning = true;
        }
        break;

      case 'STOP_SIM':
        addPhoneLogEntry('cmd', '⏹️ stop sim (phone cmd)', 'info');
        if (window.state && window.state.simulator) {
          window.state.simulator.stop();
          window.state.simRunning = false;
        }
        break;

      case 'ALERTS_ON':
        addPhoneLogEntry('cmd', '🔔 alerts enabled by phone', 'info');
        break;

      case 'ALERTS_OFF':
        addPhoneLogEntry('cmd', '🔕 alerts muted by phone', 'warn');
        break;
    }
  }

  // ── Forward IDS alert to phone ───────────────────────────────
  function forwardAlertToPhone(alertPayload) {
    const now = Date.now();
    if (now - phoneState.lastAlertTs < ALERT_THROTTLE) return;
    phoneState.lastAlertTs = now;
    phoneState.alertCount++;
    updateAlertCount();

    sendToBridge({
      type:   'ALERT',
      title:  alertPayload.title  || '⚠️ Intrusion Detected',
      body:   alertPayload.body   || 'Anomaly on CAN bus',
      threat: alertPayload.threat || 0,
      time:   new Date().toLocaleTimeString('en-US', { hour12: false })
    });
  }

  // ── Send current status to bridge (forwarded to phone) ───────
  function sendStatusToPhone() {
    const s = window.state || {};
    sendToBridge({
      type: 'STATUS_UPDATE',
      payload: {
        threatLevel: s.threatLevel || 0,
        anomalies:   s.anomalyCount || 0,
        blockedIps:  s.blockedIps ? s.blockedIps.size : 0,
        simRunning:  s.simRunning || false,
        ipsActive:   true
      }
    });
    phoneState.alertCount++; // count this status push
    updateAlertCount();
  }

  // ── UI helpers ───────────────────────────────────────────────
  function updateBridgeUI(isConnected) {
    const dot  = document.querySelector('.phone-conn-dot');
    const text = document.getElementById('phoneConnText');
    const stat = document.getElementById('pStatBridge');
    const bridgeStatus = document.getElementById('phoneBridgeStatus');

    if (dot)  { dot.className  = 'phone-conn-dot ' + (isConnected ? 'online' : 'offline'); }
    if (text) { text.textContent = isConnected ? 'Bridge connected — waiting for phone' : 'No phone connected'; }
    if (stat) { stat.textContent = isConnected ? '8765' : '--'; }
    if (bridgeStatus) {
      bridgeStatus.innerHTML = isConnected
        ? `<div class="bridge-online-msg">✅ Bridge running on ws://localhost:8765<br><span style="font-size:11px;color:var(--text-secondary)">Open http://localhost:8765 on phone's Chrome browser</span></div>`
        : `<div class="bridge-offline-msg"><div style="font-size:32px;margin-bottom:8px">🔌</div><div style="font-weight:700;color:var(--text-primary);margin-bottom:6px">Bridge Not Running</div><div style="font-size:12px;color:var(--text-secondary)">Double-click phone-bridge-start.bat to launch the bridge server.</div></div>`;
    }
  }

  function updatePhoneCountUI(count) {
    const el = document.getElementById('pStatPhones');
    if (el) {
      el.textContent = count;
      el.style.color = count > 0 ? 'var(--accent-green)' : 'var(--accent-cyan)';
    }
    const connText = document.getElementById('phoneConnText');
    if (connText) {
      connText.textContent = count > 0 ? `${count} phone${count > 1 ? 's' : ''} online` : 'Bridge connected — waiting for phone';
    }
  }

  function updateCommandCount() {
    const el = document.getElementById('pStatCommands');
    if (el) el.textContent = phoneState.commandCount;
  }

  function updateAlertCount() {
    const el = document.getElementById('pStatAlerts');
    if (el) el.textContent = phoneState.alertCount;
  }

  function updatePhoneBadge(show) {
    const badge = document.getElementById('phoneBadge');
    if (badge) badge.style.display = show ? 'block' : 'none';
  }

  function addPhoneLogEntry(type, text, cls = 'info') {
    const log = document.getElementById('phoneCommandLog');
    if (!log) return;

    // Clear placeholder
    if (log.children.length === 1 && log.querySelector('[style]')) log.innerHTML = '';

    const div = document.createElement('div');
    div.className = `phone-log-entry ${cls === 'stop' ? 'cmd-stop' : cls === 'block' ? 'cmd-block' : ''}`;
    const ts = new Date().toLocaleTimeString('en-US', { hour12: false });
    div.innerHTML = `<span class="phone-log-time">${ts}</span><span class="phone-log-cmd">${text}</span><span class="phone-log-source">via phone</span>`;
    log.insertBefore(div, log.firstChild);

    while (log.children.length > 50) log.removeChild(log.lastChild);
  }

  function log(msg) {
    console.log(`[PhoneConnector] ${msg}`);
  }

  function flashDashboard() {
    const flash = document.getElementById('screenFlash');
    if (flash) {
      flash.style.opacity = '1';
      setTimeout(() => { flash.style.opacity = '0'; }, 400);
    }
  }

  // ── Hook into showAlert to forward alerts to phone ───────────
  // We wrap the existing showAlert function in ids-app.js
  const _origShowAlert = window.showAlert;
  // Expose a global forwarder that ids-app.js's showAlert can call
  window._phoneForwardAlert = forwardAlertToPhone;

  // ── Periodic status push to phone ───────────────────────────
  setInterval(() => {
    if (phoneState.connected && phoneState.phonesOnline > 0) {
      sendStatusToPhone();
    }
  }, 5000);

  // ── Start connecting after page load ────────────────────────
  // Use a small delay so the main app initializes first
  setTimeout(connectBridge, 1500);

  // Re-expose for external access
  window.phoneConnector = {
    forwardAlert:   forwardAlertToPhone,
    sendStatus:     sendStatusToPhone,
    isConnected:    () => phoneState.connected,
    phonesOnline:   () => phoneState.phonesOnline,
  };

  // ── Patch showAlert in main app to also forward to phone ─────
  // We hook after initial load to ensure main app is ready
  document.addEventListener('DOMContentLoaded', () => {
    // Find the showAlert function inside the main IIFE and wrap via event
  });

})();
