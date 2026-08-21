/**
 * ================================================================
 * CAN-IDS Phone Bridge Server
 * WebSocket relay between Android phone chatbot and main dashboard
 * 
 * Setup:
 *   npm install ws   (first time only)
 *   node phone-bridge.js
 * 
 * Then on the phone (via ADB USB):
 *   adb forward tcp:8765 tcp:8765
 *   Open http://localhost:8765 in phone's Chrome browser
 * ================================================================
 */

const http = require('http');
const fs   = require('fs');
const path = require('path');
const os   = require('os');
const { exec, execSync } = require('child_process');

let WebSocket, WebSocketServer;
try {
  ({ WebSocket, WebSocketServer } = require('ws'));
} catch (e) {
  console.error('❌  Missing dependency: ws');
  console.error('   Run:  npm install ws');
  process.exit(1);
}

// ─── Config ───────────────────────────────────────────────────
const PORT       = 8765;
const PHONE_HTML = path.join(__dirname, 'phone.html');
const PING_MS    = 20000; // keep-alive interval

// ─── Detect LAN/WiFi IP ──────────────────────────────────────
function getLanIP() {
  const ifaces = os.networkInterfaces();
  for (const name of Object.keys(ifaces)) {
    for (const iface of ifaces[name]) {
      if (iface.family === 'IPv4' && !iface.internal) return iface.address;
    }
  }
  return 'YOUR_PC_IP';
}
const LAN_IP = getLanIP();

// ─── State ────────────────────────────────────────────────────
const clients = {
  dashboard: null,   // single dashboard WebSocket
  phones: new Set(), // one or more phone connections
};

let phoneConnected    = false;
let adbForwardActive  = false;
let alertsEnabled     = true;
let systemStatus      = { threatLevel: 0, anomalies: 0, blockedIps: 0, simRunning: false };
const commandLog      = [];

// ─── HTTP server (serves phone.html + handles WS upgrade) ─────
const httpServer = http.createServer((req, res) => {
  if (req.method === 'GET' && (req.url === '/' || req.url === '/phone')) {
    fs.readFile(PHONE_HTML, (err, data) => {
      if (err) {
        res.writeHead(404);
        res.end('phone.html not found — make sure phone.html is in the same directory as phone-bridge.js');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(data);
    });
    return;
  }
  if (req.url === '/status') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, phones: clients.phones.size, dashboard: !!clients.dashboard }));
    return;
  }
  res.writeHead(404); res.end('Not found');
});

// ─── WebSocket server ─────────────────────────────────────────
const wss = new WebSocketServer({ server: httpServer });

wss.on('connection', (ws, req) => {
  const ip = req.socket.remoteAddress || 'unknown';
  log(`🔌 New WS connection from ${ip}`);

  // Classify connection by first message
  ws._classified = false;
  ws._role = null;

  ws.on('message', (raw) => {
    let msg;
    try { msg = JSON.parse(raw.toString()); }
    catch { return; }

    // ── First message must declare role ──
    if (!ws._classified) {
      if (msg.type === 'REGISTER') {
        ws._role = msg.role; // 'dashboard' | 'phone'
        ws._classified = true;

        if (msg.role === 'dashboard') {
          clients.dashboard = ws;
          log('📺 Dashboard connected');
          ws.send(JSON.stringify({ type: 'BRIDGE_READY', phones: clients.phones.size }));
          broadcastToPhones({ type: 'DASHBOARD_CONNECTED', time: ts() });
        } else {
          clients.phones.add(ws);
          phoneConnected = true;
          log(`📱 Phone connected (total phones: ${clients.phones.size})`);
          ws.send(JSON.stringify({
            type: 'WELCOME',
            message: '🟢 Connected to CAN-IDS Bridge. Type "help" for commands.',
            status: systemStatus,
            simMode: true,
            time: ts()
          }));
          notifyDashboard({ type: 'PHONE_CONNECTED', count: clients.phones.size, time: ts() });
        }
        return;
      }
      return; // discard unregistered
    }

    handleMessage(ws, msg);
  });

  ws.on('close', () => {
    if (ws._role === 'dashboard') {
      clients.dashboard = null;
      log('📺 Dashboard disconnected');
    } else if (ws._role === 'phone') {
      clients.phones.delete(ws);
      phoneConnected = clients.phones.size > 0;
      log(`📱 Phone disconnected (remaining: ${clients.phones.size})`);
      notifyDashboard({ type: 'PHONE_DISCONNECTED', count: clients.phones.size, time: ts() });
    }
  });

  ws.on('error', (err) => log(`⚠️  WS error [${ws._role}]: ${err.message}`));
});

// ─── Message Handler ──────────────────────────────────────────
function handleMessage(ws, msg) {
  switch (msg.type) {

    // ── Dashboard → Bridge: status update ──
    case 'STATUS_UPDATE':
      systemStatus = { ...systemStatus, ...msg.payload };
      if (alertsEnabled) {
        broadcastToPhones({ type: 'STATUS_UPDATE', payload: systemStatus, time: ts() });
      }
      break;

    // ── Dashboard → Bridge: alert ──
    case 'ALERT':
      if (alertsEnabled) {
        broadcastToPhones({ type: 'ALERT', ...msg, time: ts() });
        log(`🚨 Alert forwarded to phones: ${msg.title}`);
      }
      break;

    // ── Phone → Bridge: chatbot command ──
    case 'COMMAND':
      processPhoneCommand(ws, msg.text || '', msg.commandId);
      break;

    // ── Phone → Bridge: emergency stop ──
    case 'EMERGENCY_STOP':
      log('🛑 EMERGENCY STOP received from phone');
      notifyDashboard({ type: 'PHONE_COMMAND', command: 'EMERGENCY_STOP', confirmed: msg.confirmed, time: ts() });
      break;

    // ── Phone → Bridge: toggle alerts ──
    case 'TOGGLE_ALERTS':
      alertsEnabled = msg.enabled;
      log(`🔔 Alerts ${alertsEnabled ? 'enabled' : 'disabled'}`);
      ws.send(JSON.stringify({ type: 'ALERTS_TOGGLED', enabled: alertsEnabled, time: ts() }));
      break;

    default:
      // Pass-through any unknown messages to the other side
      if (ws._role === 'phone')     notifyDashboard(msg);
      else if (ws._role === 'dashboard') broadcastToPhones(msg);
  }
}

// ─── Phone Command Parser ─────────────────────────────────────
function processPhoneCommand(ws, rawText, commandId) {
  const text = rawText.toLowerCase().trim();
  const replyFn = (response) => {
    ws.send(JSON.stringify({ type: 'COMMAND_RESPONSE', commandId, response, time: ts() }));
  };

  commandLog.unshift({ text: rawText, time: ts() });
  if (commandLog.length > 100) commandLog.pop();
  log(`📱 Command: "${rawText}"`);

  // ── help ──
  if (text === 'help' || text === '?') {
    replyFn({
      success: true,
      message: '📋 **Available Commands:**\n\n' +
        '`connect` — Establish device link\n' +
        '`status` — Get current threat status\n' +
        '`stop hackers` — Activate full IPS block mode\n' +
        '`stop truck` — Send immobilizer command (requires CONFIRM)\n' +
        '`alerts on/off` — Toggle alert notifications\n' +
        '`clear alerts` — Clear alert history\n' +
        '`start sim` — Start CAN simulation\n' +
        '`stop sim` — Stop CAN simulation\n' +
        '`help` — Show this menu',
      type: 'info'
    });
    return;
  }

  // ── connect ──
  if (text.startsWith('connect')) {
    notifyDashboard({ type: 'PHONE_COMMAND', command: 'CONNECT', time: ts() });
    replyFn({
      success: true,
      message: `✅ **Device Link Established**\n\nConnected to CAN-IDS System\n📡 Bridge: Active on port ${PORT}\n🛡️ IPS Firewall: ${systemStatus.ipsActive ? 'ACTIVE' : 'MONITORING'}\n⚡ Threat Level: ${Math.round((systemStatus.threatLevel || 0) * 100)}%`,
      type: 'success'
    });
    return;
  }

  // ── status ──
  if (text === 'status' || text === 'get status') {
    const thr = Math.round((systemStatus.threatLevel || 0) * 100);
    const thrLabel = thr < 33 ? '🟢 LOW' : thr < 66 ? '🟡 MEDIUM' : '🔴 HIGH';
    replyFn({
      success: true,
      message: `📊 **System Status**\n\n🔴 Threat Level: ${thr}% ${thrLabel}\n⚠️ Anomalies: ${systemStatus.anomalies || 0}\n🚫 Blocked IPs: ${systemStatus.blockedIps || 0}\n🔄 Simulation: ${systemStatus.simRunning ? '▶ Running' : '⏹ Stopped'}\n📡 Phones connected: ${clients.phones.size}\n🕐 Time: ${ts()}`,
      type: thr > 66 ? 'danger' : thr > 33 ? 'warning' : 'success'
    });
    return;
  }

  // ── stop hackers ──
  if (text === 'stop hackers' || text === 'block all' || text === 'activate ips') {
    notifyDashboard({ type: 'PHONE_COMMAND', command: 'BLOCK_ALL_THREATS', time: ts() });
    replyFn({
      success: true,
      message: '🛡️ **IPS Block Mode Activated**\n\nAll suspicious CAN traffic is being blocked.\nAttack probability threshold set to MAXIMUM.\nFirewall is actively dropping malicious packets.',
      type: 'success'
    });
    return;
  }

  // ── stop truck ──
  if (text === 'stop truck' || text === 'immobilize' || text === 'emergency stop') {
    replyFn({
      success: false,
      message: '⚠️ **Safety Confirmation Required**\n\nThis will inject an immobilizer command into the CAN bus simulator.\n\n⚡ Type **CONFIRM** to proceed, or anything else to cancel.\n\n🔒 *SIMULATOR MODE — No real hardware affected*',
      type: 'warning',
      awaitConfirm: true,
      confirmCommand: 'STOP_TRUCK_CONFIRMED'
    });
    return;
  }

  if (text === 'confirm') {
    notifyDashboard({ type: 'PHONE_COMMAND', command: 'STOP_TRUCK', confirmed: true, time: ts() });
    replyFn({
      success: true,
      message: '🛑 **Immobilizer Command Sent**\n\nCAN shutdown signal injected into simulator.\nVehicle engine will halt in simulation mode.\n\n✅ Command logged and confirmed.',
      type: 'danger'
    });
    return;
  }

  // ── alerts on/off ──
  if (text === 'alerts on' || text === 'enable alerts') {
    alertsEnabled = true;
    notifyDashboard({ type: 'PHONE_COMMAND', command: 'ALERTS_ON', time: ts() });
    replyFn({ success: true, message: '🔔 Alerts **enabled**. You will receive real-time intrusion notifications.', type: 'success' });
    return;
  }
  if (text === 'alerts off' || text === 'disable alerts') {
    alertsEnabled = false;
    notifyDashboard({ type: 'PHONE_COMMAND', command: 'ALERTS_OFF', time: ts() });
    replyFn({ success: true, message: '🔕 Alerts **disabled**. Silent monitoring mode active.', type: 'info' });
    return;
  }

  // ── start/stop sim ──
  if (text === 'start sim' || text === 'start simulation') {
    notifyDashboard({ type: 'PHONE_COMMAND', command: 'START_SIM', time: ts() });
    replyFn({ success: true, message: '▶️ **Simulation Started**\n\nCAN bus traffic generator is now running.', type: 'success' });
    return;
  }
  if (text === 'stop sim' || text === 'stop simulation') {
    notifyDashboard({ type: 'PHONE_COMMAND', command: 'STOP_SIM', time: ts() });
    replyFn({ success: true, message: '⏹️ **Simulation Stopped**\n\nCAN bus traffic generator halted.', type: 'info' });
    return;
  }

  // ── clear alerts ──
  if (text === 'clear alerts' || text === 'clear') {
    replyFn({ success: true, message: '🗑️ Alert history cleared.', type: 'info' });
    return;
  }

  // ── unknown ──
  replyFn({
    success: false,
    message: `❓ Unknown command: "${rawText}"\n\nType **help** to see available commands.`,
    type: 'error'
  });
}

// ─── Helpers ──────────────────────────────────────────────────
function broadcastToPhones(msg) {
  const raw = JSON.stringify(msg);
  for (const phone of clients.phones) {
    if (phone.readyState === WebSocket.OPEN) phone.send(raw);
  }
}

function notifyDashboard(msg) {
  if (clients.dashboard && clients.dashboard.readyState === WebSocket.OPEN) {
    clients.dashboard.send(JSON.stringify(msg));
  }
}

function ts() {
  return new Date().toLocaleTimeString('en-US', { hour12: false });
}

function log(msg) {
  console.log(`[${ts()}] ${msg}`);
}

// ─── Keep-alive pings ─────────────────────────────────────────
setInterval(() => {
  for (const ws of wss.clients) {
    if (ws.readyState === WebSocket.OPEN) ws.ping();
  }
}, PING_MS);

// ─── ADB USB forward helper ───────────────────────────────────
function tryAdbForward() {
  exec('adb devices', (err, stdout) => {
    if (err || !stdout.includes('\tdevice')) {
      log('⚠️  No ADB device found. Connect your Android phone with USB Debugging enabled.');
      log('    Once connected, run: adb forward tcp:8765 tcp:8765');
      return;
    }
    exec(`adb forward tcp:${PORT} tcp:${PORT}`, (err2, stdout2) => {
      if (err2) {
        log(`⚠️  ADB forward failed: ${err2.message}`);
      } else {
        adbForwardActive = true;
        log(`✅ ADB port-forward active: tcp:${PORT} → tcp:${PORT}`);
        log(`   Open on phone: http://localhost:${PORT}`);
      }
    });
  });
}

// ─── Start ────────────────────────────────────────────────────
httpServer.listen(PORT, '0.0.0.0', () => {
  const wifiUrl = `http://${LAN_IP}:${PORT}`;
  console.log('\n╔══════════════════════════════════════════════════════════╗');
  console.log('║         CAN-IDS Phone Bridge — RUNNING                   ║');
  console.log('╠══════════════════════════════════════════════════════════╣');
  console.log('║                                                          ║');
  console.log('║  📱 OPEN THIS URL ON YOUR PHONE (WiFi — no ADB needed):  ║');
  console.log(`║  >>>  ${wifiUrl.padEnd(50)} ║`);
  console.log('║       (Phone must be on the SAME WiFi as this PC)        ║');
  console.log('║                                                          ║');
  console.log('╠══════════════════════════════════════════════════════════╣');
  console.log('║  Alt (USB/ADB): adb forward tcp:8765 tcp:8765            ║');
  console.log(`║  then open:     http://localhost:${PORT}                   ║`);
  console.log('╠══════════════════════════════════════════════════════════╣');
  console.log('║  Dashboard WS:  ws://localhost:8765                      ║');
  console.log('╚══════════════════════════════════════════════════════════╝\n');

  log(`WiFi URL for phone: ${wifiUrl}`);

  // Try ADB forward after short delay
  setTimeout(tryAdbForward, 1500);

  // Re-try ADB detection every 30 seconds
  setInterval(() => {
    if (!adbForwardActive) tryAdbForward();
  }, 30000);
});

process.on('SIGINT', () => {
  log('Bridge shutting down...');
  if (adbForwardActive) {
    try { execSync(`adb forward --remove tcp:${PORT}`); } catch {}
  }
  process.exit(0);
});
