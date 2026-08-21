# CAN Bus Intrusion Detection System

A procedural model for detecting anomalies and intrusions in Controller Area Network (CAN) bus traffic, designed for vehicle cybersecurity applications.

## Features

### Detection Capabilities

1. **Frequency-Based Detection**
   - Monitors message frequency per CAN ID
   - Detects flooding attacks and unusual traffic patterns
   - Threshold: 30% deviation from baseline (configurable)

2. **Timing-Based Detection**
   - Analyzes inter-message intervals
   - Detects timing anomalies and replay attacks
   - Threshold: 20% timing deviation (configurable)

3. **Payload Entropy Analysis**
   - Calculates Shannon entropy of message payloads
   - Detects encrypted or random data (potential attacks)
   - Threshold: 70% entropy (configurable)

4. **Unknown ID Detection**
   - Identifies CAN IDs not seen during learning phase
   - Flags potential spoofing or injection attacks

5. **Payload Pattern Analysis**
   - Monitors payload variations
   - Detects sudden changes in message content

### Attack Types Supported

- **Flooding**: High-frequency message injection
- **Spoofing**: Malicious messages with legitimate IDs
- **Replay**: Re-transmission of old messages
- **DoS**: Denial of Service via random ID flooding

## Files

- `can_intrusion_detector.js` - Core detection engine
- `can_simulator.js` - CAN bus traffic simulator
- `can_demo.html` - Interactive demo interface

## Usage

### Basic Usage

```javascript
// Create detector instance
const detector = new CANIntrusionDetector({
  learningPeriod: 1000,      // Messages to collect before detection
  frequencyThreshold: 0.3,   // 30% frequency deviation threshold
  timingThreshold: 0.2,      // 20% timing deviation threshold
  entropyThreshold: 0.7      // High entropy threshold
});

// Generate a CAN message
const message = detector.generateCANMessage({
  id: 0x100,
  data: [0x12, 0x34, 0x56, 0x78],
  timestamp: Date.now()
});

// Process message and detect anomalies
const result = detector.processMessage(message);

if (result.anomaly) {
  console.log('Anomaly detected!', result.anomalies);
  console.log('Threat level:', result.threatLevel);
}
```

### With Simulator

```javascript
// Create detector and simulator
const detector = new CANIntrusionDetector();
const simulator = new CANSimulator(detector);

// Set up message handlers
simulator.onMessage = (message, isAttack, result) => {
  console.log('CAN Message:', message);
  if (result.anomaly) {
    console.log('Anomaly detected!', result.anomalies);
  }
};

simulator.onAttack = (message, attackType, result) => {
  console.log('Attack detected:', attackType);
};

// Start simulation
simulator.start();

// Inject specific attack
const attackMessages = detector.generateAttack('flooding');
attackMessages.forEach(msg => detector.processMessage(msg));

// Stop simulation
simulator.stop();
```

### Integration with Dashboard

The CAN intrusion detection system can be integrated with the existing CyberTruck IDS dashboard:

```javascript
// In dashboard/app.js
import { CANIntrusionDetector } from './can_intrusion_detector.js';
import { CANSimulator } from './can_simulator.js';

// Initialize
const canDetector = new CANIntrusionDetector({
  learningPeriod: 500
});

const canSimulator = new CANSimulator(canDetector);

// Update dashboard with CAN threat level
canSimulator.onMessage = (message, isAttack, result) => {
  if (result.anomaly) {
    // Update threat percentage
    const threatPct = Math.round(result.threatLevel * 100);
    document.getElementById('threatPct').textContent = threatPct + '%';
    
    // Update overlay
    const overlay = document.getElementById('intrusionOverlay');
    overlay.classList.remove('safe', 'medium', 'high');
    if (result.threatLevel < 0.33) overlay.classList.add('safe');
    else if (result.threatLevel < 0.66) overlay.classList.add('medium');
    else overlay.classList.add('high');
  }
};
```

## Configuration Options

### CANIntrusionDetector

```javascript
{
  normalFrequency: 100,        // Normal messages per second
  frequencyThreshold: 0.3,     // Frequency deviation threshold (0-1)
  timingThreshold: 0.2,        // Timing deviation threshold (0-1)
  entropyThreshold: 0.7,        // Entropy threshold (0-8)
  minID: 0x100,                 // Minimum CAN ID (11-bit)
  maxID: 0x7FF,                 // Maximum CAN ID (11-bit)
  dataLength: 8,                // Maximum data length (bytes)
  learningPeriod: 1000,         // Learning phase message count
  updateInterval: 100           // Update interval (ms)
}
```

### CANSimulator

```javascript
{
  baseFrequency: 50,            // Base messages per second
  variation: 0.2,               // 20% variation
  attackProbability: 0.05,      // 5% chance of attack
  updateInterval: 50            // Update interval (ms)
}
```

## API Reference

### CANIntrusionDetector

#### Methods

- `generateCANMessage(options)` - Generate a procedural CAN message
- `processMessage(message)` - Process message and detect anomalies
- `generateAttack(attackType)` - Generate attack messages for testing
- `getStats()` - Get current statistics
- `reset()` - Reset detector state

#### Returns

```javascript
{
  anomaly: boolean,             // Whether anomaly was detected
  anomalies: Array,             // Array of detected anomalies
  threatLevel: number,          // Threat level (0-1)
  message: Object               // Original message
}
```

### CANSimulator

#### Methods

- `start()` - Start simulation
- `stop()` - Stop simulation
- `setAttackProbability(probability)` - Set attack probability (0-1)
- `getStats()` - Get simulation statistics

#### Events

- `onMessage(message, isAttack, result)` - Called when message is generated
- `onAttack(message, attackType, result)` - Called when attack is detected

## Algorithm Details

### Frequency Detection

Calculates message frequency over a sliding window and compares to baseline:

```javascript
deviation = |recent_frequency - baseline_frequency| / baseline_frequency
if (deviation > threshold) {
  // Anomaly detected
}
```

### Timing Detection

Analyzes inter-message intervals:

```javascript
deviation = |current_interval - baseline_interval| / baseline_interval
if (deviation > threshold) {
  // Timing anomaly detected
}
```

### Entropy Detection

Uses Shannon entropy to detect random/encrypted payloads:

```javascript
entropy = -Σ(p(x) * log2(p(x)))
if (entropy > baseline_entropy * 1.5 && entropy > threshold) {
  // High entropy anomaly detected
}
```

## Testing

Open `can_demo.html` in a web browser to see an interactive demo:

1. Click "Start Simulation" to begin generating CAN traffic
2. Click "Inject Attack" to manually trigger an attack
3. Monitor the threat level and anomaly detection in real-time
4. View message log and recent anomalies

## Integration Notes

- The detector requires a learning phase before detection begins
- Baseline statistics are built from the first `learningPeriod` messages
- Detection accuracy improves with more baseline data
- Real-time processing is optimized for high-frequency CAN traffic

## License

Part of the Cyber Truck Project - Intrusion Detection System


