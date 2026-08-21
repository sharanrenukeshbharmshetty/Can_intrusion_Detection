/**
 * CAN Bus Message Simulator
 * Generates realistic CAN bus traffic for testing intrusion detection
 */

class CANSimulator {
  constructor(detector) {
    this.detector = detector;
    this.isRunning = false;
    this.intervalId = null;
    this.messageQueue = [];
    this.config = {
      baseFrequency: 50, // Base messages per second
      variation: 0.2, // 20% variation
      attackProbability: 0.05, // 5% chance of attack
      updateInterval: 150 // ms — balanced for performance
    };
    
    // Realistic CAN IDs for vehicle systems
    this.vehicleIDs = {
      engine: [0x100, 0x101, 0x102],
      transmission: [0x200, 0x201],
      brakes: [0x300, 0x301, 0x302],
      steering: [0x400, 0x401],
      body: [0x500, 0x501, 0x502, 0x503],
      diagnostics: [0x700, 0x701, 0x702]
    };
    
    // Message patterns for each system
    this.messagePatterns = new Map();
    this._initializePatterns();
  }

  _initializePatterns() {
    // Engine messages: frequent, low variation
    for (const id of this.vehicleIDs.engine) {
      this.messagePatterns.set(id, {
        frequency: 10, // 10 msg/s
        interval: 100, // 100ms
        dataVariation: 0.1
      });
    }
    
    // Transmission: moderate frequency
    for (const id of this.vehicleIDs.transmission) {
      this.messagePatterns.set(id, {
        frequency: 5,
        interval: 200,
        dataVariation: 0.15
      });
    }
    
    // Brakes: high frequency during braking
    for (const id of this.vehicleIDs.brakes) {
      this.messagePatterns.set(id, {
        frequency: 20,
        interval: 50,
        dataVariation: 0.2
      });
    }
    
    // Steering: moderate frequency
    for (const id of this.vehicleIDs.steering) {
      this.messagePatterns.set(id, {
        frequency: 8,
        interval: 125,
        dataVariation: 0.12
      });
    }
    
    // Body: low frequency
    for (const id of this.vehicleIDs.body) {
      this.messagePatterns.set(id, {
        frequency: 2,
        interval: 500,
        dataVariation: 0.3
      });
    }
    
    // Diagnostics: very low frequency
    for (const id of this.vehicleIDs.diagnostics) {
      this.messagePatterns.set(id, {
        frequency: 0.5,
        interval: 2000,
        dataVariation: 0.5
      });
    }
  }

  /**
   * Generate realistic vehicle CAN message
   */
  generateVehicleMessage(id, baseData = null) {
    const pattern = this.messagePatterns.get(id);
    if (!pattern) {
      // Unknown ID - generate random
      return this.detector.generateCANMessage({ id: id });
    }
    
    // Generate data based on pattern
    let data = baseData || this._generatePatternData(id, pattern);
    
    // Add variation
    if (Math.random() < pattern.dataVariation) {
      data = this._addVariation(data);
    }
    
    return this.detector.generateCANMessage({
      id: id,
      data: data,
      timestamp: Date.now()
    });
  }

  _generatePatternData(id, pattern) {
    // Generate realistic data based on ID type
    const data = [];
    
    if (this.vehicleIDs.engine.includes(id)) {
      // Engine: RPM, temperature, throttle
      data.push(Math.floor(800 + Math.random() * 4000)); // RPM (2 bytes)
      data.push(Math.floor(80 + Math.random() * 40)); // Temp
      data.push(Math.floor(Math.random() * 100)); // Throttle
      data.push(Math.floor(Math.random() * 255)); // Misc
    } else if (this.vehicleIDs.brakes.includes(id)) {
      // Brakes: pressure, status
      data.push(Math.floor(Math.random() * 255)); // Pressure
      data.push(Math.floor(Math.random() * 3)); // Status
    } else if (this.vehicleIDs.steering.includes(id)) {
      // Steering: angle, torque
      data.push(Math.floor(128 + (Math.random() - 0.5) * 50)); // Angle
      data.push(Math.floor(Math.random() * 100)); // Torque
    } else {
      // Generic data
      for (let i = 0; i < 8; i++) {
        data.push(Math.floor(Math.random() * 256));
      }
    }
    
    return data;
  }

  _addVariation(data) {
    const varied = [...data];
    const index = Math.floor(Math.random() * varied.length);
    varied[index] = Math.max(0, Math.min(255, varied[index] + Math.floor((Math.random() - 0.5) * 20)));
    return varied;
  }

  /**
   * Start simulation
   */
  start() {
    if (this.isRunning) return;
    
    this.isRunning = true;
    this._simulate();
  }

  /**
   * Stop simulation
   */
  stop() {
    this.isRunning = false;
    if (this.intervalId) {
      clearInterval(this.intervalId);
      this.intervalId = null;
    }
  }

  /**
   * Main simulation loop
   */
  _simulate() {
    const allIDs = [
      ...this.vehicleIDs.engine,
      ...this.vehicleIDs.transmission,
      ...this.vehicleIDs.brakes,
      ...this.vehicleIDs.steering,
      ...this.vehicleIDs.body,
      ...this.vehicleIDs.diagnostics
    ];
    
    this.intervalId = setInterval(() => {
      if (!this.isRunning) return;
      
      // Generate normal messages based on patterns (limit to max 6 per tick to avoid flooding)
      let sentThisTick = 0;
      const maxPerTick = 6;
      for (const id of allIDs) {
        if (sentThisTick >= maxPerTick) break;
        const pattern = this.messagePatterns.get(id);
        if (!pattern) continue;
        
        // Check if it's time to send this message
        const shouldSend = Math.random() < (pattern.frequency * this.config.updateInterval / 1000);
        
        if (shouldSend) {
          const message = this.generateVehicleMessage(id);
          const result = this.detector.processMessage(message);
          sentThisTick++;
          
          // Trigger callback if available
          if (this.onMessage) {
            this.onMessage(message, false, result);
          }
        }
      }
      
      // Occasionally inject attack
      if (Math.random() < this.config.attackProbability) {
        this._injectAttack();
      }
    }, this.config.updateInterval);
  }

  /**
   * Inject attack into simulation
   */
  _injectAttack() {
    const attackTypes = ['flooding', 'spoofing', 'replay', 'dos'];
    const attackType = attackTypes[Math.floor(Math.random() * attackTypes.length)];
    const attackMessages = this.detector.generateAttack(attackType);
    
    // Process at most 10 attack messages per injection to avoid main thread blocking
    const maxProcess = Math.min(attackMessages.length, 10);
    for (let i = 0; i < maxProcess; i++) {
      const message = attackMessages[i];
      const result = this.detector.processMessage(message);
      
      if (this.onMessage) {
        this.onMessage(message, true, result);
      }
      
      if (this.onAttack) {
        this.onAttack(message, attackType, result);
      }
    }
  }

  /**
   * Set attack probability
   */
  setAttackProbability(probability) {
    this.config.attackProbability = Math.max(0, Math.min(1, probability));
  }

  /**
   * Get simulation statistics
   */
  getStats() {
    return {
      isRunning: this.isRunning,
      config: this.config,
      messageQueue: this.messageQueue.length
    };
  }
}

// Export
if (typeof module !== 'undefined' && module.exports) {
  module.exports = CANSimulator;
}


