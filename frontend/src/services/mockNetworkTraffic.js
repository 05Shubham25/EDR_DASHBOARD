let baselineTraffic = 1000;
let isDDoSActive = false;
let ddosCounter = 0;

function generateNewDataPoint() {
  const now = new Date();
  
  // Randomly adjust baseline with small variations
  baselineTraffic += (Math.random() - 0.5) * 100;
  baselineTraffic = Math.max(800, Math.min(1500, baselineTraffic));
  
  let traffic = baselineTraffic + Math.random() * 500;
  
  // Periodic normal spikes
  if (Math.random() < 0.1) { // 10% chance of spike
    traffic += Math.random() * 1000;
  }
  
  // Random DDoS attacks
  if (!isDDoSActive && Math.random() < 0.02) { // 2% chance to start DDoS
    isDDoSActive = true;
    ddosCounter = 0;
  }
  
  if (isDDoSActive) {
    traffic = 5500 + Math.random() * 1000;
    ddosCounter++;
    
    if (ddosCounter > 15) { // DDoS lasts for 15 seconds
      isDDoSActive = false;
    }
  }
  
  return {
    timestamp: now.toISOString(),
    packets_per_second: traffic
  };
}

function generateInitialData() {
  const data = [];
  const now = new Date();
  
  for (let i = 59; i >= 0; i--) {
    const timestamp = new Date(now - i * 1000);
    data.push({
      timestamp: timestamp.toISOString(),
      packets_per_second: 1000 + Math.random() * 500
    });
  }
  
  return data;
}

export const mockTrafficData = generateInitialData();
export const getNewTrafficPoint = generateNewDataPoint;
