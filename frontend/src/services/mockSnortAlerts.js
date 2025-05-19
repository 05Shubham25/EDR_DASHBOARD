export const mockSnortAlerts = [
  {
    id: 1,
    alert_type: 'DOS_ATTACK',
    severity: 'CRITICAL',
    description: 'SYN flood attack detected from multiple source IPs targeting port 80. High volume of SYN packets indicates potential DDoS attempt.',
    source_ip: '45.134.26.178',
    destination_ip: '192.168.31.10',
    timestamp: new Date('2025-04-27T06:12:46').toISOString(),
    detection_source: 'SNORT'
  },
  {
    id: 2,
    alert_type: 'BRUTE_FORCE',
    severity: 'HIGH',
    description: 'Multiple failed SSH login attempts detected from single IP. Possible brute force attack targeting root account.',
    source_ip: '89.123.45.67',
    destination_ip: '192.168.31.10',
    timestamp: new Date('2025-04-27T06:13:46').toISOString(),
    detection_source: 'SNORT'
  },
  {
    id: 3,
    alert_type: 'MALWARE',
    severity: 'HIGH',
    description: 'Suspicious outbound connection detected to known C&C server. Possible malware communication attempt.',
    source_ip: '192.168.1.15',
    destination_ip: '185.147.83.44',
    timestamp: new Date('2025-04-27T06:13:56').toISOString(),
    detection_source: 'SNORT'
  },
  {
    id: 4,
    alert_type: 'NETWORK_INTRUSION',
    severity: 'MEDIUM',
    description: 'Unusual port scanning activity detected. Sequential TCP port scan from external IP.',
    source_ip: '77.89.12.144',
    destination_ip: '192.168.31.10',
    timestamp: new Date('2025-04-27T06:14:16').toISOString(),
    detection_source: 'SNORT'
  },
  {
    id: 5,
    alert_type: 'NETWORK_INTRUSION',
    severity: 'LOW',
    description: 'HTTP request containing SQL injection pattern detected. Possible web application attack attempt.',
    source_ip: '176.32.45.89',
    destination_ip: '192.168.31.10',
    timestamp: new Date('2025-04-27T06:14:26').toISOString(),
    detection_source: 'SNORT'
  }
];
