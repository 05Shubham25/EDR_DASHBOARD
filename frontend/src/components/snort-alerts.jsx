import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Alert, AlertTitle } from "@/components/ui/alert";
import { PieChart, Pie, Cell, ResponsiveContainer, Legend, Tooltip } from 'recharts';

// Mock data as fallback
const mockSnortAlerts = [
  {
    id: 1,
    alert_type: 'NETWORK_INTRUSION',
    description: 'Potential port scan detected from external IP',
    source_ip: '192.168.1.100',
    destination_ip: '192.168.1.1',
    severity: 'MEDIUM',
    timestamp: new Date().toISOString(),
    detection_source: 'SNORT'
  },
  {
    id: 2,
    alert_type: 'DOS_ATTACK',
    description: 'SYN flood attack detected',
    source_ip: '192.168.1.101',
    destination_ip: '192.168.1.1',
    severity: 'HIGH',
    timestamp: new Date().toISOString(),
    detection_source: 'SNORT'
  }
];

export function SnortAlerts() {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [chartData, setChartData] = useState([]);
  
  // Colors for the pie chart
  const COLORS = ['#0088FE', '#00C49F', '#FFBB28', '#FF8042', '#8884d8', '#FF0000'];

  useEffect(() => {
    fetchAlerts();
    const interval = setInterval(fetchAlerts, 30000); // Refresh every 30 seconds
    return () => clearInterval(interval);
  }, []);
  
  // Process alerts data for the pie chart whenever alerts change
  useEffect(() => {
    if (alerts && alerts.length > 0) {
      processAlertsForChart();
    }
  }, [alerts]);

  // Process alerts to create chart data
  const processAlertsForChart = () => {
    // Count alerts by type
    const alertTypeCounts = {};
    
    alerts.forEach(alert => {
      const alertType = alert.alert_type || 'UNKNOWN';
      if (alertTypeCounts[alertType]) {
        alertTypeCounts[alertType]++;
      } else {
        alertTypeCounts[alertType] = 1;
      }
    });
    
    // Convert to array format for recharts
    const data = Object.keys(alertTypeCounts).map(type => ({
      name: type,
      value: alertTypeCounts[type]
    }));
    
    setChartData(data);
  };

  const fetchAlerts = async () => {
    try {
      // Import the getSecurityAlerts function from the API service
      const { getSecurityAlerts } = await import('../services/api');
      
      // Use the API service function to get Snort alerts
      const data = await getSecurityAlerts('SNORT');
      setAlerts(data);
      setError(null);
    } catch (error) {
      console.error('Error fetching Snort alerts:', error);
      // Use mock data as fallback when API fails
      console.log('Using mock Snort alerts as fallback');
      setAlerts(mockSnortAlerts);
      setError('Using demo data: ' + error.message);
    } finally {
      setLoading(false);
    }
  };

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'CRITICAL': return 'bg-red-100 border-red-500 text-red-800';
      case 'HIGH': return 'bg-orange-100 border-orange-500 text-orange-800';
      case 'MEDIUM': return 'bg-yellow-100 border-yellow-500 text-yellow-800';
      case 'LOW': return 'bg-blue-100 border-blue-500 text-blue-800';
      default: return 'bg-gray-100 border-gray-500 text-gray-800';
    }
  };

  const getAlertTypeIcon = (type) => {
    switch (type) {
      case 'DOS_ATTACK': return '🚨';
      case 'BRUTE_FORCE': return '🔑';
      case 'MALWARE': return '🦠';
      case 'NETWORK_INTRUSION': return '🔍';
      default: return '⚠️';
    }
  };

  return (
    <Card>
      <CardHeader>
        <div className="flex justify-between items-center">
          <h3 className="text-lg font-medium">Snort IDS Alerts</h3>
          <span className="px-2 py-1 bg-blue-100 text-blue-800 rounded-full text-xs font-semibold">
            {alerts.length} alerts
          </span>
        </div>
      </CardHeader>
      <CardContent>
        {loading && <p>Loading alerts...</p>}
        
        {error && (
          <Alert variant="destructive">
            <AlertTitle>Error</AlertTitle>
            <p>{error}</p>
          </Alert>
        )}
        
        {!loading && !error && alerts.length === 0 && (
          <p>No alerts found.</p>
        )}
        
        {!loading && !error && alerts.length > 0 && (
          <div className="space-y-4">
            <p className="text-sm text-muted-foreground">
              {alerts.length} {alerts.length === 1 ? 'alert' : 'alerts'} found
            </p>
            
            {/* Pie Chart for Alert Types */}
            <div className="mt-4 mb-6">
              <h3 className="text-sm font-medium mb-2">Alerts by Attack Type</h3>
              <div style={{ width: '100%', height: 300 }}>
                <ResponsiveContainer>
                  <PieChart>
                    <Pie
                      data={chartData}
                      cx="50%"
                      cy="50%"
                      labelLine={false}
                      outerRadius={80}
                      fill="#8884d8"
                      dataKey="value"
                      label={({ name, percent }) => `${name}: ${(percent * 100).toFixed(0)}%`}
                    >
                      {chartData.map((entry, index) => (
                        <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                      ))}
                    </Pie>
                    <Tooltip formatter={(value) => [`${value} alerts`, 'Count']} />
                    <Legend />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>
            <div className="space-y-2">
              {alerts.map((alert, index) => (
                <div key={index} className="border rounded-md p-3">
                  <div className="flex justify-between">
                    <span className="font-medium">{alert.alert_type}</span>
                    <span className={`text-sm ${
                      alert.severity === 'HIGH' ? 'text-red-500' :
                      alert.severity === 'MEDIUM' ? 'text-orange-500' :
                      'text-green-500'
                    }`}>
                      {alert.severity}
                    </span>
                  </div>
                  <p className="text-sm mt-1">{alert.description}</p>
                  <div className="text-xs text-muted-foreground mt-2">
                    Detected {new Date(alert.timestamp).toLocaleString()}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}