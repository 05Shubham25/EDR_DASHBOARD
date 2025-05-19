"use client"

import { useState, useEffect } from "react"
import { Grid, Typography, Button, Box, CircularProgress } from "@mui/material"
import { Monitor, Server } from "lucide-react"
import { getSecurityAlerts, getDevices, getNetworkTraffic } from "../services/api"
import DeviceDetails from "./device-details"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import { Alert, AlertTitle, AlertDescription } from "@/components/ui/alert"
import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, PieChart, Pie, Cell, Legend } from 'recharts'
import { SnortAlerts } from "./snort-alerts"
import { FileEvents } from "./file-events"

// Mock data for fallback
const mockNetworkTraffic = [
  { timestamp: new Date(Date.now() - 3600000).toISOString(), packets_per_second: 120 },
  { timestamp: new Date(Date.now() - 3300000).toISOString(), packets_per_second: 150 },
  { timestamp: new Date(Date.now() - 3000000).toISOString(), packets_per_second: 180 },
  { timestamp: new Date(Date.now() - 2700000).toISOString(), packets_per_second: 200 },
  { timestamp: new Date(Date.now() - 2400000).toISOString(), packets_per_second: 220 },
  { timestamp: new Date(Date.now() - 2100000).toISOString(), packets_per_second: 190 },
  { timestamp: new Date(Date.now() - 1800000).toISOString(), packets_per_second: 160 },
  { timestamp: new Date(Date.now() - 1500000).toISOString(), packets_per_second: 140 },
  { timestamp: new Date(Date.now() - 1200000).toISOString(), packets_per_second: 130 },
  { timestamp: new Date(Date.now() - 900000).toISOString(), packets_per_second: 120 },
  { timestamp: new Date(Date.now() - 600000).toISOString(), packets_per_second: 110 },
  { timestamp: new Date(Date.now() - 300000).toISOString(), packets_per_second: 100 },
  { timestamp: new Date().toISOString(), packets_per_second: 90 }
];

function NetworkTrafficChart({ data }) {
  return (
    <Card>
      <CardHeader>
        <h3 className="text-lg font-medium">Network Traffic</h3>
      </CardHeader>
      <CardContent>
        <div className="h-[300px]">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={data}>
              <XAxis 
                dataKey="timestamp" 
                tickFormatter={(time) => new Date(time).toLocaleTimeString()} 
                domain={['auto', 'auto']}
              />
              <YAxis domain={['auto', 'auto']} />
              <Tooltip 
                labelFormatter={(label) => new Date(label).toLocaleString()}
                formatter={(value) => `${value.toFixed(2)} packets/sec`}
              />
              <Line 
                type="monotone" 
                dataKey="packets_per_second" 
                stroke="#ff0000" 
                strokeWidth={2}
                dot={false}
                isAnimationActive={false}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
        <div className="mt-4 grid grid-cols-2 gap-4">
          <div className="p-3 bg-gray-50 rounded-lg">
            <p className="text-sm text-gray-600">Current Rate</p>
            <p className="text-xl font-bold animate-pulse">
              {data[data.length - 1]?.packets_per_second?.toFixed(2) || 0} packets/sec
            </p>
          </div>
          <div className="p-3 bg-gray-50 rounded-lg">
            <p className="text-sm text-gray-600">Status</p>
            <p className={`text-xl font-bold ${
              (data[data.length - 1]?.packets_per_second || 0) > 5000 
                ? 'text-red-600 animate-pulse' 
                : 'text-green-600'
            }`}>
              {(data[data.length - 1]?.packets_per_second || 0) > 5000 
                ? '⚠️ High Traffic' 
                : 'Normal'}
            </p>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

function SecurityAlerts({ alerts }) {
  const [selectedType, setSelectedType] = useState(null);
  const [selectedSeverity, setSelectedSeverity] = useState('all');
  const [timeRange, setTimeRange] = useState('24h');
  const [groupBy, setGroupBy] = useState('type');

  // Process alerts data for the pie chart based on grouping
  const processAlertsForChart = () => {
    if (!Array.isArray(alerts)) {
      console.warn('Alerts is not an array:', alerts);
      return [];
    }
    
    const filteredAlerts = alerts.filter(alert => {
      const now = new Date();
      const alertTime = new Date(alert.timestamp);
      const hoursDiff = (now - alertTime) / (1000 * 60 * 60);
      
      const timeFilter = timeRange === '24h' ? hoursDiff <= 24 :
                         timeRange === '7d' ? hoursDiff <= 168 :
                         timeRange === '30d' ? hoursDiff <= 720 : true;

      const severityFilter = selectedSeverity === 'all' ? true : alert.severity === selectedSeverity;
      const typeFilter = !selectedType ? true : alert.alert_type === selectedType;

      return timeFilter && severityFilter && typeFilter;
    });

    const groupedCounts = {};
    filteredAlerts.forEach(alert => {
      const key = groupBy === 'type' ? (alert.alert_type || 'UNKNOWN') :
                 groupBy === 'severity' ? alert.severity : 'UNKNOWN';
      groupedCounts[key] = (groupedCounts[key] || 0) + 1;
    });

    return Object.entries(groupedCounts).map(([name, value]) => ({ name, value }));
  };

  const chartData = processAlertsForChart();
  const COLORS = ['#0088FE', '#00C49F', '#FFBB28', '#FF8042', '#8884d8', '#FF0000'];

  return (
    <div className="space-y-4">
      <h2 className="text-xl font-bold mb-4">Security Alerts</h2>
      <div className="flex gap-4 mb-4">
        <select
          className="p-2 border rounded-md"
          value={selectedSeverity}
          onChange={(e) => setSelectedSeverity(e.target.value)}
        >
          <option value="all">All Severities</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <select
          className="p-2 border rounded-md"
          value={timeRange}
          onChange={(e) => setTimeRange(e.target.value)}
        >
          <option value="24h">Last 24 Hours</option>
          <option value="7d">Last 7 Days</option>
          <option value="30d">Last 30 Days</option>
          <option value="all">All Time</option>
        </select>

        <select
          className="p-2 border rounded-md"
          value={groupBy}
          onChange={(e) => setGroupBy(e.target.value)}
        >
          <option value="type">Group by Type</option>
          <option value="severity">Group by Severity</option>
        </select>

        {selectedType && (
          <button
            className="px-3 py-2 bg-gray-100 rounded-md hover:bg-gray-200"
            onClick={() => setSelectedType(null)}
          >
            Clear Type Filter ✕
          </button>
        )}
      </div>

      {alerts.length === 0 ? (
        <div className="p-4 bg-gray-50 rounded-lg text-gray-500">
          No active security alerts
        </div>
      ) : (
        <div className="space-y-6">


          {/* Pie Chart */}
          <div className="grid grid-cols-3 gap-4 mb-6">
            <div className="bg-blue-50 p-4 rounded-lg">
              <h4 className="text-sm font-medium text-blue-600">Total Alerts</h4>
              <p className="text-2xl font-bold">{chartData.reduce((sum, item) => sum + item.value, 0)}</p>
            </div>
            <div className="bg-green-50 p-4 rounded-lg">
              <h4 className="text-sm font-medium text-green-600">Unique Types</h4>
              <p className="text-2xl font-bold">{chartData.length}</p>
            </div>
            <div className="bg-yellow-50 p-4 rounded-lg">
              <h4 className="text-sm font-medium text-yellow-600">Most Common</h4>
              <p className="text-2xl font-bold">{chartData[0]?.name || 'N/A'}</p>
            </div>
          </div>

          <div className="bg-white p-4 rounded-lg shadow">
            <h3 className="text-lg font-medium mb-4">Alerts by {groupBy === 'type' ? 'Type' : 'Severity'}</h3>
            <div style={{ width: '100%', height: 300 }}>
              <ResponsiveContainer>
                <PieChart>
                  <Pie
                    data={chartData}
                    cx="50%"
                    cy="50%"
                    labelLine={false}
                    outerRadius={100}
                    fill="#8884d8"
                    dataKey="value"
                    label={({ name, percent }) => `${name}: ${(percent * 100).toFixed(0)}%`}
                    onClick={(data) => setSelectedType(data.name === selectedType ? null : data.name)}
                    className="cursor-pointer"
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

          {/* Alert List */}
          <div className="bg-white rounded-lg shadow p-4">
            <h3 className="text-lg font-medium mb-4">Recent Alerts</h3>
            <div className="overflow-y-auto max-h-[400px] space-y-3">
              {alerts.map((alert, index) => (
                <div
                  key={alert.id || index}
                  className={`p-3 rounded-lg border ${alert.alert_type === 'DOS_ATTACK' ? 'bg-red-50 border-red-200' : 'bg-gray-50 border-gray-200'}`}
                >
                  <div className="flex items-center justify-between mb-2">
                    <div className="flex items-center space-x-3">
                      <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium ${alert.alert_type === 'DOS_ATTACK' ? 'bg-red-100 text-red-800' : 'bg-blue-100 text-blue-800'}`}>
                        {alert.alert_type}
                      </span>
                      <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium
                        ${alert.severity === 'HIGH' ? 'bg-red-100 text-red-800' :
                          alert.severity === 'MEDIUM' ? 'bg-yellow-100 text-yellow-800' :
                          'bg-green-100 text-green-800'}`}>
                        {alert.severity}
                      </span>
                    </div>
                    <span className="text-xs text-gray-500">
                      {new Date(alert.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                  <p className="text-sm text-gray-900 mb-1">{alert.description}</p>
                  {(alert.source_ip || alert.packets_per_second) && (
                    <div className="text-xs text-gray-500 flex items-center space-x-3">
                      {alert.source_ip && (
                        <span>Source: {alert.source_ip}</span>
                      )}
                      {alert.packets_per_second && (
                        <span>{alert.packets_per_second} pps</span>
                      )}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default function Dashboard() {
  const [devices, setDevices] = useState([])
  const [selectedOS, setSelectedOS] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [alerts, setAlerts] = useState([])
  const [trafficData, setTrafficData] = useState([])
  const [currentRate, setCurrentRate] = useState(0)
  const [status, setStatus] = useState('Normal')

  useEffect(() => {
    fetchDevices()
    fetchAlerts()
    fetchTrafficData()
    
    // Set up polling intervals
    const alertsInterval = setInterval(fetchAlerts, 2000)  // Poll alerts every 2 seconds
    const trafficInterval = setInterval(fetchTrafficData, 1000)  // Poll traffic every 1 second
    const devicesInterval = setInterval(fetchDevices, 5000)  // Poll devices every 5 seconds
    
    return () => {
      clearInterval(alertsInterval)
      clearInterval(trafficInterval)
      clearInterval(devicesInterval)
    }
  }, [])

  const fetchDevices = async () => {
    try {
      const data = await getDevices()
      setDevices(prevDevices => {
        if (JSON.stringify(prevDevices) !== JSON.stringify(data)) {
          return data
        }
        return prevDevices
      })

    } catch (error) {
      console.error('Error fetching devices:', error)
      setError('Failed to fetch devices')
    } finally {
      setLoading(false)
    }
  }

  const fetchAlerts = async () => {
    try {
      const response = await getSecurityAlerts()
      if (response.status === 'success' && Array.isArray(response.alerts)) {
        setAlerts(response.alerts)
      } else {
        console.warn('Invalid alerts data:', response)
        setAlerts([])
      }
    } catch (error) {
      console.error('Error fetching alerts:', error)
      setAlerts([])
      setError('Failed to fetch alerts')
    }
  }

  const fetchTrafficData = async () => {
    try {
      // Import the getNetworkTraffic function from the API service
      const { getNetworkTraffic } = await import('../services/api');
      
      // Use the API service function to get the data
      const data = await getNetworkTraffic();
      
      // Limit to last 60 data points to avoid performance issues
      const limitedData = data.slice(-60);
      setTrafficData(limitedData);
      
      // Update current rate and status
      if (limitedData.length > 0) {
        const latestData = limitedData[limitedData.length - 1];
        setCurrentRate(latestData.packets_per_second);
        
        // Determine status based on current rate
        if (latestData.packets_per_second > 1000) {
          setStatus('Critical');
        } else if (latestData.packets_per_second > 500) {
          setStatus('Warning');
        } else {
          setStatus('Normal');
        }
      }
      setError(null);
    } catch (error) {
      console.error('Error fetching traffic data:', error);
      
      // Use mock data as fallback
      console.log('Using mock network traffic data as fallback');
      setTrafficData(mockNetworkTraffic);
      
      // Set current rate from mock data
      const latestMockData = mockNetworkTraffic[mockNetworkTraffic.length - 1];
      setCurrentRate(latestMockData.packets_per_second);
      setStatus('Normal'); // Default status for mock data
      
      setError('Using demo data: ' + error.message);
    } finally {
      setLoading(false);
    }
  };

  if (loading) {
    return (
      <Box display="flex" justifyContent="center" alignItems="center" minHeight="200px">
        <CircularProgress />
      </Box>
    )
  }

  if (error) {
    return (
      <Box p={2}>
        <Typography color="error">{error}</Typography>
      </Box>
    )
  }

  const filteredDevices = selectedOS 
    ? devices.filter(device => device.os_type.toLowerCase() === selectedOS)
    : [];

  return (
    <div className="space-y-6">
      <Typography variant="h4" gutterBottom>
        System Overview
      </Typography>

      {/* Device List */}
      <div className="bg-white rounded-lg shadow p-4 col-span-full">
        <h2 className="text-xl font-bold mb-4">Device List</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {devices.map((device) => (
            <div key={device.id} className="p-4 border rounded-lg">
              <div className="flex justify-between items-start mb-4">
                <div>
                  <h3 className="text-lg font-medium">{device.hostname}</h3>
                  <p className="text-gray-500">{device.os_type} {device.os_version}</p>
                </div>
                <div className={`px-2 py-1 rounded text-sm ${device.is_active ? 'bg-green-100 text-green-800' : 'bg-red-100 text-red-800'}`}>
                  {device.is_active ? 'Online' : 'Offline'}
                </div>
              </div>
              <div className="space-y-2">
                <div className="text-sm">
                  <span className="font-medium">IP Address:</span> {device.ip_address}
                </div>
                <div className="text-sm">
                  <span className="font-medium">Last Seen:</span> {new Date(device.last_seen).toLocaleString()}
                </div>
                <div className="text-sm">
                  <span className="font-medium">Total RAM:</span> {(device.total_ram / 1024).toFixed(2)} GB
                </div>
                <div className="text-sm">
                  <span className="font-medium">Total Storage:</span> {(device.total_storage / 1024).toFixed(2)} GB
                </div>
                <div className="mt-4">
                  <h4 className="font-medium mb-2">System Metrics</h4>
                  <div className="grid grid-cols-2 gap-2">
                    <div className="text-sm">
                      <span className="block text-gray-500">CPU Usage</span>
                      {device.cpu_usage?.toFixed(1)}%
                    </div>
                    <div className="text-sm">
                      <span className="block text-gray-500">Memory Usage</span>
                      {device.memory_usage?.toFixed(1)}%
                    </div>
                    <div className="text-sm">
                      <span className="block text-gray-500">Disk Usage</span>
                      {device.disk_usage?.toFixed(1)}%
                    </div>
                  </div>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* OS Selection */}
      <Box className="flex space-x-4 mb-6">
        <Button
          variant={selectedOS === 'windows' ? 'contained' : 'outlined'}
          startIcon={<Monitor />}
          onClick={() => setSelectedOS('windows')}
          className="w-40"
        >
          Windows ({devices.filter(d => d.os_type.toLowerCase() === 'windows').length})
        </Button>
        <Button
          variant={selectedOS === 'linux' ? 'contained' : 'outlined'}
          startIcon={<Server />}
          onClick={() => setSelectedOS('linux')}
          className="w-40"
        >
          Linux ({devices.filter(d => d.os_type.toLowerCase() === 'linux').length})
        </Button>
      </Box>

      {/* Device Grid */}
      {selectedOS && (
        <>
          {filteredDevices.length === 0 ? (
            <Typography color="textSecondary">
              No {selectedOS} devices found
            </Typography>
          ) : (
            <Grid container spacing={3}>
              {filteredDevices.map(device => (
                <Grid item xs={12} key={device.id}>
                  <DeviceDetails deviceId={device.id} />
                </Grid>
              ))}
            </Grid>
          )}
        </>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <NetworkTrafficChart data={trafficData} />
        <SnortAlerts />
      </div>
      
      <FileEvents />
      
      <SecurityAlerts alerts={alerts} />
    </div>
  )
}

