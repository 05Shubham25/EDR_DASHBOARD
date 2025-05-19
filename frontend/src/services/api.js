// API service for EDR frontend

// Use relative URLs to avoid CORS issues
const API_BASE_URL = '/api';

// Helper function for making API requests
const apiRequest = async (endpoint, options = {}) => {
    const url = `${API_BASE_URL}${endpoint}`;
    const defaultOptions = {
        headers: {
            'Content-Type': 'application/json',
        },
        credentials: 'include', // For cookies/sessions if needed
    };

    try {
        const response = await fetch(url, { ...defaultOptions, ...options });
        if (!response.ok) {
            throw new Error(`API error: ${response.status}`);
        }
        return await response.json();
    } catch (error) {
        console.error(`API request failed for ${endpoint}:`, error);
        throw error;
    }
};

// Device endpoints
export const getDevices = async () => {
    try {
        const devices = await apiRequest('/devices/');
        // For each device, fetch its latest metrics
        const devicesWithMetrics = await Promise.all(devices.map(async (device) => {
            try {
                const stats = await apiRequest(`/system-stats/${device.id}/`);
                return {
                    ...device,
                    ...stats.metrics,
                    last_seen: stats.device.last_seen,
                    total_ram: stats.device.total_ram,
                    total_storage: stats.device.total_storage,
                    os_version: stats.device.os_version
                };
            } catch (error) {
                console.error(`Error fetching metrics for device ${device.id}:`, error);
                return device;
            }
        }));
        return devicesWithMetrics;
    } catch (error) {
        console.error('Error fetching devices:', error);
        return []; // Return empty array as fallback
    }
};

export const getDeviceDetails = async (deviceId) => {
    try {
        return await apiRequest(`/devices/${deviceId}/`);
    } catch (error) {
        console.error(`Error fetching device details for ID ${deviceId}:`, error);
        // Return a default object to prevent rendering errors
        return {
            hostname: 'Unknown Device',
            os_type: 'Unknown',
            os_version: '',
            ip_address: 'N/A',
            is_active: false,
            total_ram: 0,
            total_storage: 0,
            created_at: new Date().toISOString(),
            last_seen: new Date().toISOString()
        };
    }
};

// System metrics endpoints
export const getSystemStats = async (deviceId) => {
    try {
        return await apiRequest(`/system-stats/${deviceId}/`);
    } catch (error) {
        console.error('Error fetching system stats:', error);
        return {}; // Return empty object as fallback
    }
};

export const getDeviceMetrics = async (deviceId) => {
    try {
        return await apiRequest(`/devices/${deviceId}/metrics/`);
    } catch (error) {
        console.error('Error fetching device metrics:', error);
        return [];
    }
};

export const getDeviceEvents = async (deviceId) => {
    try {
        return await apiRequest(`/devices/${deviceId}/events/`);
    } catch (error) {
        console.error('Error fetching device events:', error);
        return [];
    }
};

// Analysis endpoints
export const analyzeDevice = async (deviceId) => {
    try {
        // Use the correct endpoint for device analysis based on the Django backend
        return await apiRequest(`/deepseek-device-analysis/`, {
            method: 'POST',
            body: JSON.stringify({ device_id: deviceId })
        });
    } catch (error) {
        console.error('Error analyzing device:', error);
        // Return a default analysis object
        return {
            threat_level: 'MEDIUM',
            analysis_summary: 'Unable to perform analysis. Using default values.',
            recommendations: ['Check server connectivity', 'Verify API endpoints']
        };
    }
};

// Add these functions to your api.js file

export const getLatestDeviceMetrics = async (deviceId) => {
    try {
        return await apiRequest(`/devices/${deviceId}/latest-metrics/`);
    } catch (error) {
        console.error('Error fetching latest device metrics:', error);
        // Return default metrics to prevent rendering errors
        return {
            cpu_usage: 0,
            memory_usage: 0,
            disk_usage: 0,
            network_traffic: 0,
            timestamp: new Date().toISOString()
        };
    }
};

export const getSecurityAlerts = async (source = null) => {
    try {
        let url = '/security-alerts/';
        if (source) {
            url += `?detection_source=${source}`;
        }
        return await apiRequest(url);
    } catch (error) {
        console.error('Error fetching security alerts:', error);
        return [];
    }
};

export const getFileEvents = async (filter = null) => {
  try {
    // First, get regular file events
    let url = '/file-events/';
    if (filter) {
      url += `?${filter}`;
    }
    const fileEventsResponse = await apiRequest(url);
    
    // Then, get file monitor logs from our dedicated endpoint
    const fileMonitorLogsResponse = await apiRequest('/file-monitor-logs/?hours=48');
    
    // Get file monitor logs - these are already formatted as file events
    let fileMonitorEvents = [];
    if (fileMonitorLogsResponse && fileMonitorLogsResponse.status === 'success' && fileMonitorLogsResponse.logs) {
      fileMonitorEvents = fileMonitorLogsResponse.logs;
    }
    
    // Combine both types of events
    const allEvents = [
      ...(fileEventsResponse.events || []),
      ...fileMonitorEvents
    ];
    
    // Apply filtering if needed
    let filteredEvents = allEvents;
    if (filter) {
      if (filter.includes('is_suspicious=true')) {
        filteredEvents = allEvents.filter(event => event.is_suspicious);
      } else if (filter.includes('event_type=')) {
        const eventType = filter.split('=')[1];
        filteredEvents = allEvents.filter(event => event.event_type === eventType);
      }
    }
    
    // Sort by timestamp (newest first)
    filteredEvents.sort((a, b) => {
      return new Date(b.timestamp) - new Date(a.timestamp);
    });
    
    return {
      status: 'success',
      events: filteredEvents
    };
  } catch (error) {
    console.error('Error fetching file events:', error);
    return { status: 'error', events: [] };
  }
};

export const getAIAnalysisResults = async (deviceId) => {
    try {
        return await apiRequest(`/devices/${deviceId}/ai-analysis/`);
    } catch (error) {
        console.error('Error fetching AI analysis results:', error);
        return [];
    }
};

export const getNetworkTraffic = async () => {
    try {
        return await apiRequest('/network-traffic/');
    } catch (error) {
        console.error('Error fetching network traffic:', error);
        return [];
    }
};

// Additional utility functions can be added here

// Example: Function to format timestamps for display
export const formatTimestamp = (timestamp) => {
    if (!timestamp) return 'N/A';
    const date = new Date(timestamp);
    return date.toLocaleString();
};