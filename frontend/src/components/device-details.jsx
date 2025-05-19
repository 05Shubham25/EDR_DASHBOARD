"use client"

import { useState, useEffect } from 'react'
import { Grid, Typography, Box, CircularProgress, Accordion, AccordionSummary, AccordionDetails, Chip } from "@mui/material"
import { Cpu, HardDrive, Network, FileText, ChevronDown } from "lucide-react"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import { Progress } from "@/components/ui/progress"
import { getSystemStats, getDeviceDetails } from '@/services/api'
import { ChartContainer, ChartLine } from "@/components/ui/chart"
import { SystemMetrics } from './system-metrics'
import { DeviceAnalysis } from './device-analysis'
import { AIAnalysisResults } from './ai-analysis-results'

function SimpleAlert({ variant = 'default', children }) {
  const variantClasses = {
    default: 'bg-gray-100 border-gray-200',
    destructive: 'bg-red-50 border-red-200 text-red-800',
    warning: 'bg-yellow-50 border-yellow-200 text-yellow-800',
    success: 'bg-green-50 border-green-200 text-green-800'
  }

  return (
    <div className={`p-4 rounded-lg border ${variantClasses[variant]}`}>
      {children}
    </div>
  )
}

function LogAnalysisSection({ analysis }) {
  if (!analysis) return null;
  
  return (
    <Card>
      <CardHeader>
        <h3 className="text-lg font-medium">Log Analysis (DeepSeek-R1)</h3>
      </CardHeader>
      <CardContent>
        <div className="grid grid-cols-2 gap-4 mb-4">
          <div className="p-3 bg-blue-50 rounded-lg text-center">
            <p className="text-sm text-gray-600">Total Logs</p>
            <p className="text-2xl font-bold">{analysis.total_logs || 0}</p>
          </div>
          <div className="p-3 bg-green-50 rounded-lg text-center">
            <p className="text-sm text-gray-600">Safe Logs</p>
            <p className="text-2xl font-bold text-green-600">{analysis.safe_logs || 0}</p>
          </div>
          <div className="p-3 bg-yellow-50 rounded-lg text-center">
            <p className="text-sm text-gray-600">Suspicious Logs</p>
            <p className="text-2xl font-bold text-yellow-600">{analysis.suspicious_logs || 0}</p>
          </div>
          <div className="p-3 bg-red-50 rounded-lg text-center">
            <p className="text-sm text-gray-600">Malicious Logs</p>
            <p className="text-2xl font-bold text-red-600">{analysis.malicious_logs || 0}</p>
          </div>
        </div>
        
        {analysis.analysis_by_type && Object.entries(analysis.analysis_by_type).map(([type, result]) => (
          <div key={type} className="mb-4 p-4 border rounded-lg">
            <h4 className="font-medium mb-2">{type} Logs Analysis</h4>
            <div className={`p-2 rounded mb-2 ${
              result.classification === 'malicious' ? 'bg-red-100' :
              result.classification === 'suspicious' ? 'bg-yellow-100' : 'bg-green-100'
            }`}>
              <p className="font-medium">Classification: {result.classification}</p>
              {result.risk_level && (
                <p>Risk Level: {result.risk_level}</p>
              )}
            </div>
            <p className="mb-2">{result.summary}</p>
            
            {result.suspicious_activities && result.suspicious_activities.length > 0 && (
              <div className="mb-2">
                <p className="font-medium">Suspicious Activities:</p>
                <ul className="list-disc pl-5">
                  {result.suspicious_activities.map((activity, i) => (
                    <li key={i}>{activity}</li>
                  ))}
                </ul>
              </div>
            )}
            
            {result.recommendations && result.recommendations.length > 0 && (
              <div>
                <p className="font-medium">Recommendations:</p>
                <ul className="list-disc pl-5">
                  {result.recommendations.map((rec, i) => (
                    <li key={i}>{rec}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

function SystemMetricsSection({ metrics }) {
  const latestMetrics = metrics.length > 0 ? metrics[0] : null;
  
  if (!latestMetrics) {
    return (
      <div className="p-4 bg-gray-50 rounded-lg text-gray-500">
        No metrics available
      </div>
    );
  }
  
  return (
    <div className="space-y-6">
      <h3 className="text-lg font-medium">System Metrics</h3>
      
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <Card>
          <CardHeader>
            <h3 className="text-lg font-medium">CPU Usage</h3>
          </CardHeader>
          <CardContent>
            <div className="flex items-center">
              <div className="w-full">
                <div className="h-4 bg-gray-200 rounded-full overflow-hidden">
                  <div 
                    className={`h-full rounded-full ${
                      latestMetrics.cpu_usage > 80 ? 'bg-red-500' : 
                      latestMetrics.cpu_usage > 60 ? 'bg-yellow-500' : 'bg-blue-500'
                    }`}
                    style={{ width: `${latestMetrics.cpu_usage}%` }}
                  />
                </div>
                <div className="mt-2 text-right font-medium">
                  {latestMetrics.cpu_usage}%
                </div>
              </div>
            </div>
            
            {latestMetrics.cpu_per_core && (
              <div className="mt-4">
                <p className="text-sm text-gray-600 mb-2">Per Core:</p>
                <div className="space-y-2">
                  {latestMetrics.cpu_per_core.map((usage, i) => (
                    <div key={i} className="flex items-center">
                      <span className="text-xs w-16">Core {i}</span>
                      <div className="flex-1 h-2 bg-gray-200 rounded-full overflow-hidden">
                        <div 
                          className="h-full bg-blue-400 rounded-full" 
                          style={{ width: `${usage}%` }}
                        />
                      </div>
                      <span className="text-xs ml-2 w-8">{usage}%</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
        
        <Card>
          <CardHeader>
            <h3 className="text-lg font-medium">RAM Usage</h3>
          </CardHeader>
          <CardContent>
            <div className="flex items-center">
              <div className="w-full">
                <div className="h-4 bg-gray-200 rounded-full overflow-hidden">
                  <div 
                    className={`h-full rounded-full ${
                      latestMetrics.memory_usage > 80 ? 'bg-red-500' : 
                      latestMetrics.memory_usage > 60 ? 'bg-yellow-500' : 'bg-green-500'
                    }`}
                    style={{ width: `${latestMetrics.memory_usage}%` }}
                  />
                </div>
                <div className="mt-2 text-right font-medium">
                  {latestMetrics.memory_usage}% used
                </div>
              </div>
            </div>
            
            <div className="mt-4 grid grid-cols-2 gap-2">
              <div className="p-2 bg-gray-50 rounded">
                <p className="text-xs text-gray-500">Used</p>
                <p className="font-medium">{latestMetrics.memory_used_gb?.toFixed(1) || 0} GB</p>
              </div>
              <div className="p-2 bg-gray-50 rounded">
                <p className="text-xs text-gray-500">Available</p>
                <p className="font-medium">{latestMetrics.memory_available_gb?.toFixed(1) || 0} GB</p>
              </div>
            </div>
          </CardContent>
        </Card>
        
        <Card>
          <CardHeader>
            <h3 className="text-lg font-medium">Storage Usage</h3>
          </CardHeader>
          <CardContent>
            <div className="flex items-center">
              <div className="w-full">
                <div className="h-4 bg-gray-200 rounded-full overflow-hidden">
                  <div 
                    className={`h-full rounded-full ${
                      latestMetrics.disk_usage > 85 ? 'bg-red-500' : 
                      latestMetrics.disk_usage > 70 ? 'bg-yellow-500' : 'bg-yellow-400'
                    }`}
                    style={{ width: `${latestMetrics.disk_usage}%` }}
                  />
                </div>
                <div className="mt-2 text-right font-medium">
                  {latestMetrics.disk_usage}% used
                </div>
              </div>
            </div>
            
            <div className="mt-4 grid grid-cols-2 gap-2">
              <div className="p-2 bg-gray-50 rounded">
                <p className="text-xs text-gray-500">Used</p>
                <p className="font-medium">{latestMetrics.disk_used_gb?.toFixed(1) || 0} GB</p>
              </div>
              <div className="p-2 bg-gray-50 rounded">
                <p className="text-xs text-gray-500">Free</p>
                <p className="font-medium">{latestMetrics.disk_free_gb?.toFixed(1) || 0} GB</p>
              </div>
            </div>
          </CardContent>
        </Card>
        
        <Card>
          <CardHeader>
            <h3 className="text-lg font-medium">Network Traffic</h3>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              <div className="flex justify-between">
                <span>In:</span>
                <span className="font-medium">{latestMetrics.network_in?.toFixed(2) || 0} KB/s</span>
              </div>
              <div className="flex justify-between">
                <span>Out:</span>
                <span className="font-medium">{latestMetrics.network_out?.toFixed(2) || 0} KB/s</span>
              </div>
            </div>
            
            {latestMetrics.top_processes && latestMetrics.top_processes.length > 0 && (
              <div className="mt-6">
                <h4 className="text-sm font-medium mb-2">Top Processes</h4>
                <div className="text-xs">
                  {latestMetrics.top_processes.map((proc, i) => (
                    <div key={i} className="flex justify-between py-1 border-b border-gray-100">
                      <span className="font-mono">{proc.name} ({proc.pid})</span>
                      <span>CPU: {proc.cpu_percent?.toFixed(1)}%</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

export default function DeviceDetails({ deviceId }) {
  const [device, setDevice] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  useEffect(() => {
    if (deviceId) {
      fetchDeviceDetails()
    }
  }, [deviceId])

  const fetchDeviceDetails = async () => {
    try {
      setLoading(true)
      const data = await getDeviceDetails(deviceId)
      setDevice(data)
      setError(null)
    } catch (error) {
      console.error('Error fetching device details:', error)
      setError('Failed to load device details')
    } finally {
      setLoading(false)
    }
  }

  if (loading) {
    return (
      <Box display="flex" justifyContent="center" alignItems="center" minHeight="200px">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-gray-900"></div>
      </Box>
    )
  }

  if (error) {
    return (
      <Card>
        <CardContent>
          <Typography color="error">{error}</Typography>
        </CardContent>
      </Card>
    )
  }

  if (!device) {
    return (
      <Card>
        <CardContent>
          <Typography>No device information available</Typography>
        </CardContent>
      </Card>
    )
  }

  const metrics = device.metrics || []
  const analysis = device.analysis || {}

  return (
    <Card>
      <CardHeader>
        <div className="flex justify-between items-center">
          <h2 className="text-xl font-bold">{device.hostname}</h2>
          <Chip 
            label={device.is_active ? 'Online' : 'Offline'} 
            color={device.is_active ? 'success' : 'error'} 
            size="small" 
          />
        </div>
      </CardHeader>
      <CardContent>
        <Grid container spacing={3}>
          <Grid item xs={12} md={6}>
            <div className="space-y-4">
              <div>
                <Typography variant="subtitle2" color="textSecondary">
                  Operating System
                </Typography>
                <Typography>
                  {device.os_type} {device.os_version}
                </Typography>
              </div>
              
              <div>
                <Typography variant="subtitle2" color="textSecondary">
                  IP Address
                </Typography>
                <Typography>{device.ip_address}</Typography>
              </div>
              
              <div>
                <Typography variant="subtitle2" color="textSecondary">
                  Last Seen
                </Typography>
                <Typography>
                  {new Date(device.last_seen).toLocaleString()}
                </Typography>
              </div>
            </div>
          </Grid>
          
          <Grid item xs={12} md={6}>
            <div className="space-y-4">
              <div>
                <Typography variant="subtitle2" color="textSecondary">
                  Total RAM
                </Typography>
                <Typography>{device.total_ram.toFixed(2)} GB</Typography>
              </div>
              
              <div>
                <Typography variant="subtitle2" color="textSecondary">
                  Total Storage
                </Typography>
                <Typography>{device.total_storage.toFixed(2)} GB</Typography>
              </div>
              
              <div>
                <Typography variant="subtitle2" color="textSecondary">
                  Registered Since
                </Typography>
                <Typography>
                  {new Date(device.created_at).toLocaleDateString()}
                </Typography>
              </div>
            </div>
          </Grid>
        </Grid>
        
        <div className="mt-8 grid grid-cols-1 gap-6">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <SystemMetrics deviceId={deviceId} />
            <DeviceAnalysis deviceId={deviceId} />
          </div>
          
          <AIAnalysisResults deviceId={deviceId} />
        </div>
      </CardContent>
    </Card>
  )
}

