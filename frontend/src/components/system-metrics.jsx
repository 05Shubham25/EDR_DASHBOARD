import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { getLatestDeviceMetrics } from '@/services/api';

export function SystemMetrics({ deviceId }) {
  const [metrics, setMetrics] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    fetchMetrics();
    const interval = setInterval(fetchMetrics, 10000);
    return () => clearInterval(interval);
  }, [deviceId]);

  const fetchMetrics = async () => {
    try {
      setLoading(true);
      const data = await getLatestDeviceMetrics(deviceId);
      setMetrics(data);
      setError(null);
    } catch (error) {
      console.error('Error fetching metrics:', error);
      setError('Failed to fetch metrics');
    } finally {
      setLoading(false);
    }
  };

  const formatBytes = (bytes, decimals = 2) => {
    if (bytes === 0) return '0 Bytes';
    
    const k = 1024;
    const dm = decimals < 0 ? 0 : decimals;
    const sizes = ['Bytes', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB', 'ZB', 'YB'];
    
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    
    return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + ' ' + sizes[i];
  };

  return (
    <Card>
      <CardHeader>
        <h3 className="text-lg font-medium">System Metrics</h3>
      </CardHeader>
      <CardContent>
        {loading ? (
          <div className="flex justify-center py-4">
            <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-gray-900"></div>
          </div>
        ) : error ? (
          <div className="text-red-500">{error}</div>
        ) : metrics ? (
          <div className="space-y-6">
            <div>
              <div className="flex justify-between mb-1">
                <span>CPU Usage</span>
                <span>{metrics.cpu_usage.toFixed(1)}%</span>
              </div>
              <Progress value={metrics.cpu_usage} className={metrics.cpu_usage > 80 ? "bg-red-200" : ""} />
              {metrics.detailed_metrics?.cpu && (
                <div className="mt-2 grid grid-cols-2 gap-2 text-sm text-gray-600">
                  <div>Cores: {metrics.detailed_metrics.cpu.count}</div>
                  <div>Frequency: {metrics.detailed_metrics.cpu.frequency_mhz.toFixed(0)} MHz</div>
                  <div>Load (1m): {metrics.detailed_metrics.cpu.load_avg_1min.toFixed(2)}</div>
                  <div>Load (5m): {metrics.detailed_metrics.cpu.load_avg_5min.toFixed(2)}</div>
                </div>
              )}
            </div>
            
            <div>
              <div className="flex justify-between mb-1">
                <span>Memory Usage</span>
                <span>{metrics.memory_usage.toFixed(1)}%</span>
              </div>
              <Progress value={metrics.memory_usage} className={metrics.memory_usage > 80 ? "bg-red-200" : ""} />
              {metrics.detailed_metrics?.memory && (
                <div className="mt-2 grid grid-cols-2 gap-2 text-sm text-gray-600">
                  <div>Total: {metrics.detailed_metrics.memory.total_gb.toFixed(2)} GB</div>
                  <div>Used: {metrics.detailed_metrics.memory.used_gb.toFixed(2)} GB</div>
                </div>
              )}
            </div>
            
            <div>
              <div className="flex justify-between mb-1">
                <span>Disk Usage</span>
                <span>{metrics.disk_usage.toFixed(1)}%</span>
              </div>
              <Progress value={metrics.disk_usage} className={metrics.disk_usage > 90 ? "bg-red-200" : ""} />
              {metrics.detailed_metrics?.disk && (
                <div className="mt-2 grid grid-cols-2 gap-2 text-sm text-gray-600">
                  <div>Total: {metrics.detailed_metrics.disk.total_gb.toFixed(2)} GB</div>
                  <div>Used: {metrics.detailed_metrics.disk.used_gb.toFixed(2)} GB</div>
                </div>
              )}
            </div>
            
            {/* <div className="grid grid-cols-2 gap-4">
              <div className="p-3 bg-gray-50 rounded-lg">
                <p className="text-sm text-gray-600">Network In</p>
                <p className="text-xl font-bold">
                  {formatBytes(metrics.network_in)}/s
                </p>
              </div>
              <div className="p-3 bg-gray-50 rounded-lg">
                <p className="text-sm text-gray-600">Network Out</p>
                <p className="text-xl font-bold">
                  {formatBytes(metrics.network_out)}/s
                </p>
              </div>
            </div> */}
            
            {metrics.detailed_metrics?.system && (
              <div className="mt-4 p-3 bg-gray-50 rounded-lg">
                <p className="text-sm text-gray-600">System Info</p>
                <div className="grid grid-cols-2 gap-2 text-sm mt-2">
                  <div>Processes: {metrics.detailed_metrics.system.process_count}</div>
                  <div>Boot Time: {new Date(metrics.detailed_metrics.system.boot_time).toLocaleString()}</div>
                </div>
              </div>
            )}
          </div>
        ) : (
          <div className="text-center py-4 text-gray-500">
            No metrics available
          </div>
        )}
      </CardContent>
    </Card>
  );
} 