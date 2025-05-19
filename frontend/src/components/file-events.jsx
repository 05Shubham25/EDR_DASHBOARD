import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Alert, AlertTitle } from "@/components/ui/alert";
import { getFileEvents } from "../services/api";

// Mock data as fallback
const mockFileEvents = [
  {
    id: 1,
    device_id: 1,
    device_name: 'server-01',
    timestamp: new Date().toISOString(),
    event_type: 'CREATED',
    is_directory: false,
    path: '/etc/passwd',
    file_type: 'txt',
    file_size: 2048,
    file_hash: 'a1b2c3d4e5f6',
    is_suspicious: true
  },
  {
    id: 2,
    device_id: 1,
    device_name: 'server-01',
    timestamp: new Date(Date.now() - 300000).toISOString(),
    event_type: 'MODIFIED',
    is_directory: false,
    path: '/var/log/syslog',
    file_type: 'log',
    file_size: 10240,
    file_hash: 'f6e5d4c3b2a1',
    is_suspicious: false
  },
  {
    id: 3,
    device_id: 1,
    device_name: 'server-01',
    timestamp: new Date(Date.now() - 600000).toISOString(),
    event_type: 'DELETED',
    is_directory: false,
    path: '/tmp/temp-file.txt',
    is_suspicious: false
  }
];

export function FileEvents() {
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [filter, setFilter] = useState('all'); // all, suspicious, created, deleted, modified, moved
  const [sourceFilter, setSourceFilter] = useState('all'); // all, file_events, file_monitor_logs

  useEffect(() => {
    fetchEvents();
    const interval = setInterval(fetchEvents, 5000);
    return () => clearInterval(interval);
  }, [filter, sourceFilter]);

  const fetchEvents = async () => {
    try {
      let filterParam = null;
      
      if (filter === 'suspicious') {
        filterParam = 'is_suspicious=true';
      } else if (filter !== 'all') {
        filterParam = `event_type=${filter.toUpperCase()}`;
      }
      
      const response = await getFileEvents(filterParam);
      if (response.status === 'success' && Array.isArray(response.events)) {
        // Apply source filtering
        let filteredEvents = response.events;
        if (sourceFilter !== 'all') {
          if (sourceFilter === 'file_events') {
            filteredEvents = response.events.filter(event => !event.source || event.source !== 'file_monitor_log');
          } else if (sourceFilter === 'file_monitor_logs') {
            filteredEvents = response.events.filter(event => event.source === 'file_monitor_log');
          }
        }
        
        setEvents(filteredEvents);
      } else {
        console.warn('Invalid events data:', response);
        setEvents([]);
      }
      setError(null);
    } catch (error) {
      console.error('Error fetching file events:', error);
      setEvents([]);
      setError('Failed to fetch file events');
    } finally {
      setLoading(false);
    }
  };

  const getEventTypeColor = (eventType, isSuspicious) => {
    if (isSuspicious) return 'bg-red-100 border-red-500 text-red-800';
    
    switch (eventType) {
      case 'CREATED': return 'bg-green-100 border-green-500 text-green-800';
      case 'DELETED': return 'bg-orange-100 border-orange-500 text-orange-800';
      case 'MODIFIED': return 'bg-yellow-100 border-yellow-500 text-yellow-800';
      case 'MOVED': return 'bg-blue-100 border-blue-500 text-blue-800';
      default: return 'bg-gray-100 border-gray-500 text-gray-800';
    }
  };

  const getEventTypeIcon = (eventType) => {
    switch (eventType) {
      case 'CREATED': return '📄';
      case 'DELETED': return '🗑️';
      case 'MODIFIED': return '✏️';
      case 'MOVED': return '🔄';
      default: return '📁';
    }
  };

  const formatFileSize = (size) => {
    if (!size) return 'N/A';
    
    const units = ['B', 'KB', 'MB', 'GB'];
    let formattedSize = size;
    let unitIndex = 0;
    
    while (formattedSize >= 1024 && unitIndex < units.length - 1) {
      formattedSize /= 1024;
      unitIndex++;
    }
    
    return `${formattedSize.toFixed(2)} ${units[unitIndex]}`;
  };

  return (
    <Card>
      <CardHeader>
        <div className="flex justify-between items-center">
          <h3 className="text-lg font-medium">File System Events</h3>
          <div className="flex space-x-2">
            <select 
              className="px-2 py-1 border rounded text-sm"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            >
              <option value="all">All Events</option>
              <option value="suspicious">Suspicious Only</option>
              <option value="created">Created</option>
              <option value="deleted">Deleted</option>
              <option value="modified">Modified</option>
              <option value="moved">Moved/Renamed</option>
            </select>
            <select
              className="px-2 py-1 border rounded text-sm"
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
            >
              <option value="all">All Sources</option>
              <option value="file_events">File Events</option>
              <option value="file_monitor_logs">File Monitor Logs</option>
            </select>
            <span className="px-2 py-1 bg-blue-100 text-blue-800 rounded-full text-xs font-semibold">
              {events.length} events
            </span>
          </div>
        </div>
      </CardHeader>
      <CardContent>
        {loading ? (
          <div className="flex justify-center py-4">
            <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-gray-900"></div>
          </div>
        ) : error ? (
          <Alert variant="destructive">
            <AlertTitle>Error</AlertTitle>
            {error}
          </Alert>
        ) : events.length === 0 ? (
          <div className="text-center py-4 text-gray-500">
            No file events detected
          </div>
        ) : (
          <div className="space-y-4 max-h-[400px] overflow-y-auto">
            {events.map((event) => (
              <div 
                key={event.id}
                className={`p-4 rounded-lg border ${getEventTypeColor(event.event_type, event.is_suspicious)}`}
              >
                <div className="flex justify-between items-start">
                  <div>
                    <h3 className="text-lg font-bold flex items-center">
                      {getEventTypeIcon(event.event_type)} 
                      <span className="ml-2">{event.event_type}</span>
                      {event.is_suspicious && (
                        <span className="ml-2 px-2 py-0.5 bg-red-200 text-red-800 rounded-full text-xs">
                          Suspicious
                        </span>
                      )}
                      {event.is_directory && (
                        <span className="ml-2 px-2 py-0.5 bg-gray-200 text-gray-800 rounded-full text-xs">
                          Directory
                        </span>
                      )}
                    </h3>
                    <p className="mt-2 font-mono text-sm break-all">{event.path}</p>
                    
                    {event.event_type === 'MOVED' && (
                      <p className="mt-1 font-mono text-sm break-all">
                        → {event.dest_path}
                      </p>
                    )}
                  </div>
                </div>
                
                {!event.is_directory && event.event_type !== 'DELETED' && (
                  <div className="mt-4 grid grid-cols-3 gap-4 bg-white bg-opacity-50 p-3 rounded-lg">
                    <div>
                      <p className="text-sm text-gray-600">File Type</p>
                      <p className="font-mono">{event.file_type || 'N/A'}</p>
                    </div>
                    <div>
                      <p className="text-sm text-gray-600">Size</p>
                      <p className="font-mono">{formatFileSize(event.file_size)}</p>
                    </div>
                    <div>
                      <p className="text-sm text-gray-600">MD5 Hash</p>
                      <p className="font-mono text-xs truncate">{event.file_hash || 'N/A'}</p>
                    </div>
                  </div>
                )}
                
                <div className="mt-2 text-sm text-gray-500 flex justify-between">
                  <span>Detected {new Date(event.timestamp).toLocaleString()}</span>
                  <span>Device: {event.device_name}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
} 