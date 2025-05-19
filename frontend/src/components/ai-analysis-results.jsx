import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Alert, AlertTitle } from "@/components/ui/alert";
import { getAIAnalysisResults } from '@/services/api';
import { 
  PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, 
  Tooltip, Legend, ResponsiveContainer 
} from 'recharts';

export function AIAnalysisResults({ deviceId }) {
  const [results, setResults] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [selectedResult, setSelectedResult] = useState(null);
  const [showDetailModal, setShowDetailModal] = useState(false);

  useEffect(() => {
    fetchResults();
    const interval = setInterval(fetchResults, 30000); // Refresh every 30 seconds
    return () => clearInterval(interval);
  }, [deviceId]);

  const fetchResults = async () => {
    try {
      setLoading(true);
      const data = await getAIAnalysisResults(deviceId);
      setResults(data);
      if (data.length > 0 && !selectedResult) {
        setSelectedResult(data[0]);
      }
      setError(null);
    } catch (error) {
      console.error('Error fetching AI analysis results:', error);
      setError('Failed to fetch AI analysis results');
    } finally {
      setLoading(false);
    }
  };

  const COLORS = ['#00C49F', '#FFBB28', '#FF8042', '#FF0000'];
  const RISK_LEVELS = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

  const getRiskLevelColor = (riskLevel) => {
    switch (riskLevel) {
      case 'LOW': return '#00C49F';
      case 'MEDIUM': return '#FFBB28';
      case 'HIGH': return '#FF8042';
      case 'CRITICAL': return '#FF0000';
      default: return '#999999';
    }
  };

  const prepareRiskData = () => {
    const counts = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
    results.forEach(result => {
      if (counts[result.risk_level]) {
        counts[result.risk_level]++;
      }
    });
    
    return Object.keys(counts).map(level => ({
      name: level,
      value: counts[level]
    }));
  };

  const prepareTimelineData = () => {
    return results.slice(-10).map(result => ({
      timestamp: new Date(result.timestamp).toLocaleDateString(),
      risk_score: result.risk_score || 0,
      risk_level: result.risk_level
    }));
  };

  const handleViewResult = (result) => {
    setSelectedResult(result);
    setShowDetailModal(true);
  };

  return (
    <Card>
      <CardHeader>
        <div className="flex justify-between items-center">
          <h3 className="text-lg font-medium">AI Security Analysis</h3>
          <span className="px-2 py-1 bg-blue-100 text-blue-800 rounded-full text-xs font-semibold">
            {results.length} analyses
          </span>
        </div>
      </CardHeader>
      <CardContent>
        {loading && results.length === 0 ? (
          <div className="flex justify-center py-4">
            <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-gray-900"></div>
          </div>
        ) : error ? (
          <Alert variant="destructive">
            <AlertTitle>Error</AlertTitle>
            {error}
          </Alert>
        ) : results.length === 0 ? (
          <div className="text-center py-4 text-gray-500">
            No AI analysis results available
          </div>
        ) : (
          <div className="space-y-6">
            {/* Risk Level Distribution Chart */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <div>
                <h4 className="text-md font-medium mb-2">Risk Level Distribution</h4>
                <div className="h-[200px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={prepareRiskData()}
                        cx="50%"
                        cy="50%"
                        labelLine={false}
                        label={({ name, percent }) => `${name}: ${(percent * 100).toFixed(0)}%`}
                        outerRadius={80}
                        fill="#8884d8"
                        dataKey="value"
                      >
                        {prepareRiskData().map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                        ))}
                      </Pie>
                      <Tooltip />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              </div>
              <div>
                <h4 className="text-md font-medium mb-2">Risk Score Timeline</h4>
                <div className="h-[200px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={prepareTimelineData()}>
                      <XAxis dataKey="timestamp" />
                      <YAxis />
                      <Tooltip 
                        formatter={(value, name) => [value, name === 'risk_score' ? 'Risk Score' : 'Risk Level']}
                      />
                      <Legend />
                      <Bar 
                        dataKey="risk_score" 
                        fill="#8884d8" 
                        name="Risk Score"
                        barSize={20}
                      />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>
            
            {/* Latest Analysis Details */}
            {selectedResult && !showDetailModal && (
              <div className="mt-6">
                <h4 className="text-md font-medium mb-2">Latest Analysis Details</h4>
                <div className="p-4 rounded-lg border bg-gray-50">
                  <div className="flex justify-between items-center mb-4">
                    <div>
                      <span className="text-gray-600">Analysis ID:</span> 
                      <span className="font-mono ml-2">{selectedResult.id}</span>
                    </div>
                    <div>
                      <span 
                        className={`px-3 py-1 rounded-full text-white font-semibold`}
                        style={{ backgroundColor: getRiskLevelColor(selectedResult.risk_level) }}
                      >
                        {selectedResult.risk_level}
                      </span>
                    </div>
                  </div>
                  
                  <div className="mb-4">
                    <h5 className="font-medium text-gray-700 mb-2">Analysis Summary</h5>
                    <p className="whitespace-pre-line">{selectedResult.analysis_summary}</p>
                  </div>
                  
                  {selectedResult.recommendations && selectedResult.recommendations.length > 0 && (
                    <div className="mb-4">
                      <h5 className="font-medium text-gray-700 mb-2">Recommendations</h5>
                      <ul className="list-disc list-inside">
                        {selectedResult.recommendations.map((rec, index) => (
                          <li key={index} className="mb-1">{rec}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                  
                  <div className="text-sm text-gray-500 mt-4">
                    Analyzed on {new Date(selectedResult.timestamp).toLocaleString()}
                  </div>
                </div>
              </div>
            )}
            
            {/* Analysis History */}
            <div className="mt-6">
              <h4 className="text-md font-medium mb-2">Analysis History</h4>
              <div className="max-h-[200px] overflow-y-auto">
                <table className="min-w-full divide-y divide-gray-200">
                  <thead className="bg-gray-50">
                    <tr>
                      <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                        Date
                      </th>
                      <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                        Risk Level
                      </th>
                      <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                        Score
                      </th>
                      <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                        Actions
                      </th>
                    </tr>
                  </thead>
                  <tbody className="bg-white divide-y divide-gray-200">
                    {results.map((result) => (
                      <tr key={result.id} className="hover:bg-gray-50">
                        <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">
                          {new Date(result.timestamp).toLocaleString()}
                        </td>
                        <td className="px-6 py-4 whitespace-nowrap">
                          <span 
                            className={`px-2 py-1 text-xs rounded-full text-white`}
                            style={{ backgroundColor: getRiskLevelColor(result.risk_level) }}
                          >
                            {result.risk_level}
                          </span>
                        </td>
                        <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">
                          {result.risk_score || 'N/A'}
                        </td>
                        <td className="px-6 py-4 whitespace-nowrap text-sm">
                          <button 
                            className="text-blue-600 hover:text-blue-900"
                            onClick={() => handleViewResult(result)}
                          >
                            View
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}
        
        {/* Detail Modal */}
        {showDetailModal && selectedResult && (
          <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
            <div className="bg-white rounded-lg p-6 max-w-2xl w-full max-h-[90vh] overflow-y-auto">
              <div className="flex justify-between items-center mb-4">
                <h3 className="text-xl font-bold">Analysis Details</h3>
                <button 
                  onClick={() => setShowDetailModal(false)}
                  className="text-gray-500 hover:text-gray-700"
                >
                  ✕
                </button>
              </div>
              
              <div className="mb-4 flex items-center">
                <span className="text-gray-600 mr-2">Risk Level:</span>
                <span 
                  className={`px-3 py-1 rounded-full text-white font-semibold`}
                  style={{ backgroundColor: getRiskLevelColor(selectedResult.risk_level) }}
                >
                  {selectedResult.risk_level}
                </span>
                <span className="ml-4 text-gray-600">Score: {selectedResult.risk_score || 'N/A'}</span>
              </div>
              
              <div className="mb-6">
                <h4 className="font-medium text-gray-800 mb-2">Analysis Summary</h4>
                <div className="p-4 bg-gray-50 rounded-lg whitespace-pre-line">
                  {selectedResult.analysis_summary || 'No summary available'}
                </div>
              </div>
              
              {selectedResult.recommendations && selectedResult.recommendations.length > 0 && (
                <div className="mb-6">
                  <h4 className="font-medium text-gray-800 mb-2">Recommendations</h4>
                  <div className="p-4 bg-gray-50 rounded-lg">
                    <ul className="list-disc list-inside">
                      {selectedResult.recommendations.map((rec, index) => (
                        <li key={index} className="mb-2">{rec}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              )}
              
              {selectedResult.analysis_type && (
                <div className="mb-6">
                  <h4 className="font-medium text-gray-800 mb-2">Analysis Type</h4>
                  <div className="p-4 bg-gray-50 rounded-lg">
                    {selectedResult.analysis_type}
                  </div>
                </div>
              )}
              
              <div className="text-sm text-gray-500 mt-6">
                Analysis ID: {selectedResult.id}<br />
                Analyzed on: {new Date(selectedResult.timestamp).toLocaleString()}
              </div>
              
              <div className="mt-6 flex justify-end">
                <button 
                  onClick={() => setShowDetailModal(false)}
                  className="px-4 py-2 bg-blue-500 text-white rounded hover:bg-blue-600"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
} 