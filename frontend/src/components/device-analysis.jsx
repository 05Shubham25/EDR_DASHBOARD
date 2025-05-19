import { useState } from 'react';
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Alert, CircularProgress } from '@mui/material';
import { analyzeDevice } from '@/services/api';

export function DeviceAnalysis({ deviceId }) {
    const [analysis, setAnalysis] = useState(null);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState(null);

    const performAnalysis = async () => {
        setLoading(true);
        setError(null);
        try {
            const result = await analyzeDevice(deviceId);
            setAnalysis(result);
        } catch (error) {
            console.error('Analysis failed:', error);
            setError('Failed to perform analysis');
        } finally {
            setLoading(false);
        }
    };

    return (
        <Card>
            <CardHeader className="pb-2">
                <div className="flex justify-between items-center">
                    <h3 className="font-medium">Security Analysis</h3>
                    <button 
                        onClick={performAnalysis}
                        disabled={loading}
                        className={`px-4 py-2 rounded ${
                            loading 
                                ? 'bg-gray-400' 
                                : 'bg-blue-500 hover:bg-blue-600'
                        } text-white transition-colors`}
                    >
                        {loading ? 'Analyzing...' : 'Analyze'}
                    </button>
                </div>
            </CardHeader>
            <CardContent>
                {loading && (
                    <div className="flex justify-center py-4">
                        <CircularProgress size={24} />
                    </div>
                )}
                
                {error && (
                    <Alert severity="error" className="mb-4">
                        {error}
                    </Alert>
                )}

                {analysis && !loading && !error && (
                    <div className="space-y-4">
                        <div className="flex justify-between">
                            <span>Risk Level:</span>
                            <span className={`font-bold ${
                                analysis.threat_level === 'LOW' ? 'text-green-500' :
                                analysis.threat_level === 'MEDIUM' ? 'text-yellow-500' :
                                analysis.threat_level === 'HIGH' ? 'text-orange-500' :
                                'text-red-500'
                            }`}>
                                {analysis.threat_level || analysis.risk_level || 'MEDIUM'}
                            </span>
                        </div>
                        <div>
                            <h4 className="font-medium">Analysis Details:</h4>
                            <p className="text-sm mt-2">{analysis.analysis_summary || analysis.message || 'AI analysis disabled for basic connectivity'}</p>
                        </div>
                        {analysis.recommendations?.length > 0 && (
                            <div>
                                <h4 className="font-medium">Recommendations:</h4>
                                <ul className="list-disc list-inside text-sm mt-2">
                                    {analysis.recommendations.map((rec, index) => (
                                        <li key={index}>{rec}</li>
                                    ))}
                                </ul>
                            </div>
                        )}
                        {analysis.insights && (
                            <div>
                                <h4 className="font-medium">Additional Insights:</h4>
                                <p className="text-sm mt-2">{typeof analysis.insights === 'string' ? analysis.insights : JSON.stringify(analysis.insights)}</p>
                            </div>
                        )}
                    </div>
                )}
            </CardContent>
        </Card>
    );
} 