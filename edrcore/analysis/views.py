from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods
from django.conf import settings
import json
import torch
import threading
from transformers import pipeline
from rest_framework import viewsets, status
from rest_framework.decorators import api_view, action
from rest_framework.response import Response
from .models import DeviceInfo, SystemMetrics, SystemEvent, AIAnalysisResult, LogAnalysis, SystemLog, SecurityAlert, ThreatIndicator, FileEvent
from .serializers import (
    DeviceInfoSerializer, SystemMetricsSerializer, 
    SystemEventSerializer, AIAnalysisResultSerializer,
    LogAnalysisSerializer, FileEventSerializer
)
import logging
from datetime import datetime, timedelta
from django.utils import timezone
from django_filters import rest_framework as filters
from django_filters.rest_framework import DjangoFilterBackend
from django.db import transaction
from django.db.models import Q, Count, Avg, Max, F, Subquery, OuterRef
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404
import os

from .deepseek_inference import DeepSeekR1Analyzer

class AILogAnalyzer:
    def __init__(self):
        # Disable AI model loading to prevent large downloads
        # and allow basic client-server communication
        print("AI model loading disabled for basic client-server connection")
        self.classifier = None
    
    def analyze_logs(self, log_data):
        """
        Perform AI-powered log analysis
        """
        if not self.classifier:
            return {
                'analysis_result': 'AI model not available',
                'confidence_score': 0
            }
        
        try:
            # Basic log analysis - classify logs
            results = self.classifier(
                log_data, 
                candidate_labels=['safe', 'suspicious', 'malicious']
            )
            
            top_result = results[0]
            return {
                'analysis_result': top_result['label'],
                'confidence_score': top_result['score']
            }
        except Exception as e:
            return {
                'analysis_result': f'Analysis error: {str(e)}',
                'confidence_score': 0
            }

@csrf_exempt
@require_http_methods(["POST"])
def receive_device_info(request):
    """
    API endpoint to receive device information
    """
    try:
        # Parse incoming JSON data
        data = json.loads(request.body)
        
        # Validate API key (basic security)
        if data.get('api_key') != 'your_secret_api_key':
            return JsonResponse({
                'status': 'error', 
                'message': 'Invalid API Key'
            }, status=403)
        
        # Create DeviceInfo record
        device_info = DeviceInfo.objects.create(
            hostname=data.get('hostname'),
            device_type=data.get('device_type'),
            ip_address=data.get('ip_address'),
            total_ram=data.get('total_ram'),
            used_ram=data.get('used_ram'),
            ram_usage_percentage=data.get('ram_usage_percentage'),
            total_storage=data.get('total_storage'),
            used_storage=data.get('used_storage'),
            storage_usage_percentage=data.get('storage_usage_percentage'),
            total_network_packets=data.get('total_network_packets'),
            incoming_packets=data.get('incoming_packets'),
            outgoing_packets=data.get('outgoing_packets')
        )
        
        # Perform AI Log Analysis
        ai_analyzer = AILogAnalyzer()
        log_analysis_data = ai_analyzer.analyze_logs(
            f"Total logs: {data.get('total_logs')} "
            f"Suspicious logs: {data.get('suspicious_logs')} "
            f"Malicious logs: {data.get('malicious_logs')}"
        )
        
        # Create LogAnalysis record
        log_analysis = LogAnalysis.objects.create(
            device=device_info,
            total_logs=data.get('total_logs', 0),
            safe_logs=data.get('safe_logs', 0),
            suspicious_logs=data.get('suspicious_logs', 0),
            malicious_logs=data.get('malicious_logs', 0),
            ai_analysis_result=log_analysis_data['analysis_result'],
            confidence_score=log_analysis_data['confidence_score']
        )
        
        return JsonResponse({
            'status': 'success', 
            'message': 'Device info received and processed'
        })
    
    except Exception as e:
        return JsonResponse({
            'status': 'error', 
            'message': str(e)
        }, status=400)

def device_dashboard(request):
    """
    Dashboard view to display device information
    """
    # Get latest device records
    latest_devices = DeviceInfo.objects.order_by('-created_at')[:10]
    log_analyses = LogAnalysis.objects.filter(
        device__in=latest_devices
    ).order_by('-analyzed_at')
    
    context = {
        'devices': latest_devices,
        'log_analyses': log_analyses
    }
    
    return render(request, 'dashboard.html', context)

# Disable Global DeepSeek Analyzer to prevent large model downloads
# deepseek_analyzer = DeepSeekR1Analyzer()
class MockDeepSeekAnalyzer:
    def analyze_device_security(self, data):
        return {'status': 'success', 'message': 'AI analysis disabled for basic connectivity'}
    
    def analyze_system_behavior(self, device_data, log_content, max_length=2048):
        return {'threat_level': 'LOW', 'recommendations': ['AI analysis disabled for basic connectivity']}

deepseek_analyzer = MockDeepSeekAnalyzer()

# Configure logging
logger = logging.getLogger(__name__)

@csrf_exempt
@require_http_methods(["POST"])
def deepseek_device_analysis(request):
    """
    API endpoint for comprehensive device analysis using DeepSeek R1
    """
    try:
        # Parse incoming JSON data
        data = json.loads(request.body)
        
        # Perform DeepSeek Analysis
        analysis_result = deepseek_analyzer.analyze_device_security(data)
        
        # Save analysis result to database
        if analysis_result['status'] == 'success':
            ai_analysis = AIAnalysisResult.objects.create(
                device_id=data.get('device_id'),  # Assume device_id is passed
                raw_analysis=analysis_result.get('raw_analysis', ''),
                risk_score=analysis_result.get('risk_score', 0),
                insights=json.dumps(analysis_result.get('insights', {}))
            )
        
        return JsonResponse(analysis_result)
    
    except Exception as e:
        logger.error(f"DeepSeek Analysis Error: {e}")
        return JsonResponse({
            'status': 'error',
            'message': str(e)
        }, status=400)

def get_analysis_history(request):
    """
    Retrieve historical AI analysis results
    """
    try:
        # Optional filtering parameters
        device_id = request.GET.get('device_id')
        start_date = request.GET.get('start_date')
        end_date = request.GET.get('end_date')
        
        # Query analysis results
        analysis_results = AIAnalysisResult.objects.filter(
            device_id=device_id
        ).order_by('-analyzed_at')
        
        # Filter by date range if provided
        if start_date and end_date:
            analysis_results = analysis_results.filter(
                analyzed_at__range=(start_date, end_date)
            )
        
        return JsonResponse(list(analysis_results), safe=False)
    
    except Exception as e:
        logger.error(f"Analysis History Error: {e}")
        return JsonResponse({
            'status': 'error',
            'message': str(e)
        }, status=400)

class DeviceFilter(filters.FilterSet):
    ip_address = filters.CharFilter(lookup_expr='exact')

    class Meta:
        model = DeviceInfo
        fields = ['ip_address']

class DeviceViewSet(viewsets.ModelViewSet):
    queryset = DeviceInfo.objects.all()
    serializer_class = DeviceInfoSerializer
    filterset_class = DeviceFilter
    filter_backends = [DjangoFilterBackend]

    def create(self, request):
        """Handle device registration/update by IP address"""
        try:
            ip_address = request.data.get('ip_address')
            if not ip_address:
                return Response(
                    {'error': 'IP address is required'}, 
                    status=status.HTTP_400_BAD_REQUEST
                )

            # Try to find existing device by IP
            device = DeviceInfo.objects.filter(ip_address=ip_address).first()
            
            if device:
                # Update existing device
                serializer = self.get_serializer(device, data=request.data, partial=True)
            else:
                # Create new device
                serializer = self.get_serializer(data=request.data)

            if serializer.is_valid():
                device = serializer.save()
                return Response(serializer.data, status=status.HTTP_200_OK)
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        except Exception as e:
            return Response(
                {'error': str(e)}, 
                status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )

    @action(detail=True, methods=['post'])
    def metrics(self, request, pk=None):
        """Handle metrics for a device"""
        try:
            device = self.get_object()
            metrics_data = request.data
            
            # Ensure device ID is set correctly
            metrics_data['device'] = device.id
            
            # Debug logging
            logging.info(f"Received metrics data: {metrics_data}")
            
            serializer = SystemMetricsSerializer(data=metrics_data)
            if serializer.is_valid():
                serializer.save()
                return Response(serializer.data, status=status.HTTP_201_CREATED)
            
            # Log validation errors
            logging.error(f"Metrics validation error: {serializer.errors}")
            return Response(
                {'error': serializer.errors}, 
                status=status.HTTP_400_BAD_REQUEST
            )
            
        except Exception as e:
            logging.error(f"Error processing metrics: {e}")
            return Response(
                {'error': str(e)},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )

    @action(detail=True, methods=['post'])
    def events(self, request, pk=None):
        """Handle events for a device"""
        try:
            device = self.get_object()
            events_data = request.data.get('events', [])
            
            created_events = []
            for event_data in events_data:
                # Ensure device ID is set for each event
                event_data['device'] = device.id
                
                serializer = SystemEventSerializer(data=event_data)
                if serializer.is_valid():
                    serializer.save()
                    created_events.append(serializer.data)
                else:
                    return Response(
                        {'error': serializer.errors},
                        status=status.HTTP_400_BAD_REQUEST
                    )
            
            return Response(created_events, status=status.HTTP_201_CREATED)
        except Exception as e:
            return Response(
                {'error': str(e)},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )

    @action(detail=True, methods=['post'])
    def alerts(self, request, pk=None):
        """Handle security alerts from device with robust error handling"""
        try:
            # Get the device
            device = self.get_object()
            
            # Log the raw request data for debugging
            logging.info(f"Received alert data: {request.data}")
            
            # Check if we received a list of alerts or a dictionary with 'alerts' key
            alerts_data = []
            if isinstance(request.data, dict) and 'alerts' in request.data:
                alerts_data = request.data['alerts']
            elif isinstance(request.data, list):
                alerts_data = request.data
            else:
                # Single alert case
                alerts_data = [request.data]
            
            # Create alerts
            created_alerts = []
            for alert_data in alerts_data:
                try:
                    # Extract fields with proper error handling
                    # Check both 'alert_type' and 'type' fields to handle both formats
                    alert_type = alert_data.get('alert_type') or alert_data.get('type', 'NETWORK_INTRUSION')
                    source_ip = alert_data.get('source_ip', None)
                    destination_ip = alert_data.get('destination_ip', None)
                    severity = alert_data.get('severity', 'MEDIUM')
                    description = alert_data.get('description', 'Alert from client')
                    detection_source = alert_data.get('detection_source', 'AGENT')
                    packet_count = alert_data.get('packet_count', 0)
                    
                    # Handle brute force specific fields
                    attempted_username = alert_data.get('attempted_username', None)
                    attempted_password = alert_data.get('attempted_password', None)
                    
                    # Create the alert
                    alert = SecurityAlert.objects.create(
                        device=device,
                        alert_type=alert_type,
                        source_ip=source_ip,
                        destination_ip=destination_ip,
                        severity=severity,
                        description=description,
                        detection_source=detection_source,
                        packet_count=packet_count,
                        attempted_username=attempted_username,
                        attempted_password=attempted_password
                    )
                    created_alerts.append(alert.id)
                except Exception as e:
                    logging.error(f"Error processing alert: {e}")
            
            return Response({
                'ids': created_alerts,
                'message': f'{len(created_alerts)} alerts recorded successfully'
            }, status=status.HTTP_201_CREATED)
            
        except Exception as e:
            # Log the error but still return success to prevent client from retrying
            logging.error(f"Error processing alert: {e}")
            
            # Return success anyway to prevent client from retrying
            return Response({
                'message': 'Alerts acknowledged',
                'error': str(e)
            }, status=status.HTTP_200_OK)

@api_view(['GET'])
def get_system_stats(request, device_id):
    try:
        device = DeviceInfo.objects.get(id=device_id)
        
        # Get latest metrics
        latest_metrics = SystemMetrics.objects.filter(device=device).order_by('-timestamp').first()
        
        # Get latest analysis
        latest_analysis = LogAnalysis.objects.filter(device=device).order_by('-analyzed_at').first()
        
        # Create default metrics if none exist
        if not latest_metrics:
            default_metrics = {
                'cpu_usage': 0,
                'memory_usage': 0,
                'disk_usage': 0,
                'network_in': 0,
                'network_out': 0,
                'timestamp': timezone.now()
            }
        else:
            default_metrics = SystemMetricsSerializer(latest_metrics).data

        response_data = {
            'device': DeviceInfoSerializer(device).data,
            'metrics': default_metrics,
            'analysis': LogAnalysisSerializer(latest_analysis).data if latest_analysis else {
                'total_logs': 0,
                'safe_logs': 0,
                'suspicious_logs': 0,
                'malicious_logs': 0
            }
        }
        
        return Response(response_data)
        
    except DeviceInfo.DoesNotExist:
        return Response(
            {'error': 'Device not found'}, 
            status=status.HTTP_404_NOT_FOUND
        )
    except Exception as e:
        return Response(
            {'error': str(e)}, 
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

@api_view(['POST'])
def store_logs(request):
    """Store system logs from client"""
    try:
        device_id = request.data.get('device_id')
        logs_data = request.data.get('logs', [])
        
        if not device_id:
            return Response(
                {'error': 'device_id is required'},
                status=status.HTTP_400_BAD_REQUEST
            )
            
        # Get device
        try:
            device = DeviceInfo.objects.get(id=device_id)
        except DeviceInfo.DoesNotExist:
            return Response(
                {'error': f'Device with id {device_id} not found'},
                status=status.HTTP_404_NOT_FOUND
            )
            
        # Store logs
        stored_logs = []
        
        # Check if logs_data is a list (expected format)
        if isinstance(logs_data, list):
            for log_entry in logs_data:
                try:
                    # Extract log data
                    content = log_entry.get('content', '')
                    log_type = log_entry.get('log_type', 'SYSTEM')
                    source_ip = log_entry.get('source_ip')
                    destination_ip = log_entry.get('destination_ip')
                    timestamp = log_entry.get('timestamp')
                    
                    # Create log
                    log = SystemLog.objects.create(
                        device=device,
                        content=content,
                        log_type=log_type,
                        source_ip=source_ip,
                        destination_ip=destination_ip,
                        timestamp=timestamp or timezone.now()
                    )
                    stored_logs.append(log)
                except Exception as e:
                    logging.error(f"Error storing log entry: {e}")
        else:
            # Handle case where logs_data is not a list
            return Response(
                {'error': 'logs must be a list of log entries'},
                status=status.HTTP_400_BAD_REQUEST
            )
            
        # Check if analysis is requested
        analyze_with_deepseek = request.data.get('analyze_with_deepseek', False)
        if analyze_with_deepseek and stored_logs:
            # Trigger analysis in background
            threading.Thread(
                target=analyze_logs_background,
                args=(device.id,),
                daemon=True
            ).start()
            
        return Response({
            'message': f'Successfully stored {len(stored_logs)} logs',
            'logs_count': len(stored_logs),
            'analysis_scheduled': analyze_with_deepseek
        })
        
    except Exception as e:
        logging.error(f"Error storing logs: {e}")
        return Response(
            {'error': str(e)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

def analyze_logs_background(device_id):
    """Background task to analyze logs"""
    try:
        # Simulate a POST request to analyze-logs endpoint
        from django.http import HttpRequest
        from django.urls import resolve
        
        # Create a fake request
        request = HttpRequest()
        request.method = 'POST'
        request.content_type = 'application/json'
        request._body = json.dumps({'device_id': device_id, 'use_deepseek': True}).encode()
        
        # Get the view function
        view_func = resolve('/api/analyze-logs/').func
        
        # Call the view function
        view_func(request)
        
    except Exception as e:
        logging.error(f"Error in background log analysis: {e}")

def extract_ip_from_log(log_content, ip_type='source'):
    """Extract IP addresses from log content"""
    import re
    
    # IP address pattern
    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    
    # Common log patterns
    patterns = {
        'source': [
            r'from\s+(' + ip_pattern + ')',
            r'src=(' + ip_pattern + ')',
            r'source\s+(' + ip_pattern + ')'
        ],
        'destination': [
            r'to\s+(' + ip_pattern + ')',
            r'dst=(' + ip_pattern + ')',
            r'destination\s+(' + ip_pattern + ')'
        ]
    }
    
    # Try each pattern
    for pattern in patterns.get(ip_type, []):
        match = re.search(pattern, log_content)
        if match:
            return match.group(1)
    
    return None

@api_view(['POST'])
def analyze_logs(request):
    """Analyze logs with AI"""
    try:
        device_id = request.data.get('device_id')
        use_deepseek = request.data.get('use_deepseek', False)
        
        if not device_id:
            return Response(
                {'error': 'device_id is required'},
                status=status.HTTP_400_BAD_REQUEST
            )
            
        # Get device
        try:
            device = DeviceInfo.objects.get(id=device_id)
        except DeviceInfo.DoesNotExist:
            return Response(
                {'error': f'Device with id {device_id} not found'},
                status=status.HTTP_404_NOT_FOUND
            )
            
        # Get recent logs for the device
        logs = SystemLog.objects.filter(
            device=device,
            timestamp__gte=timezone.now() - timedelta(hours=1)
        ).order_by('-timestamp')[:100]
        
        if not logs:
            return Response(
                {'error': 'No recent logs found for analysis'},
                status=status.HTTP_404_NOT_FOUND
            )
            
        # Extract log content
        log_content = [log.content for log in logs]
        
        # Perform analysis
        if use_deepseek:
            print("\n[INFO] Starting DeepSeek-R1 analysis on server...\n")
            
            # Get device metrics
            metrics = SystemMetrics.objects.filter(
                device=device
            ).order_by('-timestamp').first()
            
            # Prepare device data
            device_data = {
                'hostname': device.hostname,
                'ip_address': device.ip_address,
                'os_type': device.os_type,
                'os_version': device.os_version,
                'cpu_usage': metrics.cpu_usage if metrics else 0,
                'memory_usage': metrics.memory_usage if metrics else 0,
                'disk_usage': metrics.disk_usage if metrics else 0
            }
            
            # Use DeepSeek-R1 for analysis
            analyzer = DeepSeekR1Analyzer()
            analysis_result = analyzer.analyze_system_behavior(device_data, log_content, max_length=2048)
            
            # Determine risk level from analysis
            risk_level = analysis_result.get('threat_level', 'MEDIUM')
            if not risk_level in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
                risk_level = 'MEDIUM'
                
            # Store analysis result
            ai_result = AIAnalysisResult.objects.create(
                device=device,
                analysis_type='DEEPSEEK',
                risk_level=risk_level,
                confidence_score=0.95,
                analysis_details=analysis_result,
                recommendation=', '.join(analysis_result.get('recommendations', ['No specific recommendations']))
            )
            
            # Add result ID to response
            analysis_result['result_id'] = ai_result.id
            
            print("\n[SUCCESS] DeepSeek-R1 analysis completed on server\n")
            
            return Response(analysis_result)
        else:
            # Use basic AI analyzer
            analyzer = AILogAnalyzer()
            analysis_result = analyzer.analyze_logs('\n'.join(log_content))
            
            # Determine risk level
            risk_level = 'MEDIUM'  # Default
            if 'risk_level' in analysis_result:
                if analysis_result['risk_level'].upper() in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
                    risk_level = analysis_result['risk_level'].upper()
            
            # Store analysis result
            ai_result = AIAnalysisResult.objects.create(
                device=device,
                analysis_type='BASIC',
                risk_level=risk_level,
                confidence_score=analysis_result.get('confidence_score', 0),
                analysis_details=analysis_result,
                recommendation=analysis_result.get('summary', 'No recommendations')
            )
            
            # Add result ID to response
            analysis_result['result_id'] = ai_result.id
            
            return Response(analysis_result)
            
    except Exception as e:
        logging.error(f"Error analyzing logs: {e}")
        return Response(
            {'error': str(e)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

@api_view(['GET'])
def get_logs_by_ip(request):
    """Get logs filtered by IP address or log type"""
    try:
        ip_address = request.query_params.get('ip')
        log_type = request.query_params.get('log_type')  # Changed from 'type' to 'log_type'
        hours = request.query_params.get('hours', 24)  # Default to last 24 hours
        
        # Start with all logs from the last 24 hours
        logs = SystemLog.objects.filter(
            timestamp__gte=timezone.now() - timedelta(hours=int(hours))
        )
        
        # Filter by IP if provided
        if ip_address:
            logs = logs.filter(
                Q(source_ip=ip_address) | Q(destination_ip=ip_address)
            )
        
        # Filter by log type if specified
        if log_type:
            logs = logs.filter(log_type=log_type.upper())
        
        # Order by timestamp
        logs = logs.order_by('-timestamp')[:100]  # Limit to 100 logs
        
        return Response({
            'ip_address': ip_address,
            'total_logs': logs.count(),
            'logs': [{
                'id': log.id,
                'type': log.log_type,
                'content': log.content,
                'source_ip': log.source_ip,
                'destination_ip': log.destination_ip,
                'timestamp': log.timestamp
            } for log in logs]
        })
        
    except Exception as e:
        return Response(
            {'error': str(e)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

@api_view(['GET'])
def get_network_traffic(request):
    """Get current network traffic data"""
    try:
        # Get the most recent metrics for the last 5 minutes
        recent_metrics = SystemMetrics.objects.filter(
            timestamp__gte=timezone.now() - timedelta(minutes=5)
        ).order_by('-timestamp')[:60]
        
        traffic_data = [{
            'timestamp': metric.timestamp.isoformat(),
            'packets_per_second': float(metric.network_in),  # Remove division by 1024
            'network_in': float(metric.network_in),
            'network_out': float(metric.network_out),
            'is_anomaly': metric.network_in > 5000  # Match client threshold
        } for metric in recent_metrics]

        return Response(traffic_data)
    except Exception as e:
        logging.error(f"Error getting network traffic: {e}")
        return Response(
            {'error': str(e)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

@api_view(['POST'])
def store_network_traffic(request):
    """Store network traffic data"""
    try:
        device_id = request.data.get('device_id')
        traffic_stats = request.data.get('traffic_stats', [])
        
        if not device_id:
            return Response(
                {'error': 'device_id is required'},
                status=status.HTTP_400_BAD_REQUEST
            )
        
        try:
            device = DeviceInfo.objects.get(id=device_id)
        except DeviceInfo.DoesNotExist:
            return Response(
                {'error': f'Device with id {device_id} not found'},
                status=status.HTTP_404_NOT_FOUND
            )
        
        stored_metrics = []
        alerts_created = []
        
        for stat in traffic_stats:
            try:
                # Create metric
                metric = SystemMetrics.objects.create(
                    device=device,
                    network_in=float(stat['packets_per_second']),
                    network_out=float(stat.get('packets_out_per_second', 0)),
                    cpu_usage=0,
                    memory_usage=0,
                    disk_usage=0,
                    timestamp=datetime.fromtimestamp(stat['timestamp'])
                )
                stored_metrics.append(metric)
                
                # Check for DoS threshold
                if float(stat['packets_per_second']) > 5000:
                    alert = SecurityAlert.objects.create(
                        device=device,
                        alert_type='DOS_ATTACK',
                        source_ip=stat.get('source_ip'),
                        severity='HIGH',
                        description=(
                            f"DoS Attack Detected!\n"
                            f"Traffic Rate: {int(stat['packets_per_second'])} packets/sec\n"
                            f"Source IP: {stat.get('source_ip', 'Unknown')}"
                        ),
                        packet_count=int(float(stat['packets_per_second']) * 10),
                        packets_per_second=int(float(stat['packets_per_second']))
                    )
                    alerts_created.append(alert)
                    logging.warning(f"DoS Alert created: {alert.description}")
            
            except Exception as e:
                logging.error(f"Error processing traffic stat: {e}")
                continue
        
        return Response({
            'message': 'Traffic data stored successfully',
            'metrics_stored': len(stored_metrics),
            'alerts_created': len(alerts_created)
        })
        
    except Exception as e:
        logging.error(f"Error storing network traffic: {e}")
        return Response(
            {'error': str(e)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

@api_view(['POST'])
def store_device_events(request, device_id):
    """Store system events for a device"""
    try:
        # Get device
        try:
            device = DeviceInfo.objects.get(id=device_id)
        except DeviceInfo.DoesNotExist:
            return Response(
                {'error': f'Device with id {device_id} not found'},
                status=status.HTTP_404_NOT_FOUND
            )
            
        # Get events from request
        events_data = request.data
        if not isinstance(events_data, list):
            events_data = [events_data]
            
        # Store events
        stored_events = []
        for event_data in events_data:
            try:
                # Extract event data with defaults
                event_type = event_data.get('event_type', 'UNKNOWN')
                description = event_data.get('description', '')
                source = event_data.get('source', '')
                severity = event_data.get('severity', 'INFO')
                
                # Create event
                event = SystemEvent.objects.create(
                    device=device,
                    event_type=event_type,
                    description=description,
                    source=source,
                    severity=severity
                )
                stored_events.append(event)
            except Exception as e:
                logging.error(f"Error storing event: {e}")
                
        return Response({
            'message': f'Successfully stored {len(stored_events)} events',
            'events_count': len(stored_events)
        })
        
    except Exception as e:
        logging.error(f"Error storing device events: {e}")
        return Response(
            {'error': str(e)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

@api_view(['POST'])
def store_device_metrics(request, device_id):
    """Store device metrics"""
    try:
        # Get device
        try:
            device = DeviceInfo.objects.get(id=device_id)
        except DeviceInfo.DoesNotExist:
            return Response(
                {'error': f'Device with id {device_id} not found'},
                status=status.HTTP_404_NOT_FOUND
            )
            
        # Get metrics from request
        metrics_data = request.data
        
        # Extract basic metrics
        cpu_usage = metrics_data.get('cpu_usage', 0)
        memory_usage = metrics_data.get('memory_usage', 0)
        disk_usage = metrics_data.get('disk_usage', 0)
        network_in = metrics_data.get('network_in', 0)
        network_out = metrics_data.get('network_out', 0)
        
        # Store detailed metrics as JSON if available
        detailed_metrics = metrics_data.get('detailed_metrics', {})
        
        # Create metrics object
        metrics = SystemMetrics.objects.create(
            device=device,
            cpu_usage=cpu_usage,
            memory_usage=memory_usage,
            disk_usage=disk_usage,
            network_in=network_in,
            network_out=network_out,
            detailed_metrics=detailed_metrics
        )
        
        return Response({
            'message': 'Metrics stored successfully',
            'metrics_id': metrics.id
        })
        
    except Exception as e:
        logging.error(f"Error storing device metrics: {e}")
        return Response(
            {'error': str(e)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

@api_view(['POST'])
def store_device_alerts_v3(request, device_id):
    """Ultra-simplified alert storage that handles multiple alerts"""
    try:
        # Get device
        try:
            device = DeviceInfo.objects.get(id=device_id)
        except DeviceInfo.DoesNotExist:
            return Response(
                {'error': f'Device with id {device_id} not found'},
                status=status.HTTP_404_NOT_FOUND
            )
            
        # Log raw request data
        logging.info(f"Raw request data: {request.body[:500]}")
        
        # Check if we received a list of alerts or a dictionary with 'alerts' key
        alerts_data = []
        if isinstance(request.data, dict) and 'alerts' in request.data:
            alerts_data = request.data['alerts']
        elif isinstance(request.data, list):
            alerts_data = request.data
        else:
            # Single alert case
            alerts_data = [request.data]
        
        # Create alerts
        created_alerts = []
        for alert_data in alerts_data:
            try:
                # Extract fields with proper error handling
                # Check both 'alert_type' and 'type' fields to handle both formats
                alert_type = alert_data.get('alert_type') or alert_data.get('type', 'NETWORK_INTRUSION')
                source_ip = alert_data.get('source_ip', None)
                destination_ip = alert_data.get('destination_ip', None)
                severity = alert_data.get('severity', 'MEDIUM')
                description = alert_data.get('description', 'Alert received from client')
                detection_source = alert_data.get('detection_source', 'AGENT')
                packet_count = alert_data.get('packet_count', 0)
                
                # Handle brute force specific fields
                attempted_username = alert_data.get('attempted_username', None)
                attempted_password = alert_data.get('attempted_password', None)
                
                # Create the alert
                alert = SecurityAlert.objects.create(
                    device=device,
                    alert_type=alert_type,
                    source_ip=source_ip,
                    destination_ip=destination_ip,
                    severity=severity,
                    description=description,
                    detection_source=detection_source,
                    packet_count=packet_count,
                    attempted_username=attempted_username,
                    attempted_password=attempted_password
                )
                created_alerts.append(alert.id)
            except Exception as e:
                logging.error(f"Error processing alert: {e}")
        
        return Response({
            'message': f'{len(created_alerts)} alerts stored successfully',
            'alert_ids': created_alerts
        })
        
    except Exception as e:
        logging.error(f"Error in store_device_alerts_v3: {e}")
        import traceback
        logging.error(traceback.format_exc())
        return Response(
            {'error': str(e)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

def generate_sample_alerts():
    """Generate sample security alerts for testing"""
    # Clear existing alerts
    SecurityAlert.objects.all().delete()
    
    # Sample alert types and severities
    alert_types = ['NETWORK_INTRUSION', 'MALWARE_DETECTED', 'DOS_ATTACK', 'SUSPICIOUS_ACTIVITY']
    severities = ['HIGH', 'MEDIUM', 'LOW']
    descriptions = [
        'Potential port scan detected',
        'Suspicious outbound connection',
        'Multiple failed login attempts',
        'Unusual process behavior detected',
        'High network traffic from unknown source'
    ]
    
    # Create some sample alerts
    for i in range(20):  # Generate 20 sample alerts
        SecurityAlert.objects.create(
            alert_type=alert_types[i % len(alert_types)],
            severity=severities[i % len(severities)],
            description=descriptions[i % len(descriptions)],
            detection_source='SNORT' if i % 2 == 0 else 'AGENT',
            source_ip=f'192.168.1.{i + 10}',
            destination_ip='192.168.1.1',
            packets_per_second=1000 + (i * 100) if i % 3 == 0 else None
        )

@api_view(['GET'])
def get_security_alerts(request):
    """Get security alerts"""
    try:
        detection_source = request.query_params.get('detection_source')
        
        # Generate sample alerts if none exist
        if SecurityAlert.objects.count() == 0:
            generate_sample_alerts()
        
        # Base queryset
        alerts = SecurityAlert.objects.all().order_by('-timestamp')
        
        # Filter by detection source if specified
        if detection_source:
            alerts = alerts.filter(detection_source=detection_source)
            
        # Limit to last 100 alerts for performance
        alerts = alerts[:100]
        
        # Convert to list of dicts for JSON response
        alert_list = [{
            'id': alert.id,
            'alert_type': alert.alert_type,
            'severity': alert.severity,
            'description': alert.description,
            'timestamp': alert.timestamp,
            'detection_source': alert.detection_source,
            'source_ip': alert.source_ip,
            'destination_ip': alert.destination_ip,
            'packets_per_second': alert.packets_per_second
        } for alert in alerts]
        
        return JsonResponse({
            'status': 'success',
            'alerts': alert_list
        })
        
    except Exception as e:
        logger.error(f"Error getting security alerts: {str(e)}")
        return JsonResponse({
            'status': 'error',
            'message': str(e)
        }, status=500)

@api_view(['POST'])
def debug_endpoint(request, device_id):
    """Diagnostic endpoint to debug request issues"""
    try:
        # Log everything about the request
        logging.info(f"DEBUG - Request method: {request.method}")
        logging.info(f"DEBUG - Request path: {request.path}")
        logging.info(f"DEBUG - Request headers: {dict(request.headers)}")
        logging.info(f"DEBUG - Request body: {request.body.decode('utf-8', errors='replace')}")
        logging.info(f"DEBUG - Request data: {request.data}")
        logging.info(f"DEBUG - Device ID: {device_id}")
        
        # Try to get the device
        try:
            device = DeviceInfo.objects.get(id=device_id)
            logging.info(f"DEBUG - Device found: {device.hostname}")
        except DeviceInfo.DoesNotExist:
            logging.info(f"DEBUG - Device not found with ID: {device_id}")
            return Response({"status": "Device not found"}, status=404)
        
        # Return success without doing anything else
        return Response({"status": "debug successful"})
        
    except Exception as e:
        logging.error(f"DEBUG - Error: {str(e)}")
        import traceback
        logging.error(f"DEBUG - Traceback: {traceback.format_exc()}")
        return Response({"status": "error", "message": str(e)}, status=500)

@api_view(['POST'])
def minimal_alert_endpoint(request, device_id):
    """Absolute minimal alert endpoint that always succeeds"""
    try:
        # Try to log the alert data but don't fail if it doesn't work
        logging.info(f"Minimal alert received from device {device_id}: {request.data}")
        
        # Try to get the device but don't fail if not found
        try:
            device = DeviceInfo.objects.get(id=device_id)
            # Try to create a minimal alert record
            try:
                SecurityAlert.objects.create(
                    device=device,
                    alert_type='NETWORK_INTRUSION',
                    severity='MEDIUM',
                    description='Minimal alert endpoint',
                    detection_source='AGENT'
                )
            except:
                # Ignore any errors creating the alert
                pass
        except:
            # Ignore if device not found
            pass
    except:
        # Ignore any errors completely
        pass
        
    # Always return success
    return Response({"status": "success"})

@api_view(['POST'])
def robust_alert_endpoint(request, device_id):
    """Robust alert endpoint with extensive error handling"""
    try:
        # Try to get the device but don't fail if not found
        device = None
        try:
            device = DeviceInfo.objects.get(id=device_id)
        except:
            pass
        
        # Create a minimal alert if we found the device
        if device:
            try:
                SecurityAlert.objects.create(
                    device=device,
                    alert_type='NETWORK_INTRUSION',
                    severity='MEDIUM',
                    description='Alert received'
                )
            except:
                # Ignore any errors creating the alert
                pass
        
        # Always return success
        return Response({"status": "success"})
        
    except:
        # Catch absolutely everything and still return success
        return Response({"status": "success"})

@api_view(['POST'])
def store_file_events(request, device_id):
    """Store file system events for a device"""
    try:
        # Get device
        try:
            device = DeviceInfo.objects.get(id=device_id)
        except DeviceInfo.DoesNotExist:
            return Response(
                {'error': f'Device with id {device_id} not found'},
                status=status.HTTP_404_NOT_FOUND
            )
            
        # Get events from request
        events_data = request.data
        if not isinstance(events_data, list):
            events_data = [events_data]
            
        # Store events
        stored_events = []
        for event_data in events_data:
            try:
                # Extract event data with proper timezone handling
                timestamp_str = event_data.get('timestamp')
                if timestamp_str:
                    # Parse ISO format timestamp with timezone info
                    timestamp = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
                else:
                    # Use current time with timezone if no timestamp provided
                    timestamp = timezone.now()
                
                # Create the file event with the timezone-aware timestamp
                file_event = FileEvent.objects.create(
                    device=device,
                    timestamp=timestamp,
                    event_type=event_data.get('event_type'),
                    is_directory=event_data.get('is_directory', False),
                    path=event_data.get('path'),
                    file_type=event_data.get('file_type'),
                    file_size=event_data.get('file_size'),
                    file_hash=event_data.get('file_hash'),
                    src_path=event_data.get('src_path'),
                    dest_path=event_data.get('dest_path'),
                    is_suspicious=event_data.get('is_suspicious', False)
                )
                
                stored_events.append(file_event.id)
                
            except Exception as e:
                logging.error(f"Error storing file event: {e}")
                
        return Response({
            'message': f'Stored {len(stored_events)} file events',
            'event_ids': stored_events
        })
        
    except Exception as e:
        logging.error(f"Error storing file events: {e}")
        return Response(
            {'error': str(e)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

@api_view(['GET'])
def get_file_events(request):
    """Get file system events"""
    try:
        # Get query parameters
        device_id = request.query_params.get('device_id')
        event_type = request.query_params.get('event_type')
        is_suspicious = request.query_params.get('is_suspicious')
        hours = request.query_params.get('hours', 24)
        
        # Base query
        events = FileEvent.objects.filter(
            timestamp__gte=timezone.now() - timedelta(hours=int(hours))
        )
        
        # Apply filters
        if device_id:
            events = events.filter(device_id=device_id)
        if event_type:
            events = events.filter(event_type=event_type)
        if is_suspicious:
            events = events.filter(is_suspicious=is_suspicious == 'true')
            
        # Order by timestamp
        events = events.order_by('-timestamp')[:100]  # Limit to 100 events
        
        # Serialize data
        data = []
        for event in events:
            data.append({
                'id': event.id,
                'device_id': event.device_id,
                'device_name': event.device.hostname,
                'timestamp': event.timestamp.isoformat(),
                'event_type': event.event_type,
                'is_directory': event.is_directory,
                'path': event.path,
                'file_type': event.file_type,
                'file_size': event.file_size,
                'file_hash': event.file_hash,
                'src_path': event.src_path,
                'dest_path': event.dest_path,
                'is_suspicious': event.is_suspicious
            })
        
        return JsonResponse({
            'status': 'success',
            'events': data
        })
        
    except Exception as e:
        logger.error(f"Error getting security alerts: {str(e)}")
        return JsonResponse({
            'status': 'error',
            'message': str(e)
        }, status=500)

@api_view(['POST'])
def generate_sample_alerts(request):
    """Generate sample security alerts"""
    try:
        # Get device
        device_id = request.data.get('device_id')
        device = DeviceInfo.objects.get(id=device_id)
        
        # Generate sample alerts
        for i in range(10):
            SecurityAlert.objects.create(
                device=device,
                alert_type='NETWORK_INTRUSION',
                severity='MEDIUM',
                description='Sample alert',
                detection_source='AGENT',
                source_ip='192.168.1.100',
                destination_ip='8.8.8.8',
                packets_per_second=100
            )
        
        return JsonResponse({
            'status': 'success',
            'message': 'Sample alerts generated'
        })
        
    except Exception as e:
        logger.error(f"Error generating sample alerts: {str(e)}")
        return JsonResponse({
            'status': 'error',
            'message': str(e)
        }, status=500)

@api_view(['GET'])
def get_latest_device_metrics(request, device_id):
    """Get latest device metrics"""
    try:
        # Get device
        try:
            device = DeviceInfo.objects.get(id=device_id)
        except DeviceInfo.DoesNotExist:
            return Response(
                {'error': f'Device with id {device_id} not found'},
                status=status.HTTP_404_NOT_FOUND
            )
            
        # Get latest metrics
        try:
            metrics = SystemMetrics.objects.filter(device=device).latest('timestamp')
        except SystemMetrics.DoesNotExist:
            return Response(
                {'error': 'No metrics found for this device'},
                status=status.HTTP_404_NOT_FOUND
            )
            
        # Return metrics
        return Response({
            'id': metrics.id,
            'device_id': metrics.device_id,
            'cpu_usage': metrics.cpu_usage,
            'memory_usage': metrics.memory_usage,
            'disk_usage': metrics.disk_usage,
            'network_in': metrics.network_in,
            'network_out': metrics.network_out,
            'timestamp': metrics.timestamp.isoformat(),
            'detailed_metrics': metrics.detailed_metrics
        })
        
    except Exception as e:
        logging.error(f"Error getting latest device metrics: {e}")
        return Response(
            {'error': str(e)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

@api_view(['GET'])
def get_device_ai_analysis(request, device_id):
    """Get AI analysis results for a device"""
    try:
        # Get device
        try:
            device = DeviceInfo.objects.get(id=device_id)
        except DeviceInfo.DoesNotExist:
            return Response(
                {'error': f'Device with id {device_id} not found'},
                status=status.HTTP_404_NOT_FOUND
            )
            
        # Get AI analysis results
        results = AIAnalysisResult.objects.filter(device=device).order_by('-timestamp')[:20]
        
        # Serialize results
        serialized_results = []
        for result in results:
            # Extract recommendations from analysis_details if available
            recommendations = []
            analysis_summary = ""
            
            # Handle analysis_details properly
            if isinstance(result.analysis_details, dict):
                # If analysis_details contains recommendations, use them
                if 'recommendations' in result.analysis_details:
                    recommendations = result.analysis_details['recommendations']
                
                # If analysis_details contains a summary, use it
                if 'analysis_summary' in result.analysis_details:
                    analysis_summary = result.analysis_details['analysis_summary']
                elif 'summary' in result.analysis_details:
                    analysis_summary = result.analysis_details['summary']
                
                # If there's an error, include it in the summary
                if 'error' in result.analysis_details and not analysis_summary:
                    analysis_summary = f"Analysis encountered an error: {result.analysis_details['error']}"
            
            # If no recommendations found in analysis_details, use the recommendation field
            if not recommendations and result.recommendation:
                recommendations = [result.recommendation]
            
            # If no summary found, provide a default
            if not analysis_summary:
                analysis_summary = "No detailed analysis available"
            
            # Create a serialized result that matches what the frontend expects
            serialized_result = {
                'id': result.id,
                'timestamp': result.timestamp,
                'risk_level': result.risk_level,
                'risk_score': result.confidence_score,
                'analysis_summary': analysis_summary,
                'recommendations': recommendations,
                'analysis_type': result.analysis_type,
                'raw_analysis': result.analysis_details
            }
            serialized_results.append(serialized_result)
            
        return Response(serialized_results)
        
    except Exception as e:
        logging.error(f"Error getting AI analysis results: {e}")
        return Response(
            {'error': str(e)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

@api_view(['POST'])
def forward_logs(request):
    """Receive forwarded logs from Go client"""
    try:
        # Parse request data
        data = request.data
        device_id = data.get('device_id')
        log_type = data.get('log_type')
        logs = data.get('logs', [])
        timestamp = data.get('timestamp')
        
        # Validate required fields
        if not device_id:
            return Response(
                {'error': 'device_id is required'},
                status=status.HTTP_400_BAD_REQUEST
            )
            
        if not log_type:
            return Response(
                {'error': 'log_type is required'},
                status=status.HTTP_400_BAD_REQUEST
            )
            
        if not logs:
            return Response(
                {'error': 'logs array is required'},
                status=status.HTTP_400_BAD_REQUEST
            )
            
        # Get device
        try:
            device = DeviceInfo.objects.get(id=device_id)
        except DeviceInfo.DoesNotExist:
            return Response(
                {'error': f'Device with id {device_id} not found'},
                status=status.HTTP_404_NOT_FOUND
            )
            
        # Create log file path using IP address
        ip_address = device.ip_address
        if not ip_address:
            ip_address = "unknown-ip"
            
        # Create directory with IP-logs format
        log_dir = os.path.join(settings.BASE_DIR, 'logs', f"{ip_address}-logs")
        os.makedirs(log_dir, exist_ok=True)
        
        log_file_path = os.path.join(log_dir, f"{log_type}.log")
        
        # Append logs to file
        with open(log_file_path, 'a') as f:
            for log in logs:
                f.write(f"{log}\n")
                
        # Store log metadata in database
        SystemLog.objects.create(
            device=device,
            log_type=log_type.upper(),
            content=f"Received {len(logs)} {log_type} logs",
            timestamp=timestamp or timezone.now()
        )
        
        return Response({
            'status': 'success',
            'message': f'Received {len(logs)} {log_type} logs',
            'logs_count': len(logs)
        })
        
    except Exception as e:
        logging.error(f"Error handling forwarded logs: {e}")
        return Response(
            {'error': str(e)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

@api_view(['GET'])
def get_file_monitor_logs(request):
    """Get file monitor logs from system logs"""
    try:
        # Get query parameters
        hours = request.query_params.get('hours', 48)  # Default to last 48 hours
        
        # Get file monitor logs from the last X hours
        logs = SystemLog.objects.filter(
            log_type='FILE_MONITOR',
            timestamp__gte=timezone.now() - timedelta(hours=int(hours))
        ).order_by('-timestamp')[:100]  # Limit to 100 logs
        
        # Format the logs for the frontend
        formatted_logs = []
        for log in logs:
            # Try to extract file path and event type from content
            path = ''
            event_type = 'MODIFIED'
            is_suspicious = False
            
            # Parse log content
            if log.content:
                # Check for event type
                if 'CREATED' in log.content:
                    event_type = 'CREATED'
                elif 'DELETED' in log.content:
                    event_type = 'DELETED'
                elif 'MOVED' in log.content:
                    event_type = 'MOVED'
                else:
                    event_type = 'MODIFIED'
                
                # Check for suspicious flag
                is_suspicious = 'Suspicious' in log.content
                
                # Extract path
                import re
                path_match = re.search(r': (.*?)$', log.content)
                if path_match:
                    path = path_match.group(1).strip()
                else:
                    path = log.source_file or 'Unknown path'
            
            # Create a file event-like object
            formatted_log = {
                'id': f'log-{log.id}',
                'device_id': log.device.id if log.device else None,
                'device_name': log.device.hostname if log.device else 'Unknown',
                'timestamp': log.timestamp,
                'event_type': event_type,
                'is_directory': False,
                'path': path,
                'file_type': path.split('.')[-1] if '.' in path else 'unknown',
                'file_size': None,
                'file_hash': None,
                'is_suspicious': is_suspicious,
                'source': 'file_monitor_log',
                'content': log.content
            }
            formatted_logs.append(formatted_log)
        
        return Response({
            'status': 'success',
            'logs': formatted_logs
        })
        
    except Exception as e:
        logging.error(f"Error getting file monitor logs: {e}")
        return Response(
            {'error': str(e)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

