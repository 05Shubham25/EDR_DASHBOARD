from django.urls import path, include
from rest_framework.routers import DefaultRouter
from . import views
from django_filters.rest_framework import DjangoFilterBackend

router = DefaultRouter()

# Register viewset with filter backend
device_viewset = views.DeviceViewSet.as_view({'get': 'list', 'post': 'create'})
device_viewset.filter_backends = [DjangoFilterBackend]

# Register the routes
router.register(r'devices', views.DeviceViewSet)

urlpatterns = [
    path('', include(router.urls)),
    path('system-stats/<int:device_id>/', views.get_system_stats, name='system-stats'),
    path('store-logs/', views.store_logs, name='store-logs'),
    path('analyze-logs/', views.analyze_logs, name='analyze-logs'),
    path('logs/by-ip/', views.get_logs_by_ip, name='logs-by-ip'),
    path('network-traffic/', views.get_network_traffic, name='network-traffic'),
    path('network-traffic/store/', views.store_network_traffic, name='store-network-traffic'),
    path('devices/<int:device_id>/events/', views.store_device_events, name='store-device-events'),
    path('devices/<int:device_id>/metrics/', views.store_device_metrics, name='store-device-metrics'),
    path('devices/<int:device_id>/alerts/', views.robust_alert_endpoint, name='store-device-alerts'),
    path('devices/<int:device_id>/snort-alerts/', views.robust_alert_endpoint, name='store-snort-alerts'),
    path('security-alerts/', views.get_security_alerts, name='security-alerts'),
    path('debug/<int:device_id>/', views.debug_endpoint, name='debug-endpoint'),
    path('devices/<int:device_id>/file-events/', views.store_file_events, name='store-file-events'),
    path('file-events/', views.get_file_events, name='get-file-events'),
    path('devices/<int:device_id>/metrics/latest/', views.get_latest_device_metrics, name='get-latest-device-metrics'),
    path('devices/<int:device_id>/ai-analysis/', views.get_device_ai_analysis, name='get-device-ai-analysis'),
    
    # Add new simplified alert endpoints that are more robust
    path('minimal-alert/<int:device_id>/', views.minimal_alert_endpoint, name='minimal-alert'),
    path('robust-alert/<int:device_id>/', views.robust_alert_endpoint, name='robust-alert'),
    
    # Add endpoint for file monitor logs
    path('file-monitor-logs/', views.get_file_monitor_logs, name='get-file-monitor-logs'),
]
