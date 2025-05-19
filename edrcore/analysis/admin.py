from django.contrib import admin
from .models import (
    DeviceInfo, SystemMetrics, SystemEvent,
    AIAnalysisResult, LogAnalysis, ThreatIndicator,
    SystemLog, SecurityAlert,FileEvent
)

# Register your models here.
admin.site.register(DeviceInfo)
admin.site.register(SystemMetrics)
admin.site.register(SystemEvent)
admin.site.register(AIAnalysisResult)
admin.site.register(LogAnalysis)
admin.site.register(ThreatIndicator)
admin.site.register(SystemLog)
admin.site.register(SecurityAlert)
admin.site.register(FileEvent)
