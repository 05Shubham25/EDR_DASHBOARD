from django.db import models
from django.utils import timezone

class DeviceInfo(models.Model):
    """
    Model to store device information
    """
    hostname = models.CharField(max_length=255)
    os_type = models.CharField(max_length=50)  # 'linux', 'windows', etc.
    os_version = models.CharField(max_length=255)  # Added this field
    ip_address = models.GenericIPAddressField()
    is_active = models.BooleanField(default=True)
    total_ram = models.FloatField(default=0.0)  # Added default
    total_storage = models.FloatField(default=0.0)  # Added default
    created_at = models.DateTimeField(auto_now_add=True)
    last_seen = models.DateTimeField(auto_now=True)
    
    def __str__(self):
        return f"{self.hostname} ({self.os_type} {self.os_version})"

class SystemMetrics(models.Model):
    device = models.ForeignKey(DeviceInfo, on_delete=models.CASCADE)
    cpu_usage = models.FloatField()
    memory_usage = models.FloatField()
    disk_usage = models.FloatField()
    network_in = models.FloatField()
    network_out = models.FloatField()
    timestamp = models.DateTimeField(auto_now_add=True)
    detailed_metrics = models.JSONField(null=True, blank=True)  # Store detailed metrics as JSON

    class Meta:
        ordering = ['-timestamp']
        indexes = [
            models.Index(fields=['device', 'timestamp']),
        ]

class SystemEvent(models.Model):
    SEVERITY_CHOICES = [
        ('INFO', 'Information'),
        ('WARNING', 'Warning'),
        ('ERROR', 'Error'),
        ('CRITICAL', 'Critical'),
    ]

    device = models.ForeignKey(DeviceInfo, on_delete=models.CASCADE)
    timestamp = models.DateTimeField(default=timezone.now)
    event_type = models.CharField(max_length=100)
    severity = models.CharField(max_length=10, choices=SEVERITY_CHOICES)
    description = models.TextField()
    source = models.CharField(max_length=100)
    
    class Meta:
        ordering = ['-timestamp']

class AIAnalysisResult(models.Model):
    RISK_LEVELS = [
        ('LOW', 'Low Risk'),
        ('MEDIUM', 'Medium Risk'),
        ('HIGH', 'High Risk'),
        ('CRITICAL', 'Critical Risk'),
    ]

    device = models.ForeignKey(DeviceInfo, on_delete=models.CASCADE)
    event = models.ForeignKey(SystemEvent, on_delete=models.CASCADE, null=True, blank=True)
    timestamp = models.DateTimeField(default=timezone.now)
    analysis_type = models.CharField(max_length=100)
    risk_level = models.CharField(max_length=10, choices=RISK_LEVELS)
    confidence_score = models.FloatField()
    analysis_details = models.JSONField()
    recommendation = models.TextField()

    class Meta:
        ordering = ['-timestamp']

class ThreatIndicator(models.Model):
    INDICATOR_TYPES = [
        ('IP', 'IP Address'),
        ('DOMAIN', 'Domain'),
        ('FILE_HASH', 'File Hash'),
        ('PROCESS', 'Process Name'),
        ('REGISTRY', 'Registry Key'),
    ]

    indicator_type = models.CharField(max_length=20, choices=INDICATOR_TYPES)
    value = models.CharField(max_length=255)
    description = models.TextField()
    created_at = models.DateTimeField(default=timezone.now)
    last_seen = models.DateTimeField(null=True, blank=True)
    is_active = models.BooleanField(default=True)

    class Meta:
        unique_together = ['indicator_type', 'value']

class SystemLog(models.Model):
    LOG_TYPES = [
        ('SYSTEM', 'System Log'),
        ('SECURITY', 'Security Log'),
        ('APPLICATION', 'Application Log'),
        ('NETWORK', 'Network Log'),
        ('FILE_MONITOR', 'File Monitor Log')
    ]

    device = models.ForeignKey(DeviceInfo, on_delete=models.CASCADE)
    log_type = models.CharField(max_length=20, choices=LOG_TYPES)
    content = models.TextField()
    source_file = models.CharField(max_length=255)
    source_ip = models.GenericIPAddressField(null=True, blank=True)
    destination_ip = models.GenericIPAddressField(null=True, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)
    is_analyzed = models.BooleanField(default=False)

    class Meta:
        ordering = ['-timestamp']
        indexes = [
            models.Index(fields=['source_ip']),
            models.Index(fields=['destination_ip']),
        ]

    def __str__(self):
        return f"{self.log_type} - {self.source_ip} - {self.timestamp}"

class LogAnalysis(models.Model):
    device = models.ForeignKey(DeviceInfo, on_delete=models.CASCADE)
    logs = models.ManyToManyField(SystemLog)
    
    # Analysis results
    system_analysis = models.JSONField(null=True, blank=True)
    security_analysis = models.JSONField(null=True, blank=True)
    application_analysis = models.JSONField(null=True, blank=True)
    network_analysis = models.JSONField(null=True, blank=True)
    
    # Summary statistics
    total_logs = models.IntegerField(default=0)
    safe_logs = models.IntegerField(default=0)
    suspicious_logs = models.IntegerField(default=0)
    malicious_logs = models.IntegerField(default=0)
    
    analyzed_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        ordering = ['-analyzed_at']

    def calculate_risk_percentage(self):
        """
        Calculate risk percentage based on log analysis
        """
        if self.total_logs == 0:
            return 0
        return (self.suspicious_logs + self.malicious_logs) / self.total_logs * 100

class SecurityAlert(models.Model):
    ALERT_TYPES = [
        ('DOS_ATTACK', 'DoS Attack'),
        ('BRUTE_FORCE', 'Brute Force'),
        ('MALWARE', 'Malware Detection'),
        ('NETWORK_INTRUSION', 'Network Intrusion'),
    ]
    
    SEVERITY_LEVELS = [
        ('LOW', 'Low'),
        ('MEDIUM', 'Medium'),
        ('HIGH', 'High'),
        ('CRITICAL', 'Critical')
    ]
    
    DETECTION_SOURCES = [
        ('AGENT', 'EDR Agent'),
        ('SNORT', 'Snort IDS'),
        ('AI', 'AI Analysis')
    ]
    
    device = models.ForeignKey(DeviceInfo, on_delete=models.CASCADE)
    alert_type = models.CharField(max_length=50, choices=ALERT_TYPES)
    source_ip = models.GenericIPAddressField(null=True, blank=True)
    destination_ip = models.GenericIPAddressField(null=True, blank=True)
    severity = models.CharField(max_length=20, choices=SEVERITY_LEVELS, default='MEDIUM')
    description = models.TextField()
    detection_source = models.CharField(max_length=20, choices=DETECTION_SOURCES, default='AGENT')
    raw_log = models.TextField(null=True, blank=True)
    packet_count = models.IntegerField(default=0)
    packets_per_second = models.IntegerField(default=0)
    timestamp = models.DateTimeField(auto_now_add=True)
    is_resolved = models.BooleanField(default=False)
    resolved_at = models.DateTimeField(null=True, blank=True)
    resolution_notes = models.TextField(null=True, blank=True)
    
    # Brute force attack specific fields
    attempted_username = models.CharField(max_length=255, null=True, blank=True)
    attempted_password = models.CharField(max_length=255, null=True, blank=True)
    total_attempts = models.IntegerField(default=0)
    unique_usernames = models.JSONField(default=list, null=True, blank=True)  # List of unique usernames tried
    unique_passwords = models.JSONField(default=list, null=True, blank=True)  # List of unique passwords tried

    class Meta:
        ordering = ['-timestamp']

class FileEvent(models.Model):
    """Model to store file system events"""
    EVENT_TYPES = [
        ('CREATED', 'Created'),
        ('DELETED', 'Deleted'),
        ('MODIFIED', 'Modified'),
        ('MOVED', 'Moved/Renamed'),
    ]
    
    device = models.ForeignKey(DeviceInfo, on_delete=models.CASCADE)
    timestamp = models.DateTimeField(default=timezone.now)
    event_type = models.CharField(max_length=20, choices=EVENT_TYPES)
    is_directory = models.BooleanField(default=False)
    path = models.TextField()
    file_type = models.CharField(max_length=50, null=True, blank=True)
    file_size = models.BigIntegerField(null=True, blank=True)
    file_hash = models.CharField(max_length=64, null=True, blank=True)
    src_path = models.TextField(null=True, blank=True)  # For moved events
    dest_path = models.TextField(null=True, blank=True)  # For moved events
    is_suspicious = models.BooleanField(default=False)
    
    class Meta:
        ordering = ['-timestamp']
        indexes = [
            models.Index(fields=['device', 'timestamp']),
            models.Index(fields=['event_type']),
            models.Index(fields=['is_suspicious']),
        ]