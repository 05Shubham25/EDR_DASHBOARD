from rest_framework import serializers
from .models import DeviceInfo, SystemMetrics, SystemEvent, AIAnalysisResult, LogAnalysis, FileEvent

class DeviceInfoSerializer(serializers.ModelSerializer):
    class Meta:
        model = DeviceInfo
        fields = '__all__'

class SystemMetricsSerializer(serializers.ModelSerializer):
    class Meta:
        model = SystemMetrics
        fields = ['device', 'cpu_usage', 'memory_usage', 'disk_usage', 
                 'network_in', 'network_out', 'timestamp']
        read_only_fields = ['timestamp']  # Server will set this
        
    def validate(self, data):
        """
        Validate the metrics data
        """
        # Ensure all numeric fields are float values between 0 and 100
        for field in ['cpu_usage', 'memory_usage', 'disk_usage']:
            value = data.get(field)
            if value is not None:
                if not isinstance(value, (int, float)):
                    raise serializers.ValidationError(f"{field} must be a number")
                if not 0 <= float(value) <= 100:
                    raise serializers.ValidationError(f"{field} must be between 0 and 100")
                data[field] = float(value)
        
        # Network rates can be any positive number
        for field in ['network_in', 'network_out']:
            value = data.get(field)
            if value is not None:
                if not isinstance(value, (int, float)):
                    raise serializers.ValidationError(f"{field} must be a number")
                if float(value) < 0:
                    raise serializers.ValidationError(f"{field} cannot be negative")
                data[field] = float(value)
        
        return data

class SystemEventSerializer(serializers.ModelSerializer):
    class Meta:
        model = SystemEvent
        fields = ['device', 'event_type', 'severity', 'description', 'timestamp']

class AIAnalysisResultSerializer(serializers.ModelSerializer):
    class Meta:
        model = AIAnalysisResult
        fields = '__all__'

class LogAnalysisSerializer(serializers.ModelSerializer):
    class Meta:
        model = LogAnalysis
        fields = '__all__'

class FileEventSerializer(serializers.ModelSerializer):
    class Meta:
        model = FileEvent
        fields = ['id', 'device', 'timestamp', 'event_type', 'is_directory', 
                 'path', 'file_type', 'file_size', 'file_hash', 
                 'src_path', 'dest_path', 'is_suspicious']
        read_only_fields = ['id'] 