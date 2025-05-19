from django.db import models

class Device(models.Model):
    name = models.CharField(max_length=255)
    ip_address = models.GenericIPAddressField()
    os_type = models.CharField(max_length=50, choices=[('Ubuntu', 'Ubuntu'), ('Windows', 'Windows'),('Unix', 'Unix')]) 
    username = models.CharField(max_length=255, blank=True, null=True)
    password = models.CharField(max_length=255, blank=True, null=True)

    def __str__(self):
        return self.name

class Log(models.Model):
    device = models.ForeignKey(Device, on_delete=models.CASCADE)
    timestamp = models.DateTimeField(auto_now_add=True)
    message = models.TextField()

    def __str__(self):
        return f"Log from {self.device.name} at {self.timestamp}"
