from django.contrib import admin

# Register your models here.


from .models import Device, Log

admin.site.register(Device)
admin.site.register(Log)