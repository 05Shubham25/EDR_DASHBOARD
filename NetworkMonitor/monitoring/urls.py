# app/urls.py

from django.urls import path
from monitoring import views

urlpatterns = [
    path('', views.device_list, name='device_list'),
    path('add-device/', views.add_device, name='add_device'),
    path('device/<int:device_id>/', views.device_detail, name='device_detail'),
    path('device/<int:device_id>/fetch/', views.fetch_logs, name='fetch_logs'),
    path('device/<int:device_id>/logs/json/', views.device_logs_json, name='device_logs_json'),
]
