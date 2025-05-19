from django.shortcuts import render, redirect, get_object_or_404
from django.http import HttpResponse
from .models import Device, Log
from .tasks import fetch_device_logs
from django.http import JsonResponse

from .forms import DeviceForm

def add_device(request):
    if request.method == 'POST':
        form = DeviceForm(request.POST)
        if form.is_valid():
            form.save()
            return redirect('device_list')  # Redirect to a list of devices or any other relevant page
    else:
        form = DeviceForm()
    return render(request, 'add_device.html', {'form': form})



def device_list(request):
    devices = Device.objects.all()
    return render(request, 'device_list.html', {'devices': devices})

def device_detail(request, device_id):
    device = get_object_or_404(Device, pk=device_id)
    logs = Log.objects.filter(device=device)
    return render(request, 'device_detail.html', {'device': device, 'logs': logs})

def fetch_logs(request, device_id):
    device = get_object_or_404(Device, pk=device_id)
    fetch_device_logs.delay(device.id)  # Run task asynchronously
    return redirect('device_detail', device_id=device.id)


def device_logs_json(request, device_id):
    device = Device.objects.get(id=device_id)
    logs = Log.objects.filter(device=device).order_by('-timestamp')

    log_data = [
        {
            "timestamp": log.timestamp,
            "message": log.message,
        }
        for log in logs
    ]

    return JsonResponse(log_data, safe=False)