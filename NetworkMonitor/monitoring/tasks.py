

import paramiko
import winrm
from celery import shared_task
from .models import Device, Log

@shared_task
def fetch_device_logs(device_id):
    device = Device.objects.get(id=device_id)
    
    try:
        if device.os_type == "Ubuntu":
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(device.ip_address, username=device.username, password=device.password)
            
            stdin, stdout, stderr = client.exec_command("cat /var/log/*.log")
            logs = stdout.read().decode('utf-8')
            client.close()

            # Store logs in the database
            Log.objects.create(device=device, message=logs)
        
        elif device.os_type == "Windows":
            session = winrm.Session(
                f"http://{device.ip_address}:5985/wsman",
                auth=(device.username, device.password),
                transport='ntlm'
            )
            
            # List all .evtx files in the directory
            result = session.run_ps("Get-ChildItem -Path 'C:\\Windows\\System32\\winevt\\Logs\\*.evtx' | Select-Object FullName")
            evtx_files = result.std_out.decode('utf-8').strip().splitlines()
            
            # Process each log file
            for evtx_file in evtx_files:
                log_path = evtx_file.strip()
                log_type = log_path.split('\\')[-1]  # Extract the file name as the log type
                result = session.run_ps(f"Get-WinEvent -Path '{log_path}' -MaxEvents 100 | Select-Object TimeCreated, LevelDisplayName, Message")
                logs = result.std_out.decode('utf-8')
                
                Log.objects.create(device=device, message=f"{log_type} Logs:\n{logs}")
    
    except paramiko.AuthenticationException as e:
        # Handle SSH authentication errors
        print(f"SSH Authentication failed for device {device_id}: {e}")
    except winrm.exceptions.WinRMError as e:
        # Handle WinRM errors
        print(f"WinRM error for device {device_id}: {e}")
    except Exception as e:
        # Handle any other exceptions
        print(f"An error occurred while fetching logs for device {device_id}: {e}")
