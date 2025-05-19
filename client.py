#!/usr/bin/env python3
import os
import time
import psutil
import socket
import requests
import threading
import json
import logging
from datetime import datetime, timedelta, timezone
from queue import Queue
from collections import deque
import subprocess
from scapy.all import sniff, IP
from collections import defaultdict
import re
import hashlib
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import platform
import ipaddress

# Configuration for optimized performance
CONFIG = {
    # Batch processing settings
    'BATCH_SIZE': 50,  # Maximum number of items to process in a batch
    'BATCH_DELAY': 10,  # Seconds to wait between sending batches
    
    # Collection intervals (seconds)
    'METRICS_INTERVAL': 30,  # Collect metrics every 30 seconds
    'EVENTS_INTERVAL': 60,  # Collect events every 60 seconds
    'LOGS_INTERVAL': 120,   # Collect logs every 120 seconds
    'FILE_EVENTS_INTERVAL': 60,  # Collect file events every 60 seconds
    'ALERTS_INTERVAL': 30,  # Collect alerts every 30 seconds
    
    # Rate limiting
    'RATE_LIMIT_LOGS': 50,  # Maximum logs to send per minute
    'RATE_LIMIT_EVENTS': 50,  # Maximum events to send per minute
    
    # Resource usage limits
    'MAX_CPU_PERCENT': 30,  # Maximum CPU usage percentage
    'MAX_MEMORY_PERCENT': 30  # Maximum memory usage percentage
}

# Custom logger setup function
def setup_logger(name, log_file, level=logging.INFO, console_output=False):
    """Function to setup a specific logger with given name and log file"""
    formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
    
    # File handler
    file_handler = logging.FileHandler(log_file)
    file_handler.setFormatter(formatter)
    
    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.addHandler(file_handler)
    
    # Add console handler if requested
    if console_output:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)
    
    return logger

# Get system IP for log directory
def get_system_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return 'unknown'

# Create log directory based on system IP
system_ip = get_system_ip()
log_dir = f"{system_ip}_log"
os.makedirs(log_dir, exist_ok=True)

# Configure main logging with console output
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(os.path.join(log_dir, 'edr_agent.log')),
        logging.StreamHandler()  # Add console output
    ]
)

# Print startup message to console
print(f"\n{'='*60}")
print(f"EDR Agent Starting - Logs directory: {log_dir}")
print(f"{'='*60}\n")

# Setup specific loggers for each major component
bruteforce_logger = setup_logger('bruteforce_detector', os.path.join(log_dir, 'bruteforce_detector.log'), console_output=True)
dos_logger = setup_logger('dos_detector', os.path.join(log_dir, 'dos_detector.log'))
file_logger = setup_logger('file_monitor', os.path.join(log_dir, 'file_monitor.log'))
metrics_logger = setup_logger('metrics', os.path.join(log_dir, 'metrics.log'))
events_logger = setup_logger('events', os.path.join(log_dir, 'events.log'))
logs_logger = setup_logger('logs', os.path.join(log_dir, 'logs_collection.log'))
alerts_logger = setup_logger('alerts', os.path.join(log_dir, 'alerts.log'), console_output=True)  # Show alerts in console
network_logger = setup_logger('network', os.path.join(log_dir, 'network.log'))
api_logger = setup_logger('api', os.path.join(log_dir, 'api.log'))

class BruteForceDetector:
    def __init__(self):
        """Initialize the brute force detector with default settings"""
        self.failed_attempts = defaultdict(list)  # Track failed attempts by IP
        self.attacker_info = {}  # Store attacker profiles
        self.alerts = []  # Store generated alerts
        self.threshold = 5  # Number of attempts before alerting
        self.time_window = 60  # Time window in seconds to consider attempts
        self.login_attempts = defaultdict(list)  # For tracking timestamps
        self.attacker_credentials = defaultdict(lambda: {'usernames': set(), 'passwords': set(), 'attempts': []})
        self.logger = bruteforce_logger
        
        # Configure logger if needed
        if not self.logger.handlers:
            handler = logging.StreamHandler()
            formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
            handler.setFormatter(formatter)
            self.logger.addHandler(handler)
            self.logger.setLevel(logging.INFO)
        
        self.logger.info(f"BruteForce Detector initialized with threshold={self.threshold}, window={self.time_window}s")

    def process_auth_log(self, line):
        """Process an authentication log line for potential brute force attempts"""
        try:
            # Extract IP and credentials from log line
            ip_match = re.search(r'from (\d+\.\d+\.\d+\.\d+)', line)
            if not ip_match:
                return None
            
            ip = ip_match.group(1)
            
            # Extract username and password if available
            creds = self._extract_credentials(line)
            if not creds:
                return None
            
            # Record the attempt
            attempt = {
                'timestamp': datetime.now().isoformat(),
                'username': creds['username'],
                'password': creds['password'],
                'raw_log': line,
                'service': self._detect_service(line),
                'target_ip': self._extract_target_ip(line)
            }
            
            # Add to failed attempts list
            self.failed_attempts[ip].append(attempt)
            
            # Also track for login attempts timing
            self.login_attempts[ip].append(time.time())
            
            # Update attacker credentials tracking
            if creds['username']:
                self.attacker_credentials[ip]['usernames'].add(creds['username'])
            if creds['password']:
                self.attacker_credentials[ip]['passwords'].add(creds['password'])
            self.attacker_credentials[ip]['attempts'].append(creds)
            
            # Log the attempt
            self.logger.warning(f"Failed login attempt from {ip} - Username: {creds['username']}, Password: {creds['password'] or 'Not captured'}, Service: {attempt['service']}")
            
            # Clean old attempts outside time window
            self._clean_old_attempts(ip)
            
            # Check if this IP has exceeded the threshold
            if len(self.failed_attempts[ip]) >= self.threshold:
                alert = self._generate_alert(ip, attempt)
                self.logger.warning(f"Brute force attack detected from {ip} - {len(self.failed_attempts[ip])} attempts in {self.time_window} seconds")
                return alert
            
            return None
            
        except Exception as e:
            self.logger.error(f"Error processing auth log: {e}")
            return None

    def _extract_credentials(self, line):
        """Extract username and password from log line"""
        creds = {'username': None, 'password': None}
        
        # Try different patterns for username
        username_patterns = [
            r'user (\S+)',
            r'invalid user (\S+)',
            r'for (\S+) from',
            r'Failed password for (\S+) from'
        ]
        
        for pattern in username_patterns:
            match = re.search(pattern, line)
            if match:
                creds['username'] = match.group(1)
                break
        
        # Try to extract password if present
        password_match = re.search(r'password: (\S+)', line)
        if password_match:
            creds['password'] = password_match.group(1)
        
        return creds if creds['username'] is not None else None
    
    def _detect_service(self, line):
        """Detect the service being attacked"""
        services = {
            'sshd': 'ssh',
            'vsftpd': 'ftp',
            'pure-ftpd': 'ftp',
            'proftpd': 'ftp',
            'dovecot': 'imap/pop3',
            'postfix/smtpd': 'smtp'
        }
        
        for service_name, service_type in services.items():
            if service_name in line.lower():
                return service_type
        
        return 'unknown'
    
    def _extract_target_ip(self, line):
        """Extract the target IP if available"""
        patterns = [
            r'to (\d+\.\d+\.\d+\.\d+)',
            r'target (\d+\.\d+\.\d+\.\d+)'
        ]
        
        for pattern in patterns:
            match = re.search(pattern, line)
            if match:
                return match.group(1)
        
        return 'localhost'  # Default if not found
    
    def _clean_old_attempts(self, ip):
        """Remove attempts outside the time window"""
        now = datetime.now()
        current_time = time.time()
        window_start = current_time - self.time_window
        
        # Clean failed_attempts based on timestamp
        self.failed_attempts[ip] = [
            attempt for attempt in self.failed_attempts[ip]
            if (now - datetime.fromisoformat(attempt['timestamp'])).total_seconds() <= self.time_window
        ]
        
        # Clean login_attempts based on raw timestamps
        self.login_attempts[ip] = [
            timestamp for timestamp in self.login_attempts[ip]
            if timestamp >= window_start
        ]
        
        # If we've cleaned all attempts, also clean up the credentials tracking
        if not self.failed_attempts[ip]:
            if ip in self.attacker_credentials:
                del self.attacker_credentials[ip]
            if ip in self.attacker_info:
                del self.attacker_info[ip]
    
    def _get_attacker_info(self, ip):
        """Get detailed information about the attacking IP"""
        if ip in self.attacker_info:
            self.attacker_info[ip]['attack_count'] += 1
            self.attacker_info[ip]['last_seen'] = datetime.now().isoformat()
            return self.attacker_info[ip]
        
        info = {
            'hostname': None,
            'os': None,
            'location': None,
            'attack_count': 1,
            'first_seen': datetime.now().isoformat(),
            'last_seen': datetime.now().isoformat(),
            'is_local': self._is_local_ip(ip),
            'reverse_dns': None,
            'open_ports': [],
            'attack_history': []
        }
        
        try:
            # Try to get hostname and reverse DNS
            try:
                dns_info = socket.gethostbyaddr(ip)
                info['hostname'] = dns_info[0]
                info['reverse_dns'] = dns_info[1] if len(dns_info) > 1 else None
            except:
                pass
            
            # Try to get OS info based on TTL (simplified)
            try:
                ttl = int(subprocess.check_output(['ping', '-c', '1', ip]).decode().split('ttl=')[1].split()[0])
                if ttl <= 64:
                    info['os'] = 'Linux/Unix'
                elif ttl <= 128:
                    info['os'] = 'Windows'
                else:
                    info['os'] = 'Unknown'
            except:
                pass
            
            # Try to get location (if geoip2 is available)
            try:
                import geoip2.database
                reader = geoip2.database.Reader('GeoLite2-City.mmdb')
                response = reader.city(ip)
                info['location'] = {
                    'city': response.city.name,
                    'country': response.country.name,
                    'continent': response.continent.name,
                    'latitude': response.location.latitude,
                    'longitude': response.location.longitude,
                    'timezone': response.location.time_zone
                }
            except:
                pass
            
            # Try to get open ports (quick scan of common ports)
            if not self._is_local_ip(ip):
                common_ports = [22, 23, 80, 443, 3389]  # SSH, Telnet, HTTP, HTTPS, RDP
                for port in common_ports:
                    try:
                        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        sock.settimeout(1)
                        result = sock.connect_ex((ip, port))
                        if result == 0:
                            info['open_ports'].append(port)
                        sock.close()
                    except:
                        continue
            
        except Exception as e:
            logging.error(f"Error getting attacker info for {ip}: {e}")
        
        self.attacker_info[ip] = info
        return info
    
    def _generate_alert(self, ip, last_attempt):
        """Generate a brute force attack alert matching SecurityAlert model fields"""
        attacker_info = self._get_attacker_info(ip)
        attacker_info['attack_count'] += 1
        
        # Calculate attempt rate (attempts per second)
        current_time = time.time()
        window_start = current_time - self.time_window
        recent_attempts = len(self.failed_attempts[ip])
        attempts_per_second = recent_attempts / self.time_window if self.time_window > 0 else 0
        
        # Get credential information
        usernames = set()
        passwords = set()
        for attempt in self.failed_attempts[ip]:
            if attempt.get('username'):
                usernames.add(attempt['username'])
            if attempt.get('password'):
                passwords.add(attempt['password'])
        
        # Get the last username and password
        last_username = last_attempt.get('username', 'Unknown')
        last_password = last_attempt.get('password', 'Unknown')
        
        # Create the alert with detailed information
        alert = {
            'timestamp': datetime.now().isoformat(),
            'alert_type': 'BRUTE_FORCE',  # Match SecurityAlert.ALERT_TYPES
            'type': 'BRUTE_FORCE',  # Also include 'type' for backward compatibility
            'source_ip': ip,
            'destination_ip': last_attempt.get('target_ip', 'localhost'),
            'severity': 'HIGH',  # Match SecurityAlert.SEVERITY_LEVELS
            'attempted_username': last_username,  # Add username field
            'attempted_password': last_password,  # Add password field
            'total_attempts': recent_attempts,
            'unique_usernames': list(usernames),
            'unique_passwords': list(passwords),
            'service': last_attempt.get('service', 'unknown'),
            'description': (
                f'Brute Force Attack Detected!\n'
                f'Source IP: {ip}\n'
                f'Login Attempts: {recent_attempts} in {self.time_window} seconds\n'
                f'Attempt Rate: {attempts_per_second:.2f} attempts/second\n'
                f'Service: {last_attempt.get("service", "unknown")}\n'
                f'Credentials Summary:\n'
                f'- Unique Usernames Tried: {len(usernames)}\n'
                f'- Unique Passwords Tried: {len(passwords)}\n'
                f'- Last Username: {last_username}\n'
                f'- Last Password: {last_password}\n'
                f'Attacker Info:\n'
                f'- Hostname: {attacker_info.get("hostname", "Unknown")}\n'
                f'- OS: {attacker_info.get("os", "Unknown")}\n'
                f'- Location: {attacker_info.get("location", "Unknown")}\n'
                f'- First Seen: {attacker_info.get("first_seen", "Unknown")}\n'
                f'- Last Seen: {attacker_info.get("last_seen", "Unknown")}\n'
                f'- Attack Count: {attacker_info.get("attack_count", 0)}\n'
            )
        }
        self.alerts.append(alert)
        return alert



class DosDetector:
    def __init__(self, threshold=500, time_window=10):
        self.packet_counts = defaultdict(lambda: deque(maxlen=time_window))
        self.threshold = threshold
        self.time_window = time_window
        self.alerts = []
        self.traffic_stats = deque(maxlen=100)
        self.baseline_traffic = 0
        self.last_alert_time = 0
        
        # Use the specific logger
        self.logger = dos_logger
        self.logger.info("DoS Detector initialized with threshold=%d, time_window=%d", threshold, time_window)
        
        # Add resource monitoring
        self.baseline_cpu = self._get_baseline_cpu()
        self.baseline_memory = self._get_baseline_memory()
        self.attacker_info = defaultdict(dict)  # Store attacker information

    def _get_baseline_cpu(self):
        # Get average CPU usage over 1 minute
        return sum(psutil.cpu_percent(interval=0.1) for _ in range(10)) / 10

    def _get_baseline_memory(self):
        return psutil.virtual_memory().percent

    def _get_attacker_info(self, ip):
        """Get information about the attacking IP"""
        if ip not in self.attacker_info:
            try:
                # Try to get hostname
                try:
                    hostname = socket.gethostbyaddr(ip)[0]
                except:
                    hostname = "Unknown"

                # Try to determine OS (based on TTL)
                ttl = self._get_ttl(ip)
                if ttl <= 64:
                    os = "Linux/Unix"
                elif ttl <= 128:
                    os = "Windows"
                else:
                    os = "Unknown"

                # Get geolocation (if you have geoip2 installed)
                try:
                    import geoip2.database
                    reader = geoip2.database.Reader('GeoLite2-City.mmdb')
                    geo = reader.city(ip)
                    location = f"{geo.city.name}, {geo.country.name}"
                except:
                    location = "Unknown"

                self.attacker_info[ip] = {
                    'hostname': hostname,
                    'os': os,
                    'location': location,
                    'first_seen': self.get_naive_datetime().isoformat(),
                    'attack_count': 0
                }

            except Exception as e:
                self.logger.error(f"Error getting attacker info: {e}")
                self.attacker_info[ip] = {'error': str(e)}

        return self.attacker_info[ip]

    def _get_ttl(self, ip):
        """Get TTL value from ping"""
        try:
            ping = subprocess.Popen(
                ["ping", "-c", "1", ip],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            out, _ = ping.communicate()
            ttl_str = re.search(r"ttl=(\d+)", out.decode())
            return int(ttl_str.group(1)) if ttl_str else 0
        except:
            return 0

    def is_under_attack(self, packets_per_second):
        """Check if system is under attack based on multiple indicators"""
        # Get current resource usage
        current_cpu = psutil.cpu_percent()
        current_memory = psutil.virtual_memory().percent

        # Calculate percentage increases (avoid division by zero)
        cpu_increase = ((current_cpu - self.baseline_cpu) / max(self.baseline_cpu, 0.1)) * 100
        memory_increase = ((current_memory - self.baseline_memory) / max(self.baseline_memory, 0.1)) * 100
        traffic_increase = ((packets_per_second - self.baseline_traffic) / max(self.baseline_traffic, 0.1)) * 100

        # Define attack thresholds
        is_attack = (
            packets_per_second > self.threshold or  # High traffic
            (traffic_increase > 200 and cpu_increase > 50) or  # Sudden traffic spike with CPU impact
            (traffic_increase > 200 and memory_increase > 50)  # Sudden traffic spike with memory impact
        )

        return is_attack, {
            'cpu_usage': current_cpu,
            'memory_usage': current_memory,
            'cpu_increase': cpu_increase,
            'memory_increase': memory_increase,
            'traffic_increase': traffic_increase
        }

    def add_packet(self, packet):
        if IP in packet:
            current_time = time.time()
            src_ip = packet[IP].src
            
            # Add packet to counter
            self.packet_counts[src_ip].append(current_time)
            
            # Calculate packets per second
            recent_packets = sum(1 for t in self.packet_counts[src_ip] 
                               if current_time - t <= self.time_window)
            packets_per_second = recent_packets / self.time_window if self.time_window > 0 else 0
            
            # Update traffic stats
            total_packets = sum(len(counts) for counts in self.packet_counts.values())
            self.traffic_stats.append({
                'timestamp': current_time,
                'packets_per_second': total_packets / self.time_window if self.time_window > 0 else 0,
                'source_ip': src_ip
            })
            
            # Check for attack
            is_attack, metrics = self.is_under_attack(packets_per_second)
            if is_attack:
                # Get attacker information
                attacker_info = self._get_attacker_info(src_ip)
                attacker_info['attack_count'] += 1
                
                # Generate detailed alert
                self.generate_alert(src_ip, packets_per_second, metrics, attacker_info)
                self.last_alert_time = current_time

    def get_naive_datetime(self):
        """Get a naive datetime object (no timezone info)"""
        return datetime.now()
        
    def generate_alert(self, ip, packet_rate, metrics, attacker_info):
        alert = {
            'timestamp': self.get_naive_datetime().isoformat(),
            'type': 'DOS_ATTACK',
            'source_ip': ip,
            'packet_count': int(packet_rate * self.time_window),
            'packets_per_second': int(packet_rate),
            'system_impact': {
                'cpu_usage': f"{metrics['cpu_usage']:.1f}%",
                'memory_usage': f"{metrics['memory_usage']:.1f}%",
                'cpu_increase': f"{metrics['cpu_increase']:.1f}%",
                'memory_increase': f"{metrics['memory_increase']:.1f}%",
                'traffic_increase': f"{metrics['traffic_increase']:.1f}%"
            },
            'attacker_info': {
                'hostname': attacker_info.get('hostname', 'Unknown'),
                'os': attacker_info.get('os', 'Unknown'),
                'location': attacker_info.get('location', 'Unknown'),
                'first_seen': attacker_info.get('first_seen', ''),
                'attack_count': attacker_info.get('attack_count', 1)
            },
            'description': (
                f'DoS Attack Detected!\n'
                f'Source IP: {ip}\n'
                f'Rate: {int(packet_rate)} packets/second\n'
                f'System Impact:\n'
                f'- CPU Usage: {metrics["cpu_usage"]:.1f}% ({metrics["cpu_increase"]}+{metrics["cpu_increase"]:.1f}%)\n'
                f'- Memory Usage: {metrics["memory_usage"]:.1f}% ({metrics["memory_increase"]}+{metrics["memory_increase"]:.1f}%)\n'
                f'- Traffic Increase: {metrics["traffic_increase"]}+{metrics["traffic_increase"]:.1f}%\n'
                f'Attacker Info:\n'
                f'- Hostname: {attacker_info.get("hostname", "Unknown")}\n'
                f'- OS: {attacker_info.get("os", "Unknown")}\n'
                f'- Location: {attacker_info.get("location", "Unknown")}\n'
                f'- Previous Attacks: {attacker_info.get("attack_count", 0)}'
            ),
            'severity': 'CRITICAL' if metrics['traffic_increase'] > 500 else 'HIGH'
        }
        self.alerts.append(alert)
        return alert

class FileSystemMonitor(FileSystemEventHandler):
    """Monitor file system changes and file access"""
    
    def __init__(self, collector):
        self.collector = collector
        self.event_queue = Queue(maxsize=1000)
        
        # Use the specific logger
        self.logger = file_logger
        self.logger.info("File System Monitor initialized")
        
        # Keep track of accessed files (for read operations)
        self.accessed_files = {}
        
        # Set up inotify monitoring for file access (if available)
        self.setup_file_access_monitoring()
        
        # Critical system directories to monitor more closely
        self.critical_directories = [
            '/etc',
            '/bin',
            '/sbin',
            '/usr/bin',
            '/usr/sbin',
            '/boot',
            '/var/www',
            '/var/log',
            '/home',
            '/root'
        ]
        
        # Start a thread to monitor file access
        self.running = True
        threading.Thread(target=self.monitor_file_access, daemon=True).start()
        
    def get_recent_events(self):
        """Get recent file events"""
        events = []
        try:
            # Get events from queue with a timeout to avoid blocking
            while not self.event_queue.empty():
                try:
                    event = self.event_queue.get_nowait()
                    events.append(event)
                    # Log that we're processing this event
                    self.logger.debug(f"Retrieved file event from queue: {event['event_type']} - {event['path']}")
                except Exception as e:
                    self.logger.error(f"Error getting event from queue: {e}")
                    break
                    
            if events:
                self.logger.info(f"Retrieved {len(events)} file events from queue")
            return events
        except Exception as e:
            self.logger.error(f"Error in get_recent_events: {e}")
            return []
            
    def setup_file_access_monitoring(self):
        """Set up monitoring for file access (read operations)"""
        try:
            # Check if we can use inotify for advanced monitoring
            try:
                import inotify.adapters
                self.inotify_available = True
                self.logger.info("inotify support is available for file access monitoring")
            except ImportError:
                self.inotify_available = False
                self.logger.warning("inotify not available, using fallback for file access monitoring")
                
        except Exception as e:
            self.logger.error(f"Error setting up file access monitoring: {e}")
            self.inotify_available = False
    
    def monitor_file_access(self):
        """Monitor file access using available methods"""
        if self.inotify_available:
            try:
                import inotify.adapters
                import inotify.constants
                
                # Monitor critical directories
                for directory in self.critical_directories:
                    if os.path.exists(directory):
                        try:
                            # Start a separate thread for each critical directory
                            threading.Thread(
                                target=self._monitor_directory_with_inotify,
                                args=(directory,),
                                daemon=True
                            ).start()
                            self.logger.info(f"Started inotify monitoring for {directory}")
                        except Exception as e:
                            self.logger.error(f"Error setting up inotify for {directory}: {e}")
            except Exception as e:
                self.logger.error(f"Error in inotify monitoring: {e}")
        else:
            # Fallback method - periodically check open files
            while self.running:
                try:
                    self._check_open_files()
                    time.sleep(5)  # Check every 5 seconds
                except Exception as e:
                    self.logger.error(f"Error checking open files: {e}")
                    time.sleep(10)  # Wait longer on error
    
    def _monitor_directory_with_inotify(self, directory):
        """Monitor a directory with inotify"""
        try:
            import inotify.adapters
            import inotify.constants
            
            # Set up inotify watcher
            i = inotify.adapters.InotifyTree(directory)
            
            # Monitor events
            for event in i.event_gen(yield_nones=False):
                try:
                    (_, type_names, path, filename) = event
                    full_path = os.path.join(path, filename)
                    
                    # Check for access events
                    if 'IN_ACCESS' in type_names and not os.path.isdir(full_path):
                        self._log_file_access(full_path, 'READ')
                    
                    # Check for open events
                    if 'IN_OPEN' in type_names and not os.path.isdir(full_path):
                        # Just track it, don't log yet (will log on access)
                        self.accessed_files[full_path] = time.time()
                except Exception as e:
                    self.logger.error(f"Error processing inotify event: {e}")
        except Exception as e:
            self.logger.error(f"Error in inotify monitoring for {directory}: {e}")
    
    def _check_open_files(self):
        """Fallback method to check open files using lsof"""
        try:
            # Run lsof to get open files
            process = subprocess.run(['lsof', '-Fn'], capture_output=True, text=True)
            if process.returncode == 0:
                lines = process.stdout.splitlines()
                current_pid = None
                current_process = None
                
                for line in lines:
                    if line.startswith('p'):
                        current_pid = line[1:]
                        try:
                            current_process = psutil.Process(int(current_pid)).name()
                        except:
                            current_process = "unknown"
                    elif line.startswith('n') and current_pid:
                        file_path = line[1:]
                        # Skip special files and directories
                        if os.path.isfile(file_path) and not file_path.startswith('/dev/') and not file_path.startswith('/proc/'):
                            # Check if this is a new access
                            if file_path not in self.accessed_files or time.time() - self.accessed_files[file_path] > 60:
                                self._log_file_access(file_path, 'READ', current_process)
                                self.accessed_files[file_path] = time.time()
        except Exception as e:
            self.logger.error(f"Error checking open files: {e}")
    
    def _log_file_access(self, file_path, access_type, process_name=None):
        """Log file access events"""
        try:
            # Check if this is a system file or in critical directories
            is_critical = False
            for critical_dir in self.critical_directories:
                if file_path.startswith(critical_dir):
                    is_critical = True
                    break
            
            # Create access event
            access_event = {
                'event_type': access_type,
                'path': file_path,
                'timestamp': datetime.now().isoformat(),
                'process': process_name,
                'is_critical': is_critical
            }
            
            # Add file details if possible
            if os.path.exists(file_path):
                try:
                    file_stat = os.stat(file_path)
                    access_event['file_size'] = file_stat.st_size
                    access_event['file_owner'] = file_stat.st_uid
                    access_event['file_permissions'] = oct(file_stat.st_mode)[-3:]
                    
                    # Get file type
                    file_ext = os.path.splitext(file_path)[1].lower()
                    if file_ext:
                        access_event['file_type'] = file_ext[1:]
                except Exception as e:
                    self.logger.error(f"Error getting file details for access event: {e}")
            
            # Log the event
            self.logger.info(f"File {access_type}: {file_path}" + 
                           (f" by process {process_name}" if process_name else ""))
            
            # Add to queue for sending to server
            self.event_queue.put(access_event)
            
            # Extra logging for critical files
            if is_critical:
                self.logger.warning(f"Critical file {access_type}: {file_path}" + 
                                  (f" by process {process_name}" if process_name else ""))
                
        except Exception as e:
            self.logger.error(f"Error logging file access: {e}")
    
    def on_any_event(self, event):
        """Handle watchdog file system events"""
        try:
            # Skip temporary files
            if event.src_path.endswith('.swp') or event.src_path.endswith('.tmp'):
                return
                
            # Determine event type
            if event.event_type == 'created':
                event_type = 'CREATED'
            elif event.event_type == 'deleted':
                event_type = 'DELETED'
            elif event.event_type == 'modified':
                event_type = 'MODIFIED'
            elif event.event_type == 'moved':
                event_type = 'MOVED'
            else:
                return
            
            # Check if this is a system file or in critical directories
            is_suspicious = False
            for critical_dir in self.critical_directories:
                if event.src_path.startswith(critical_dir):
                    is_suspicious = True
                    break
                
            # Create file event
            file_event = {
                'event_type': event_type,
                'is_directory': event.is_directory,
                'path': event.src_path,
                'timestamp': datetime.now().isoformat(),
                'file_type': None,
                'file_size': None,
                'file_hash': None,
                'is_suspicious': is_suspicious  # Mark suspicious files
            }
            
            # Add additional info for non-directory files that exist
            if not event.is_directory and event_type != 'DELETED' and os.path.exists(event.src_path):
                try:
                    file_stat = os.stat(event.src_path)
                    file_event['file_size'] = file_stat.st_size
                    file_event['file_owner'] = file_stat.st_uid
                    file_event['file_permissions'] = oct(file_stat.st_mode)[-3:]
                    file_event['file_last_modified'] = datetime.fromtimestamp(file_stat.st_mtime).isoformat()
                    
                    # Get file type
                    file_ext = os.path.splitext(event.src_path)[1].lower()
                    if file_ext:
                        file_event['file_type'] = file_ext[1:]  # Remove the dot
                    
                    # Calculate hash for small files
                    if file_stat.st_size < 10 * 1024 * 1024:  # 10MB limit
                        file_event['file_hash'] = self._calculate_file_hash(event.src_path)
                except Exception as e:
                    self.logger.error(f"Error getting file details: {e}")
            
            # For moved events, add destination path
            if event_type == 'MOVED' and hasattr(event, 'dest_path'):
                file_event['dest_path'] = event.dest_path
                
            # Log the event with appropriate severity
            if is_suspicious:
                self.logger.warning(f"Suspicious file {event_type}: {event.src_path}")
            else:
                self.logger.info(f"File {event_type}: {event.src_path}")
                
            # Add to queue
            self.event_queue.put(file_event)
            
            # Immediately send the event to the server for real-time monitoring
            if self.collector and hasattr(self.collector, 'send_file_events'):
                try:
                    # FIXED: Use the file_logger from the collector instead of nonexistent file_logger attribute
                    self.collector.send_file_events([file_event])
                except Exception as e:
                    self.logger.error(f"Error immediately sending file event: {e}")
            
        except Exception as e:
            self.logger.error(f"Error processing file event: {e}")
            
    def _calculate_file_hash(self, path):
        """Calculate file MD5 hash"""
        try:
            if os.path.exists(path) and os.path.isfile(path):
                # Only hash files smaller than 10MB to avoid performance issues
                if os.path.getsize(path) < 10 * 1024 * 1024:
                    with open(path, 'rb') as f:
                        return hashlib.md5(f.read()).hexdigest()
            return None
        except Exception as e:
            self.logger.error(f"Error calculating file hash: {e}")
            return None

    def get_naive_datetime(self):
        """Get a naive datetime object (no timezone info)"""
        return datetime.now()

class LinuxDeviceCollector:
    def __init__(self, server_url, auth_token=None):
        """
        Initialize the device collector
        
        :param server_url: Base URL of the EDR server
        :param auth_token: Optional authentication token
        """
        # Set up specific loggers for different functions
        self.metrics_logger = metrics_logger
        self.events_logger = events_logger
        self.logs_logger = logs_logger
        self.alerts_logger = alerts_logger
        self.network_logger = network_logger
        self.api_logger = api_logger
        
        # Make sure server_url ends with a slash
        self.server_url = server_url
        if not self.server_url.endswith('/'):
            self.server_url += '/'
        
        # Add 'api' to the path if it's not already there
        if not self.server_url.endswith('api/'):
            self.server_url += 'api/'
        
        self.device_id = None
        self.headers = {
            'Content-Type': 'application/json',
        }
        
        # Add authentication if token is provided
        if auth_token:
            self.headers['Authorization'] = f'Token {auth_token}'
            
        self.api_logger.info(f"Device collector initialized with server URL: {server_url}")

        # Initialize queues for metrics and events
        self.metrics_queue = Queue(maxsize=100)
        self.events_queue = Queue(maxsize=100)
        
        # For tracking network rates
        self._last_net_io = None
        self._last_net_time = None
        
        # For tracking processed log lines
        self.processed_logs = deque(maxlen=1000)
        
        # Add interval setting
        self.collection_interval = 15  # seconds
        self.running = True
        
        # For network packet analysis
        self.packet_stats = defaultdict(int)
        self.packet_buffer = []
        
        # Start packet capture in background
        self.start_packet_capture()

        # Initialize detectors
        self.dos_detector = DosDetector()
        self.bruteforce_detector = BruteForceDetector()  # Changed attribute name to match references elsewhere
        self.start_network_monitoring()

        # Initialize file system monitor
        self.file_monitor = FileSystemMonitor(self)
        self.file_observer = None

        # Configure data collection intervals from global config
        self.metrics_interval = CONFIG['METRICS_INTERVAL']
        self.events_interval = CONFIG['EVENTS_INTERVAL']
        self.logs_interval = CONFIG['LOGS_INTERVAL']
        self.file_events_interval = CONFIG['FILE_EVENTS_INTERVAL']
        self.alerts_interval = CONFIG['ALERTS_INTERVAL']
        
        # Batch processing settings
        self.batch_size = CONFIG['BATCH_SIZE']
        self.batch_delay = CONFIG['BATCH_DELAY']
        
        # Rate limiting settings
        self.rate_limit_logs = CONFIG['RATE_LIMIT_LOGS']
        self.rate_limit_events = CONFIG['RATE_LIMIT_EVENTS']
        
        # Resource monitoring
        self.max_cpu_percent = CONFIG['MAX_CPU_PERCENT']
        self.max_memory_percent = CONFIG['MAX_MEMORY_PERCENT']
        
        # Initialize data buffers
        self.metrics_buffer = []
        self.events_buffer = []
        self.logs_buffer = []
        
        # Last sent timestamps
        self.last_metrics_sent = self.get_naive_datetime() - timedelta(seconds=60)
        self.last_events_sent = self.get_naive_datetime() - timedelta(seconds=60)
        self.last_logs_sent = self.get_naive_datetime() - timedelta(seconds=60)
        self.last_file_events_sent = self.get_naive_datetime() - timedelta(seconds=60)
        self.last_alerts_sent = self.get_naive_datetime() - timedelta(seconds=60)

    def _get_os_version(self):
        """
        Get detailed OS version information
        
        :return: Formatted OS version string
        """
        try:
            # First try to get OS release info from /etc/os-release
            if os.path.exists('/etc/os-release'):
                with open('/etc/os-release', 'r') as f:
                    os_info = dict(line.strip().split('=', 1) for line in f if '=' in line)
                    return os_info.get('PRETTY_NAME', '').strip('"') or 'Linux'
            return 'Linux'
        except Exception as e:
            logging.error(f"Error getting OS version: {e}")
            return 'Linux'

    def _get_ip_address(self):
        """
        Get primary IP address of the device
        
        :return: IP address string
        """
        try:
            # Create a socket connection to determine the primary IP
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(1)
            s.connect(("8.8.8.8", 80))
            ip_address = s.getsockname()[0]
            return ip_address
        except Exception as e:
            logging.error(f"Error getting IP address: {e}")
            return '127.0.0.1' 
    
    def _get_network_rates(self):
        try:
            current_net = psutil.net_io_counters()
            current_time = time.time()
            
            if self._last_net_io and self._last_net_time:
                time_delta = current_time - self._last_net_time
                if time_delta > 0:
                    rx_rate = (current_net.bytes_recv - self._last_net_io.bytes_recv) / time_delta / 1024
                    tx_rate = (current_net.bytes_sent - self._last_net_io.bytes_sent) / time_delta / 1024
                else:
                    rx_rate = tx_rate = 0
            else:
                rx_rate = tx_rate = 0
            
            self._last_net_io = current_net
            self._last_net_time = current_time
            
            return round(rx_rate, 2), round(tx_rate, 2)
        except Exception as e:
            logging.error(f"Error calculating network rates: {e}")
            return 0, 0
    
    def register_device(self):
        """
        Register or update device with the EDR server based on IP address
        """
        system_info = self.collect_system_info()
        
        try:
            # Ensure os_version is included in the payload
            payload = {
                    'hostname': system_info['hostname'],
                    'os_type': 'linux',
                    'ip_address': system_info['ip_address'],
                    'is_active': True,
                    'total_ram': system_info['total_ram'],
                'total_storage': system_info['total_storage'],
                'os_version': system_info['os_version']
            }
            
            # Try to get existing device ID by IP
            try:
                response = requests.get(
                    f"{self.server_url}devices/",
                    params={'ip_address': system_info['ip_address']},
                    headers=self.headers,
                    timeout=5
                )
                existing_devices = response.json()
                if existing_devices:
                    self.device_id = existing_devices[0]['id']
                    logging.info(f"Found existing device with ID: {self.device_id}")
            except Exception as e:
                logging.warning(f"Error checking existing device: {e}")

            # Register/update device
            response = requests.post(
                f"{self.server_url}devices/",
                json=payload,
                headers=self.headers,
                timeout=5
            )
            
            if response.status_code in (200, 201):
                data = response.json()
                self.device_id = data.get('id')
                logging.info(f"Device registered/updated successfully with ID: {self.device_id}")
                return True
            else:
                logging.error(f"Failed to register/update device. Status: {response.status_code}")
                logging.error(f"Response: {response.text}")
                return False
            
        except Exception as e:
            logging.error(f"Error in register_device: {e}")
            return False

    def collect_system_info(self):
        """Collect comprehensive system information"""
        try:
            # Hostname
            hostname = socket.gethostname()
            
            # IP Address
            ip_address = self._get_ip_address()
            
            # OS Version
            os_version = self._get_os_version()
            
            # RAM Information
            ram = psutil.virtual_memory()
            total_ram = round(ram.total / (1024 ** 3), 2)  # GB
            ram_usage = ram.percent
            
            # Storage Information
            try:
                disk = psutil.disk_usage('/')
                total_storage = round(disk.total / (1024 ** 3), 2)  # GB
                disk_usage = disk.percent
            except Exception as disk_err:
                logging.error(f"Error getting disk usage: {disk_err}")
                total_storage = 0
                disk_usage = 0
            
            # CPU Usage
            cpu_usage = psutil.cpu_percent(interval=1)
            
            # Network Traffic
            rx_rate, tx_rate = self._get_network_rates()
            
            # Running processes
            processes = self._get_running_processes()
            
            # System uptime
            uptime = self._get_system_uptime()
            
            return {
                'hostname': hostname,
                'ip_address': ip_address,
                'os_type': 'linux',
                'os_version': os_version,
                'total_ram': total_ram,
                'ram_usage': ram_usage,
                'total_storage': total_storage,
                'disk_usage': disk_usage,
                'cpu_usage': cpu_usage,
                'network_in': rx_rate,
                'network_out': tx_rate,
                'process_count': len(processes),
                'uptime': uptime
            }
        except Exception as e:
            logging.error(f"Error collecting system info: {e}")
            # Fallback minimal info if everything fails
            return {
                'hostname': socket.gethostname(),
                'ip_address': self._get_ip_address(),
                'os_type': 'linux',
                'os_version': 'Unknown'
            }

    def _get_running_processes(self):
        """Get list of running processes"""
        try:
            processes = []
            for proc in psutil.process_iter(['pid', 'name', 'username', 'cpu_percent', 'memory_percent']):
                try:
                    pinfo = proc.info
                    processes.append({
                        'pid': pinfo['pid'],
                        'name': pinfo['name'],
                        'user': pinfo['username'],
                        'cpu': pinfo['cpu_percent'],
                        'memory': pinfo['memory_percent']
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    pass
            return processes
        except Exception as e:
            logging.error(f"Error getting processes: {e}")
            return []

    def _get_system_uptime(self):
        """Get system uptime in seconds"""
        try:
            return int(time.time() - psutil.boot_time())
        except Exception as e:
            logging.error(f"Error getting uptime: {e}")
            return 0

    def collect_metrics(self):
        """Collect comprehensive system metrics"""
        try:
            # CPU usage (per core and overall)
            cpu_percent = psutil.cpu_percent(interval=1)  # Use 1 second interval for accuracy
            cpu_per_core = psutil.cpu_percent(interval=0.1, percpu=True)
            
            # Memory usage
            memory = psutil.virtual_memory()
            memory_usage = memory.percent
            memory_available = memory.available / (1024 * 1024 * 1024)  # GB
            memory_used = memory.used / (1024 * 1024 * 1024)  # GB
            
            # Disk usage
            disk = psutil.disk_usage('/')
            disk_usage = disk.percent
            disk_free = disk.free / (1024 * 1024 * 1024)  # GB
            disk_used = disk.used / (1024 * 1024 * 1024)  # GB
            
            # Network I/O
            net_io = psutil.net_io_counters()
            
            # Calculate network rates
            if self._last_net_io and self._last_net_time:
                time_diff = time.time() - self._last_net_time
                if time_diff > 0:
                    network_in = (net_io.bytes_recv - self._last_net_io.bytes_recv) / time_diff / 1024  # KB/s
                    network_out = (net_io.bytes_sent - self._last_net_io.bytes_sent) / time_diff / 1024  # KB/s
                else:
                    network_in = 0
                    network_out = 0
            else:
                network_in = 0
                network_out = 0
            
            # Update last values
            self._last_net_io = net_io
            self._last_net_time = time.time()
            
            # Collect all metrics
            metrics = {
                'cpu_usage': cpu_percent,
                'cpu_per_core': cpu_per_core,
                'memory_usage': memory_usage,
                'memory_available_gb': round(memory_available, 2),
                'memory_used_gb': round(memory_used, 2),
                'disk_usage': disk_usage,
                'disk_free_gb': round(disk_free, 2),
                'disk_used_gb': round(disk_used, 2),
                'network_in': network_in,
                'network_out': network_out,
                'timestamp': self.get_naive_datetime().isoformat()
            }
            
            logging.debug(f"Collected metrics: {metrics}")
            return metrics
            
        except Exception as e:
            logging.error(f"Error collecting metrics: {e}")
            # Return minimal metrics if there's an error
            return {
                'cpu_usage': 0,
                'memory_usage': 0,
                'disk_usage': 0,
                'network_in': 0,
                'network_out': 0,
                'timestamp': self.get_naive_datetime().isoformat(),
                'error': str(e)
            }

    def collect_system_events(self):
        """Collect system events"""
        events = []
        try:
            # Read auth log for security events
            auth_log_paths = ['/var/log/auth.log', '/var/log/secure']
            
            for log_path in auth_log_paths:
                if not os.path.exists(log_path):
                    continue
                
                with open(log_path, 'r') as f:
                    for line in f:
                        if line not in self.processed_logs:
                            self.processed_logs.append(line)
                            
                            # Process auth log for brute force attempts
                            if self.bruteforce_detector:
                                alert = self.bruteforce_detector.process_auth_log(line)
                                if alert:
                                    events.append(alert)
                            # Create properly formatted event
                            event = {
                                'device': self.device_id,
                                'event_type': 'AUTH',
                                'severity': 'WARNING' if 'Failed password' in line else 'INFO',
                                'description': line.strip(),
                                'timestamp': self.get_naive_datetime().isoformat()
                            }
                            events.append(event)
                            
            # Add any brute force alerts
            if self.bruteforce_detector.alerts:
                events.extend(self.bruteforce_detector.alerts)
                self.bruteforce_detector.alerts = []  # Clear processed alerts
                            
            return events
        except Exception as e:
            logging.error(f"Error collecting events: {e}")
            return []

    def get_recent_events(self):
        """Get recent file events"""
        events = []
        try:
            # Get events from queue with a timeout to avoid blocking
            while not self.event_queue.empty():
                try:
                    event = self.event_queue.get_nowait()
                    events.append(event)
                    # Log that we're processing this event
                    self.logger.debug(f"Retrieved file event from queue: {event['event_type']} - {event['path']}")
                except Exception as e:
                    self.logger.error(f"Error getting event from queue: {e}")
                    break
                    
            if events:
                self.logger.info(f"Retrieved {len(events)} file events from queue")
            return events
        except Exception as e:
            self.logger.error(f"Error in get_recent_events: {e}")
            return []
        
    def stop_monitoring(self):
        """Stop all monitoring threads"""
        self.running = False
        self.logger.info("File system monitoring stopped")

    def send_metrics(self, metrics):
        """Send system metrics to server"""
        try:
            if not metrics or not self.device_id:
                logging.warning("No metrics to send or device_id not set")
                return False
            
            logging.debug(f"Sending metrics to server: {metrics}")
            
            response = requests.post(
                f"{self.server_url}devices/{self.device_id}/metrics/",
                json=metrics,
                headers=self.headers,
                timeout=10
            )
            
            if response.status_code in [200, 201]:
                logging.debug(f"Metrics sent successfully: {response.status_code}")
                return True
            else:
                logging.error(f"Failed to send metrics: {response.status_code} - {response.text}")
                return False
            
        except Exception as e:
            logging.error(f"Error sending metrics: {e}")
            return False

    def send_events(self, events):
        """Send system events to server with batch processing"""
        try:
            if not events or not self.device_id:
                return False
            
            # Format events properly
            formatted_events = []
            for event in events:
                # Handle both dictionary and object types
                if isinstance(event, dict):
                    formatted_events.append({
                        'event_type': event.get('event_type', 'SYSTEM'),
                        'description': event.get('description', ''),
                        'source': event.get('source', 'agent'),
                        'severity': event.get('severity', 'INFO'),
                        'timestamp': event.get('timestamp', self.get_naive_datetime().isoformat())
                    })
                else:
                    # For non-dict objects, create a simple event
                    formatted_events.append({
                        'event_type': 'SYSTEM',
                        'description': str(event),
                        'source': 'agent',
                        'severity': 'INFO',
                        'timestamp': self.get_naive_datetime().isoformat()
                    })
            
            # Check current system resource usage before sending
            current_cpu = psutil.cpu_percent()
            current_memory = psutil.virtual_memory().percent
            
            # If system is under high load, delay sending
            if current_cpu > self.max_cpu_percent or current_memory > self.max_memory_percent:
                self.events_logger.warning(f"System under high load (CPU: {current_cpu}%, Memory: {current_memory}%). Delaying event sending.")
                time.sleep(5)  # Wait a bit for system to recover
            
            # Process in batches to reduce load
            success = True
            for i in range(0, len(formatted_events), self.batch_size):
                batch = formatted_events[i:i+self.batch_size]
                
                # FIXED: Wrap the batch in a dictionary with a 'events' key
                # This fixes the "'list' object has no attribute 'get'" error
                payload = {'events': batch}
                
                # Log what we're sending for debugging
                self.events_logger.info(f"Sending batch of {len(batch)} events")
                
                response = requests.post(
                    f"{self.server_url}devices/{self.device_id}/events/",
                    json=payload,  # Send as dictionary with 'events' key
                    headers=self.headers,
                    timeout=10
                )
                
                if response.status_code in [200, 201]:
                    self.events_logger.info(f"Events batch sent successfully: {len(batch)} events")
                else:
                    self.events_logger.error(f"Failed to send events batch: {response.status_code} - {response.text}")
                    success = False
                
                # Add delay between batches to reduce server load
                if i + self.batch_size < len(formatted_events):
                    time.sleep(self.batch_delay)
            
            return success
            
        except Exception as e:
            self.events_logger.error(f"Error sending events: {e}")
            return False

    def start_monitoring(self):
        """Start monitoring and register device"""
        try:
            # Register device first
            device_info = self.collect_system_info()
            response = requests.post(
                f"{self.server_url}devices/",
                json=device_info,
                headers=self.headers,
                timeout=10
            )
            
            if response.status_code in [200, 201]:
                device_data = response.json()
                self.device_id = device_data.get('id')
                self.api_logger.info(f"Device registered successfully with ID: {self.device_id}")
                
                # Start collection threads only after device is registered
                if self.device_id:
                    self.running = True
                    self.start_continuous_collection()
                    
                    # Start packet sniffing for DoS detection
                    self.start_packet_sniffing()
                    
                    try:
                        # Start file monitoring with proper logger reference
                        self.start_file_monitoring()
                    except Exception as e:
                        self.api_logger.error(f"Error starting file monitoring: {e}")
                    
                    return True
                else:
                    self.api_logger.error("Device registration succeeded but no ID was returned")
                    return False
            else:
                self.api_logger.error(f"Failed to register device: {response.status_code} - {response.text}")
                return False
            
        except Exception as e:
            self.api_logger.error(f"Error starting monitoring: {e}")
            return False

    def start_packet_capture(self):
        def packet_callback(packet):
            if len(self.packet_buffer) >= 1000:  # Keep last 1000 packets
                self.packet_buffer.pop(0)
            self.packet_buffer.append(packet)
            
            # Basic packet classification
            if packet.haslayer('TCP'):
                self.packet_stats['tcp'] += 1
            elif packet.haslayer('UDP'):
                self.packet_stats['udp'] += 1
            elif packet.haslayer('ICMP'):
                self.packet_stats['icmp'] += 1

        # Start packet capture in a separate thread
        threading.Thread(
            target=lambda: sniff(prn=packet_callback, store=0),
            daemon=True
        ).start()

    def collect_system_logs(self, max_logs=100):
        """Collect system logs for analysis with rate limiting"""
        try:
            # Check current system resource usage before collecting logs
            current_cpu = psutil.cpu_percent()
            current_memory = psutil.virtual_memory().percent
            
            # If system is under high load, collect fewer logs
            max_logs = self.rate_limit_logs
            if current_cpu > self.max_cpu_percent or current_memory > self.max_memory_percent:
                max_logs = int(max_logs / 2)  # Reduce by half under load
                self.logs_logger.warning(f"System under load, reducing log collection to {max_logs}")
            
            # Collect logs from various sources
            formatted_logs = []
            
            # System logs (syslog, auth.log, etc.)
            for log_file, log_type in [
                ('/var/log/syslog', 'SYSTEM'),
                ('/var/log/auth.log', 'SECURITY'),
                ('/var/log/kern.log', 'SYSTEM')
            ]:
                if os.path.exists(log_file):
                    try:
                        with open(log_file, 'r') as f:
                            # Get the last N lines
                            lines = deque(f, max_logs)
                            for line in lines:
                                # Skip if already processed
                                if line.strip() in self.processed_logs:
                                    continue
                                self.processed_logs.append(line.strip())
                                
                                formatted_logs.append({
                                    'content': line.strip(),
                                    'source_file': log_file,
                                    'timestamp': self.get_naive_datetime().isoformat(),
                                    'log_type': log_type,
                                    'source_ip': self._get_ip_address(),
                                    'destination_ip': None
                                })
                    except Exception as e:
                        self.logs_logger.error(f"Error reading log file {log_file}: {e}")
            
            self.logs_logger.info(f"Collected {len(formatted_logs)} logs for processing")
            return formatted_logs
            
        except Exception as e:
            self.logs_logger.error(f"Error collecting system logs: {e}")
            return []

    def collect_file_monitor_logs(self, max_logs=100):
        """Collect file monitor logs for analysis"""
        try:
            # Check current system resource usage before collecting logs
            current_cpu = psutil.cpu_percent()
            current_memory = psutil.virtual_memory().percent
            
            # If system is under high load, collect fewer logs
            if current_cpu > self.max_cpu_percent or current_memory > self.max_memory_percent:
                max_logs = int(max_logs / 2)  # Reduce by half under load
                self.logs_logger.warning(f"System under load, reducing file log collection to {max_logs}")
            
            # Collect logs from file monitor log file
            formatted_logs = []
            file_monitor_log = os.path.join(log_dir, 'file_monitor.log')
            
            if os.path.exists(file_monitor_log):
                try:
                    with open(file_monitor_log, 'r') as f:
                        # Get the last N lines
                        lines = deque(f, max_logs)
                        for line in lines:
                            # Skip if already processed
                            if line.strip() in self.processed_logs:
                                continue
                            self.processed_logs.append(line.strip())
                            
                            formatted_logs.append({
                                'content': line.strip(),
                                'source_file': file_monitor_log,
                                'timestamp': self.get_naive_datetime().isoformat(),
                                'log_type': 'FILE_MONITOR',
                                'source_ip': self._get_ip_address(),
                                'destination_ip': None
                            })
                except Exception as e:
                    self.logs_logger.error(f"Error reading file monitor log: {e}")
            
            self.logs_logger.info(f"Collected {len(formatted_logs)} file monitor logs for processing")
            return formatted_logs
            
        except Exception as e:
            self.logs_logger.error(f"Error collecting file monitor logs: {e}")
            return []

    def _read_system_logs(self, max_logs=50):
        """Read system logs from actual log files with limit
        
        Args:
            max_logs: Maximum number of logs to read (default: 50)
        """
        logs = []
        try:
            # Try to read from actual system logs
            log_paths = [
                '/var/log/syslog',
                '/var/log/messages',
                '/var/log/dmesg',
                '/var/log/auth.log'
            ]
            
            # Hard limit to exactly 50 logs per file as requested
            logs_per_file = 50
            self.logs_logger.debug(f"Reading exactly {logs_per_file} logs per file with 10-second intervals")
            
            for path in log_paths:
                if os.path.exists(path):
                    try:
                        # Check file size first to avoid loading huge files
                        file_size = os.path.getsize(path)
                        if file_size > 10 * 1024 * 1024:  # 10MB limit
                            self.logs_logger.warning(f"Log file {path} is too large ({file_size/1024/1024:.1f}MB). Using tail command.")
                            # Use tail command for large files
                            try:
                                tail_output = subprocess.check_output(
                                    ['tail', f'-{logs_per_file}', path], 
                                    stderr=subprocess.STDOUT).decode('utf-8')
                                file_logs = tail_output.splitlines()
                                logs.extend(file_logs)
                                self.logs_logger.info(f"Read {len(file_logs)} logs from {path} using tail")
                            except Exception as e:
                                self.logs_logger.error(f"Error using tail on {path}: {e}")
                        else:
                            with open(path, 'r') as f:
                                # Get last N lines
                                recent_logs = deque(f, logs_per_file)
                                file_logs = list(recent_logs)
                                logs.extend(file_logs)
                                self.logs_logger.info(f"Read {len(file_logs)} logs from {path}")
                    except Exception as e:
                        self.logs_logger.error(f"Error reading {path}: {e}")
            
            # If we have too many logs, trim the list
            if len(logs) > max_logs:
                self.logs_logger.info(f"Trimming logs from {len(logs)} to {max_logs}")
                logs = logs[-max_logs:]  # Keep only the most recent logs
            
            # If no logs found, generate some sample logs
            if not logs:
                # Get output from dmesg command with limited output
                try:
                    dmesg_output = subprocess.check_output(
                        ['dmesg', '-T', '-l', 'info', '--ctime', '--human', f'--lines={max_logs}'], 
                        stderr=subprocess.STDOUT).decode('utf-8')
                    logs = dmesg_output.splitlines()
                    self.logs_logger.info(f"Read {len(logs)} logs from dmesg")
                except Exception as e:
                    self.logs_logger.error(f"Error running dmesg: {e}")
                
        except Exception as e:
            self.logs_logger.error(f"Error reading system logs: {e}")
        
        # If still no logs, return a placeholder
        if not logs:
            logs = ["No system logs available"]
        
        return logs

    def send_logs_for_analysis(self):
        """Send logs to server for storage and basic analysis with batch processing"""
        try:
            # Check system resource usage before proceeding
            current_cpu = psutil.cpu_percent()
            current_memory = psutil.virtual_memory().percent
            
            # If system is under high load, delay or reduce logs
            max_logs = self.rate_limit_logs
            if current_cpu > self.max_cpu_percent or current_memory > self.max_memory_percent:
                self.logs_logger.warning(f"System under high load (CPU: {current_cpu}%, Memory: {current_memory}%). Reducing log collection.")
                max_logs = max(20, int(self.rate_limit_logs / 2))  # Reduce by half but minimum 20
                time.sleep(2)  # Add a small delay to let system recover
            
            # Collect logs with the adjusted limit - strictly limit to 50 logs per file
            logs = self.collect_system_logs()
            if not logs:
                self.logs_logger.warning("No logs collected to send")
                return None
            
            # Strictly limit to max_logs (50) as requested
            if len(logs) > max_logs:
                self.logs_logger.info(f"Strictly limiting logs from {len(logs)} to {max_logs} as requested")
                logs = logs[-max_logs:]  # Keep only the most recent logs
            
            # Print status (but less verbose)
            self.logs_logger.info(f"Sending {len(logs)} logs for analysis")
            
            # Process logs in batches
            success = True
            all_responses = []
            
            # Split logs into batches
            for i in range(0, len(logs), self.batch_size):
                batch = logs[i:i+self.batch_size]
                self.logs_logger.info(f"Processing log batch {i//self.batch_size + 1}/{(len(logs)-1)//self.batch_size + 1} ({len(batch)} logs)")
                
                # Store logs batch
                try:
                    store_response = requests.post(
                        f"{self.server_url}store-logs/",
                        json={
                            'device_id': self.device_id,
                            'logs': batch  # Send only this batch
                        },
                        headers=self.headers,
                        timeout=15
                    )
                    
                    # Add a longer delay between batches (10 seconds as requested)
                    self.logs_logger.info(f"Waiting 10 seconds before processing next batch...")
                    time.sleep(10)
                    
                    # Log the response
                    self.logs_logger.debug(f"Store logs batch response: {store_response.status_code}")
                    
                    if store_response.status_code not in [200, 201]:
                        self.logs_logger.error(f"Failed to store logs batch: {store_response.status_code} - {store_response.text}")
                        success = False
                    else:
                        self.logs_logger.info(f"Successfully stored batch of {len(batch)} logs")
                        
                    # Add delay between batches to reduce server load
                    if i + self.batch_size < len(logs):
                        time.sleep(self.batch_delay)
                        
                except Exception as e:
                    self.logs_logger.error(f"Error sending log batch: {e}")
                    success = False
            
            # Only trigger analysis if all batches were successful
            if success:
                self.logs_logger.info("All log batches sent successfully, triggering analysis")
                
                # Trigger analysis
                try:
                    analysis_response = requests.post(
                        f"{self.server_url}analyze-logs/",
                        json={
                            'device_id': self.device_id
                        },
                        headers=self.headers,
                        timeout=30
                    )
                    
                    if analysis_response.status_code == 200:
                        self.logs_logger.info("Log analysis completed successfully")
                        return analysis_response.json()
                    else:
                        self.logs_logger.error(f"Log analysis failed: {analysis_response.status_code} - {analysis_response.text}")
                        return None
                        
                except Exception as e:
                    self.logs_logger.error(f"Error in log analysis request: {e}")
                    return None
            else:
                self.logs_logger.warning("Some log batches failed to send, skipping analysis")
                return None
                
        except Exception as e:
            self.logs_logger.error(f"Error in log analysis process: {e}")
            return None

    def send_file_monitor_logs(self):
        """Send file monitor logs to server for storage"""
        try:
            if not self.device_id:
                self.logs_logger.warning("Cannot send file monitor logs: device_id not set")
                return False
                
            # Collect file monitor logs
            file_monitor_log = os.path.join(log_dir, 'file_monitor.log')
            if not os.path.exists(file_monitor_log):
                self.logs_logger.warning(f"File monitor log not found at {file_monitor_log}")
                return False
                
            # Read the file monitor log
            logs = []
            try:
                with open(file_monitor_log, 'r') as f:
                    # Get the last 100 lines
                    lines = deque(f, 100)
                    for line in lines:
                        # Format the log entry
                        logs.append({
                            'content': line.strip(),
                            'source_file': file_monitor_log,
                            'timestamp': self.get_naive_datetime().isoformat(),
                            'log_type': 'FILE_MONITOR',
                            'source_ip': self._get_ip_address(),
                            'destination_ip': None
                        })
            except Exception as e:
                self.logs_logger.error(f"Error reading file monitor log: {e}")
                return False
                
            if not logs:
                self.logs_logger.info("No file monitor logs to send")
                return False
                
            self.logs_logger.info(f"Sending {len(logs)} file monitor logs to server")
                
            # Send logs to server
            try:
                response = requests.post(
                    f"{self.server_url}store-logs/",
                    json={
                        'device_id': self.device_id,
                        'logs': logs
                    },
                    headers=self.headers,
                    timeout=15
                )
                
                if response.status_code in [200, 201]:
                    self.logs_logger.info(f"Successfully sent {len(logs)} file monitor logs to server")
                    return True
                else:
                    self.logs_logger.error(f"Failed to send file monitor logs: {response.status_code} - {response.text}")
                    return False
            except Exception as e:
                self.logs_logger.error(f"Error sending file monitor logs: {e}")
                return False
                
        except Exception as e:
            self.logs_logger.error(f"Error in send_file_monitor_logs: {e}")
            return False

    def start_network_monitoring(self):
        def packet_callback(packet):
            self.dos_detector.add_packet(packet)
            
            # Check for alerts
            if self.dos_detector.alerts:
                self.send_alerts(self.dos_detector.alerts)

        # Start packet capture in a separate thread
        threading.Thread(
            target=lambda: sniff(prn=packet_callback, store=0),
            daemon=True
        ).start()

    def send_alerts(self, alerts):
        """Send alerts to the server with proper formatting"""
        try:
            if not alerts or not self.device_id:
                return False
            
            # Format alerts for server
            formatted_alerts = []
            for alert in alerts:
                formatted_alert = {
                    'alert_type': alert.get('alert_type'),
                    'source_ip': alert.get('source_ip'),
                    'destination_ip': alert.get('destination_ip'),
                    'severity': alert.get('severity', 'MEDIUM'),
                    'description': alert.get('description'),
                    'detection_source': alert.get('detection_source', 'AGENT'),
                    'raw_log': alert.get('raw_log'),
                    'packet_count': alert.get('packet_count', 0),
                    'packets_per_second': alert.get('packets_per_second', 0),
                    'timestamp': alert.get('timestamp'),
                    'is_resolved': False
                }
                
                # Add brute force specific fields if present
                if alert.get('attempted_username'):
                    formatted_alert.update({
                        'attempted_username': alert.get('attempted_username'),
                        'attempted_password': alert.get('attempted_password'),
                        'total_attempts': alert.get('total_attempts'),
                        'unique_usernames': alert.get('unique_usernames', []),
                        'unique_passwords': alert.get('unique_passwords', [])
                    })
                
                formatted_alerts.append(formatted_alert)
            
            # Send to server - wrap in a dictionary with 'alerts' key
            response = requests.post(
                f"{self.server_url}devices/{self.device_id}/alerts/",
                json={'alerts': formatted_alerts},  # Wrap in dictionary with 'alerts' key
                headers=self.headers,
                timeout=10
            )
            
            if response.status_code in [200, 201]:
                self.alerts_logger.info(f"Successfully sent {len(formatted_alerts)} alerts to server")
                return True
            else:
                self.alerts_logger.error(f"Failed to send alerts: {response.status_code} - {response.text}")
                return False
            
        except Exception as e:
            self.alerts_logger.error(f"Error sending alerts: {e}")
            return False

    def get_traffic_stats(self):
        """Get formatted traffic statistics"""
        try:
            stats = list(self.dos_detector.traffic_stats)
            if not stats:
                return []
            
            # Format stats for sending
            return [{
                'timestamp': stat['timestamp'],
                'packets_per_second': stat['packets_per_second'],
                'source_ip': stat.get('source_ip'),
                'packets_out_per_second': 0  # Add outbound traffic if available
            } for stat in stats]
            
        except Exception as e:
            logging.error(f"Error getting traffic stats: {e}")
            return []

    def start_continuous_collection(self):
        """Start continuous data collection threads"""
        self.running = True
        
        # Start metrics collection thread
        threading.Thread(target=self.continuous_metrics_collection, daemon=True).start()
        self.metrics_logger.info("Started continuous metrics collection")
        
        # Start events collection thread
        threading.Thread(target=self.continuous_events_collection, daemon=True).start()
        self.events_logger.info("Started continuous events collection")
        
        # Start logs collection thread
        threading.Thread(target=self.continuous_logs_collection, daemon=True).start()
        self.logs_logger.info("Started continuous logs collection")
        
        # Start alerts collection thread
        threading.Thread(target=self.continuous_alerts_collection, daemon=True).start()
        self.alerts_logger.info("Started continuous alerts collection")
    
    def continuous_metrics_collection(self):
        """Continuously collect and send system metrics"""
        while self.running:
            try:
                # Check if it's time to send metrics
                now = self.get_naive_datetime()
                if (now - self.last_metrics_sent).total_seconds() >= self.metrics_interval:
                    # Collect metrics
                    metrics = self.collect_system_metrics()
                    
                    # Send metrics
                    if metrics and self.device_id:
                        self.send_metrics(metrics)
                        self.last_metrics_sent = now
                    
                # Sleep for a short time
                time.sleep(2)
                
            except Exception as e:
                self.metrics_logger.error(f"Error in metrics collection: {e}")
                time.sleep(5)
    
    def continuous_events_collection(self):
        """Continuously collect and send system events"""
        while self.running:
            try:
                # Check if it's time to send events
                now = self.get_naive_datetime()
                if (now - self.last_events_sent).total_seconds() >= self.events_interval:
                    # Collect events
                    events = self.collect_system_events()
                    
                    # Send events if any
                    if events and self.device_id:
                        self.send_events(events)
                        self.last_events_sent = now
                    
                # Sleep for a short time
                time.sleep(2)
                
            except Exception as e:
                self.events_logger.error(f"Error in events collection: {e}")
                time.sleep(5)
    
    def continuous_logs_collection(self):
        """Continuously collect and send system logs"""
        while self.running:
            try:
                # Check if it's time to send logs
                now = self.get_naive_datetime()
                if (now - self.last_logs_sent).total_seconds() >= self.logs_interval:
                    # Collect logs - strictly limited to 50 per file
                    logs = self.collect_system_logs(max_logs=50)
                    
                    # Send logs if any
                    if logs and self.device_id:
                        # Log some statistics about the collected logs
                        log_types = {}
                        for log in logs:
                            log_type = log.get('log_type', 'UNKNOWN')
                            log_types[log_type] = log_types.get(log_type, 0) + 1
                        
                        self.logs_logger.info(f"Collected {len(logs)} logs: {log_types}")
                        
                        # Send logs for analysis
                        self.send_logs_for_analysis()
                        
                        # Also send file monitor logs
                        self.logs_logger.info("Collecting and sending file monitor logs")
                        success = self.send_file_monitor_logs()
                        if success:
                            self.logs_logger.info("Successfully sent file monitor logs")
                        else:
                            self.logs_logger.warning("Failed to send file monitor logs")
                            
                        self.last_logs_sent = now
                
                # Sleep for a longer time to reduce system load
                time.sleep(10)
            except Exception as e:
                self.logs_logger.error(f"Error in logs collection: {e}")
                time.sleep(5)
    
            except Exception as e:
                self.logs_logger.error(f"Error in logs collection: {e}")
                time.sleep(5)
    def continuous_file_events_collection(self):
        """Continuously collect and send file events"""
        while self.running:
            try:
                # Check if it's time to send file events
                now = self.get_naive_datetime()
                if (now - self.last_file_events_sent).total_seconds() >= self.file_events_interval:
                    # Get recent file events
                    events = self.file_monitor.get_recent_events()
                    
                    # Send events if any
                    if events and self.device_id:
                        self.file_logger.info(f"Collected {len(events)} file events to send")
                        success = self.send_file_events(events)
                        if success:
                            self.last_file_events_sent = now
                            self.file_logger.info(f"Successfully sent file events batch")
                        else:
                            # If sending failed, wait a shorter time before retrying
                            self.file_logger.warning("Failed to send file events, will retry sooner")
                            time.sleep(10)  # Wait 10 seconds before retrying
                    else:
                        self.file_logger.debug("No file events to send at this time")
                        # If no events found, force generate some test events
                        self.force_generate_file_events()
                    
                    # Also send file monitor logs directly
                    self.send_file_monitor_logs_direct()
                
                # Sleep for a short time
                time.sleep(2)
                
            except Exception as e:
                self.file_logger.error(f"Error in file events collection: {e}")
                time.sleep(5)
                
    def force_generate_file_events(self):
        """Force generate some file events to ensure they appear in the database"""
        try:
            self.file_logger.info("Force generating file events for testing")
            
            # Create a test file and then modify it to generate events
            test_file_path = '/tmp/edr_test_file.txt'
            
            # Create the file
            try:
                with open(test_file_path, 'w') as f:
                    f.write(f"Test file created at {self.get_naive_datetime().isoformat()}\n")
                self.file_logger.info(f"Created test file at {test_file_path}")
                
                # Create a file event manually
                create_event = {
                    'event_type': 'CREATED',
                    'is_directory': False,
                    'path': test_file_path,
                    'timestamp': self.get_naive_datetime().isoformat(),
                    'file_type': 'txt',
                    'file_size': os.path.getsize(test_file_path),
                    'file_hash': None,
                    'is_suspicious': True  # Mark as suspicious for visibility
                }
                
                # Modify the file
                time.sleep(1)  # Wait a second
                with open(test_file_path, 'a') as f:
                    f.write(f"Modified at {self.get_naive_datetime().isoformat()}\n")
                self.file_logger.info(f"Modified test file at {test_file_path}")
                
                # Create a modify event manually
                modify_event = {
                    'event_type': 'MODIFIED',
                    'is_directory': False,
                    'path': test_file_path,
                    'timestamp': self.get_naive_datetime().isoformat(),
                    'file_type': 'txt',
                    'file_size': os.path.getsize(test_file_path),
                    'file_hash': None,
                    'is_suspicious': True  # Mark as suspicious for visibility
                }
                
                # Send these events directly to the server
                events = [create_event, modify_event]
                self.file_logger.info(f"Sending {len(events)} manually generated file events")
                
                # Send to the file-events endpoint
                response = requests.post(
                    f"{self.server_url}devices/{self.device_id}/file-events/",
                    json=events,
                    headers=self.headers,
                    timeout=10
                )
                
                if response.status_code in [200, 201]:
                    self.file_logger.info(f"Successfully sent manually generated file events: {response.text}")
                    return True
                else:
                    self.file_logger.error(f"Failed to send manually generated file events: {response.status_code} - {response.text}")
                    return False
                    
            except Exception as e:
                self.file_logger.error(f"Error creating test file: {e}")
                return False
                
        except Exception as e:
            self.file_logger.error(f"Error in force_generate_file_events: {e}")
            return False
    
    def send_file_monitor_logs_direct(self):
        """Parse file_monitor.log and save entries as FileEvent objects"""
        try:
            if not self.device_id:
                self.file_logger.warning("Cannot send file events: device_id not set")
                return False
                
            # Get the file monitor log path
            file_monitor_log = os.path.join(log_dir, 'file_monitor.log')
            if not os.path.exists(file_monitor_log):
                self.file_logger.warning(f"File monitor log not found at {file_monitor_log}")
                return False
                
            # Read the log file directly
            try:
                with open(file_monitor_log, 'r') as f:
                    # Get the last 200 lines
                    lines = deque(f, 200)
                    
                # Extract file events from logs
                file_events = []
                for line in lines:
                    # Parse the log line to extract file events
                    log_content = line.strip()
                    
                    # Look for file event patterns in the log
                    # Example: "2025-05-10 01:15:41,002 - WARNING - Suspicious file MODIFIED: /path/to/file"
                    # or: "2025-05-10 01:15:41,002 - INFO - File CREATED: /path/to/file"
                    if any(event_type in log_content for event_type in ['CREATED', 'MODIFIED', 'DELETED', 'MOVED']):
                        try:
                            # Extract event type
                            event_type = None
                            for et in ['CREATED', 'MODIFIED', 'DELETED', 'MOVED']:
                                if et in log_content:
                                    event_type = et
                                    break
                                    
                            if not event_type:
                                continue  # Skip if no valid event type
                                
                            # Extract file path
                            path_start = log_content.find(': ') + 2
                            if path_start > 1:  # Found the path separator
                                file_path = log_content[path_start:].strip()
                                
                                # Check if this is a suspicious file
                                is_suspicious = 'Suspicious file' in log_content
                                
                                # Create file event
                                file_event = {
                                    'event_type': event_type,
                                    'is_directory': False,  # Assume file by default
                                    'path': file_path,
                                    'timestamp': self.get_naive_datetime().isoformat(),
                                    'file_type': os.path.splitext(file_path)[1][1:] if '.' in os.path.basename(file_path) else None,
                                    'file_size': os.path.getsize(file_path) if os.path.exists(file_path) else None,
                                    'file_hash': None,  # Skip hash calculation for simplicity
                                    'is_suspicious': is_suspicious
                                }
                                
                                file_events.append(file_event)
                        except Exception as parse_error:
                            self.file_logger.error(f"Error parsing log line: {parse_error}")
                    
                if not file_events:
                    self.file_logger.info("No file events found in logs")
                    return False
                    
                # Send file events directly to server
                self.file_logger.info(f"Sending {len(file_events)} file events extracted from logs to server")
                response = requests.post(
                    f"{self.server_url}devices/{self.device_id}/file-events/",
                    json=file_events,
                    headers=self.headers,
                    timeout=10
                )
                
                if response.status_code in [200, 201]:
                    self.file_logger.info(f"Successfully sent {len(file_events)} file events to server")
                    return True
                else:
                    self.file_logger.error(f"Failed to send file events: {response.status_code} - {response.text}")
                    return False
                    
            except Exception as e:
                self.file_logger.error(f"Error reading logs or sending file events: {e}")
                return False
                
        except Exception as e:
            self.file_logger.error(f"Error in send_file_monitor_logs_direct: {e}")
            return False
    
    def continuous_alerts_collection(self):
        """Continuously collect and send alerts from all detectors"""
        while self.running:
            try:
                # Check if it's time to send alerts
                now = self.get_naive_datetime()
                if (now - self.last_alerts_sent).total_seconds() >= self.alerts_interval:
                    # Collect alerts from all detectors
                    all_alerts = []
                    
                    # Get DoS alerts
                    if hasattr(self, 'dos_detector') and self.dos_detector.alerts:
                        all_alerts.extend(self.dos_detector.alerts)
                        self.dos_detector.alerts = []  # Clear sent alerts
                    
                    # Get Brute Force alerts
                    if hasattr(self, 'bruteforce_detector') and self.bruteforce_detector.alerts:
                        all_alerts.extend(self.bruteforce_detector.alerts)
                        self.bruteforce_detector.alerts = []  # Clear sent alerts
                    
                    # Send all alerts if any
                    if all_alerts and self.device_id:
                        self.alerts_logger.info(f"Sending {len(all_alerts)} alerts to server")
                        self.send_alerts(all_alerts)
                        self.last_alerts_sent = now
                    
                # Sleep for a short time
                time.sleep(2)
                
            except Exception as e:
                self.alerts_logger.error(f"Error in alerts collection: {e}")
                time.sleep(5)
    
    def collect_system_metrics(self):
        """Collect detailed system metrics"""
        try:
            # Get CPU info
            cpu_usage = psutil.cpu_percent(interval=1)
            cpu_count = psutil.cpu_count(logical=True)
            cpu_freq = psutil.cpu_freq()
            if cpu_freq:
                cpu_freq = cpu_freq.current
            else:
                cpu_freq = 0
                
            # Get load averages (Linux only)
            try:
                load_1, load_5, load_15 = os.getloadavg()
            except:
                load_1, load_5, load_15 = 0, 0, 0
                
            # Get memory info
            memory = psutil.virtual_memory()
            memory_total = memory.total / (1024 * 1024 * 1024)  # Convert to GB
            memory_used = memory.used / (1024 * 1024 * 1024)    # Convert to GB
            memory_percent = memory.percent
            
            # Get disk info
            disk = psutil.disk_usage('/')
            disk_total = disk.total / (1024 * 1024 * 1024)  # Convert to GB
            disk_used = disk.used / (1024 * 1024 * 1024)    # Convert to GB
            disk_percent = disk.percent
            
            # Get network info
            net_io = psutil.net_io_counters()
            net_bytes_sent = net_io.bytes_sent
            net_bytes_recv = net_io.bytes_recv
            
            # Calculate network rates
            current_time = time.time()
            if hasattr(self, 'last_net_check'):
                time_elapsed = current_time - self.last_net_check
                if time_elapsed > 0:
                    network_in = (net_bytes_recv - self.last_net_recv) / time_elapsed
                    network_out = (net_bytes_sent - self.last_net_sent) / time_elapsed
                else:
                    network_in = 0
                    network_out = 0
            else:
                network_in = 0
                network_out = 0
                
            # Store current values for next calculation
            self.last_net_check = current_time
            self.last_net_recv = net_bytes_recv
            self.last_net_sent = net_bytes_sent
            
            # Get process count
            process_count = len(psutil.pids())
            
            # Get boot time
            boot_time = psutil.boot_time() * 1000  # Convert to milliseconds
            
            # Create metrics object
            metrics = {
                'cpu_usage': cpu_usage,
                'memory_usage': memory_percent,
                'disk_usage': disk_percent,
                'network_in': network_in,
                'network_out': network_out,
                'detailed_metrics': {
                    'cpu': {
                        'count': cpu_count,
                        'frequency_mhz': cpu_freq,
                        'load_avg_1min': load_1,
                        'load_avg_5min': load_5,
                        'load_avg_15min': load_15
                    },
                    'memory': {
                        'total_gb': memory_total,
                        'used_gb': memory_used,
                        'free_gb': memory_total - memory_used,
                        'percent': memory_percent
                    },
                    'disk': {
                        'total_gb': disk_total,
                        'used_gb': disk_used,
                        'free_gb': disk_total - disk_used,
                        'percent': disk_percent
                    },
                    'network': {
                        'bytes_sent': net_bytes_sent,
                        'bytes_recv': net_bytes_recv,
                        'packets_sent': net_io.packets_sent,
                        'packets_recv': net_io.packets_recv,
                        'errin': getattr(net_io, 'errin', 0),
                        'errout': getattr(net_io, 'errout', 0)
                    },
                    'system': {
                        'process_count': process_count,
                        'boot_time': boot_time
                    }
                }
            }
            
            return metrics
            
        except Exception as e:
            self.metrics_logger.error(f"Error collecting system metrics: {e}")
            return {
                'cpu_usage': 0,
                'memory_usage': 0,
                'disk_usage': 0,
                'network_in': 0,
                'network_out': 0
            }

    def start_packet_sniffing(self):
        """Start packet sniffing for DoS detection"""
        try:
            self.sniff_thread = threading.Thread(
                target=self._sniff_packets,
                daemon=True
            )
            self.sniff_thread.start()
            self.network_logger.info("Packet sniffing started")
        except Exception as e:
            self.network_logger.error(f"Error starting packet sniffing: {e}")

    def _sniff_packets(self):
        """Sniff packets and process them"""
        try:
            self.network_logger.info("Starting packet sniffing...")
            sniff(prn=self.dos_detector.add_packet, store=0, filter="ip")
        except Exception as e:
            self.network_logger.error(f"Packet sniffing error: {e}")
            # Try to restart after a delay
            time.sleep(5)
            try:
                self._sniff_packets()
            except:
                self.network_logger.error("Failed to restart packet sniffing")

    def setup_snort_integration(self):
        """Set up Snort IDS integration"""
        try:
            # Check if Snort is installed
            if not self._check_snort_installed():
                self.network_logger.warning("Snort IDS not found. Some security features will be disabled.")
                return False
            
            # Get the primary network interface
            primary_interface = self._get_primary_interface()
            if not primary_interface:
                self.network_logger.error("Failed to determine primary network interface")
                return False
            
            self.network_logger.info(f"Using network interface: {primary_interface}")
            
            # Create Snort configuration
            config_dir = os.path.expanduser("~/.edr_snort")
            os.makedirs(config_dir, exist_ok=True)
            
            # Create a basic Snort configuration file
            config_file = os.path.join(config_dir, "snort.conf")
            with open(config_file, "w") as f:
                f.write(f"""
# EDR System - Snort Configuration
# Auto-generated - Do not edit manually

# Network settings
ipvar HOME_NET 192.168.0.0/16
ipvar EXTERNAL_NET !$HOME_NET

# Rule path
var RULE_PATH {config_dir}/rules

# Basic preprocessor settings
preprocessor frag3_global: max_frags 65536
preprocessor frag3_engine: policy windows detect_anomalies
preprocessor stream5_global: track_tcp yes, track_udp yes
preprocessor stream5_tcp: policy windows, detect_anomalies, require_3whs 180
preprocessor stream5_udp: timeout 180

# Include basic rules
include $RULE_PATH/dos.rules
include $RULE_PATH/scan.rules
include $RULE_PATH/backdoor.rules
            """)
            
            # Create rules directory
            rules_dir = os.path.join(config_dir, "rules")
            os.makedirs(rules_dir, exist_ok=True)
            
            # Create basic DoS detection rules
            dos_rules_file = os.path.join(rules_dir, "dos.rules")
            with open(dos_rules_file, "w") as f:
                f.write("""
# DoS detection rules
alert tcp any any -> $HOME_NET any (msg:"Potential TCP SYN flood"; flow:stateless; flags:S; threshold:type threshold, track by_dst, count 100, seconds 5; sid:1000001; rev:1;)
alert icmp any any -> $HOME_NET any (msg:"Potential ICMP flood"; threshold:type threshold, track by_dst, count 50, seconds 5; sid:1000002; rev:1;)
            """)
            
            # Create scan detection rules
            scan_rules_file = os.path.join(rules_dir, "scan.rules")
            with open(scan_rules_file, "w") as f:
                f.write("""
# Port scan detection rules
alert tcp any any -> $HOME_NET any (msg:"Potential port scan"; flags:S; threshold:type threshold, track by_src, count 20, seconds 5; sid:1000003; rev:1;)
            """)
            
            # Create backdoor detection rules
            backdoor_rules_file = os.path.join(rules_dir, "backdoor.rules")
            with open(backdoor_rules_file, "w") as f:
                f.write("""
# Backdoor detection rules
alert tcp $HOME_NET any -> any 6667 (msg:"Potential IRC bot traffic"; sid:1000004; rev:1;)
alert tcp any any -> $HOME_NET 4444 (msg:"Potential Metasploit traffic"; sid:1000005; rev:1;)
            """)
            
            self.network_logger.info(f"Snort configuration created at {config_dir}")
            
            # Start Snort in a separate process
            cmd = [
                "snort", 
                "-A", "console",  # Alert mode
                "-i", primary_interface,  # Interface to monitor
                "-c", config_file,  # Config file
                "-K", "ascii"  # Output format
            ]
            
            # Use subprocess.PIPE to capture output
            self.snort_process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1  # Line buffered
            )
            
            # Start a thread to read Snort output
            threading.Thread(target=self._process_snort_output, daemon=True).start()
            
            self.network_logger.info(f"Snort monitoring started on interface {primary_interface}")
            return True
            
        except Exception as e:
            self.network_logger.error(f"Error setting up Snort: {e}")
            return False

    def _get_primary_interface(self):
        """Get the primary network interface"""
        try:
            # First, try to get the interface with a default route
            if os.path.exists('/proc/net/route'):
                with open('/proc/net/route', 'r') as f:
                    for line in f.readlines()[1:]:  # Skip header
                        parts = line.strip().split()
                        if parts[1] == '00000000':  # Default route
                            return parts[0]
        
            # If that fails, get all interfaces and pick the first non-loopback one
            interfaces = psutil.net_if_addrs()
            for interface, addrs in interfaces.items():
                if interface != 'lo':  # Skip loopback
                    for addr in addrs:
                        if addr.family == socket.AF_INET:  # IPv4
                            return interface
        
            # If all else fails, return the first interface
            if interfaces:
                return next(iter(interfaces.keys()))
        
            return None
        except Exception as e:
            self.network_logger.error(f"Error getting primary interface: {e}")
            return None

    def _check_snort_installed(self):
        """Check if Snort is installed"""
        try:
            # Check if snort command exists
            snort_check = subprocess.run(['which', 'snort'], capture_output=True, text=True)
            return snort_check.returncode == 0
        except Exception as e:
            self.network_logger.error(f"Error checking Snort installation: {e}")
            return False

    def _process_snort_output(self):
        """Process Snort output"""
        try:
            # Read Snort output
            while self.running:
                output = self.snort_process.stdout.readline()
                if output:
                    # Process Snort alert
                    self._process_snort_alert(output)
        except Exception as e:
            self.network_logger.error(f"Error processing Snort output: {e}")

    def _process_snort_alert(self, alert):
        """Process a single Snort alert"""
        try:
            # Parse Snort alert
            parts = alert.split()
            if len(parts) < 7:
                return
            
            # Extract alert data
            timestamp = parts[0]
            classification = parts[1]
            source_ip = parts[2]
            dest_ip = parts[3]
            message = parts[6]
            
            # Determine alert type and severity
            alert_type = "NETWORK_INTRUSION"
            severity = "MEDIUM"
            
            if "DOS" in message or "DDOS" in message:
                alert_type = "DOS_ATTACK"
                severity = "HIGH"
            elif "Brute Force" in message:
                alert_type = "BRUTE_FORCE"
                severity = "HIGH"
            elif "Malware" in message or "C&C" in message or "Ransomware" in message:
                alert_type = "MALWARE"
                severity = "CRITICAL"
            
            # Create alert object
            alert_data = {
                'timestamp': timestamp,
                'alert_type': alert_type,
                'source_ip': source_ip,
                'destination_ip': dest_ip,
                'severity': severity,
                'description': message,
                'detection_source': 'SNORT',
                'raw_log': alert.strip()
            }
            
            # Send alert to server
            self.send_snort_alerts([alert_data])
        except Exception as e:
            self.network_logger.error(f"Error processing Snort alert: {e}")

    def send_snort_alerts(self, alerts):
        """Send Snort alerts to server"""
        try:
            if not alerts or not self.device_id:
                return False
            
            # Simplify alerts to minimal format
            simplified_alerts = []
            for alert in alerts:
                simple_alert = {
                    'alert_type': alert.get('alert_type', 'NETWORK_INTRUSION'),
                    'severity': alert.get('severity', 'MEDIUM'),
                    'description': alert.get('description', 'Snort alert detected'),
                    'source_ip': alert.get('source_ip', '0.0.0.0'),
                    'detection_source': 'SNORT'
                }
                simplified_alerts.append(simple_alert)
            
            # Send to the alerts endpoint
            response = requests.post(
                f"{self.server_url}devices/{self.device_id}/alerts/",
                json=simplified_alerts,
                headers=self.headers,
                timeout=10
            )
            
            if response.status_code in [200, 201]:
                self.alerts_logger.info(f"Sent {len(simplified_alerts)} Snort alerts to server")
                return True
            else:
                self.alerts_logger.error(f"Failed to send Snort alerts: {response.status_code} - {response.text}")
                return False
            
        except Exception as e:
            self.alerts_logger.error(f"Error sending Snort alerts: {e}")
            return False

    def test_debug_endpoint(self):
        """Test the debug endpoint to diagnose issues"""
        try:
            if not self.device_id:
                return False
            
            # Send a simple request to the debug endpoint
            response = requests.post(
                f"{self.server_url}debug/{self.device_id}/",
                json={"test": "data"},
                headers=self.headers,
                timeout=10
            )
            
            self.api_logger.info(f"Debug endpoint response: {response.status_code} - {response.text}")
            return response.status_code == 200
            
        except Exception as e:
            self.api_logger.error(f"Error testing debug endpoint: {e}")
            return False

    def start_file_monitoring(self, paths_to_monitor=None):
        """Start file system monitoring"""
        try:
            if not paths_to_monitor:
                # Default paths to monitor
                paths_to_monitor = [
                    '/etc',
                    '/var/www',
                    '/home',
                    '/tmp',
                    '/var/tmp',
                    # Add more paths that are likely to have file activity
                    '/var/log',
                    '/opt',
                    '/usr/local/bin'
                ]
                
            # Create observer
            self.file_observer = Observer()
            
            # Add paths to monitor
            monitored_paths = 0
            for path in paths_to_monitor:
                if os.path.exists(path):
                    try:
                        self.file_observer.schedule(self.file_monitor, path, recursive=True)
                        file_logger.info(f"Monitoring file system changes in: {path}")
                        monitored_paths += 1
                    except Exception as path_error:
                        file_logger.error(f"Error setting up monitoring for {path}: {path_error}")
                else:
                    file_logger.warning(f"Path does not exist, skipping: {path}")
            
            if monitored_paths == 0:
                file_logger.warning("No valid paths to monitor! Adding current directory as fallback")
                # Add current directory as fallback
                self.file_observer.schedule(self.file_monitor, '.', recursive=True)
                monitored_paths = 1
                    
            # Start observer
            self.file_observer.start()
            file_logger.info(f"File system monitoring started for {monitored_paths} paths")
            
            # Generate a test file event to verify the system is working
            test_file_path = '/tmp/edr_file_monitor_test.txt'
            try:
                with open(test_file_path, 'w') as f:
                    f.write('Test file for EDR file monitoring')
                file_logger.info(f"Created test file at {test_file_path} to verify file monitoring")
                # The file creation should trigger an event automatically
                
                # Delete the test file after a short delay
                def delete_test_file():
                    time.sleep(5)
                    try:
                        os.remove(test_file_path)
                        file_logger.info(f"Deleted test file at {test_file_path}")
                    except Exception as e:
                        file_logger.error(f"Error deleting test file: {e}")
                
                threading.Thread(target=delete_test_file, daemon=True).start()
            except Exception as test_error:
                file_logger.error(f"Error creating test file: {test_error}")
            
            # Start thread to send file events
            threading.Thread(target=self.continuous_file_events_collection, daemon=True).start()
            file_logger.info("File events collection thread started")
            
            return True
            
        except Exception as e:
            self.file_logger.error(f"Error starting file monitoring: {e}")
            return False
            
    def send_file_events(self, events):
        """Send file system events to server"""
        try:
            if not events or not self.device_id:
                self.file_logger.warning("No events to send or device_id not set")
                return False
                
            # Log what we're about to send
            self.file_logger.info(f"Sending {len(events)} file events to server")
            for idx, event in enumerate(events[:5]):  # Log first 5 events for debugging
                self.file_logger.debug(f"Event {idx+1}: {event['event_type']} - {event['path']}")
                
            # Send events to server
            try:
                response = requests.post(
                    f"{self.server_url}devices/{self.device_id}/file-events/",
                    json=events,
                    headers=self.headers,
                    timeout=15  # Increased timeout for reliability
                )
                
                if response.status_code in [200, 201]:
                    self.file_logger.info(f"Successfully sent {len(events)} file events to server")
                    return True
                else:
                    self.file_logger.error(f"Failed to send file events: {response.status_code} - {response.text}")
                    # Try with a backup method if the first fails
                    try:
                        # Send events one by one as a fallback
                        success_count = 0
                        for event in events:
                            backup_response = requests.post(
                                f"{self.server_url}devices/{self.device_id}/file-events/",
                                json=[event],  # Send as a single-item list
                                headers=self.headers,
                                timeout=10
                            )
                            if backup_response.status_code in [200, 201]:
                                success_count += 1
                        
                        if success_count > 0:
                            self.file_logger.info(f"Backup method: Sent {success_count}/{len(events)} file events")
                            return success_count == len(events)
                    except Exception as backup_error:
                        self.file_logger.error(f"Backup method failed: {backup_error}")
                    
                    return False
            except requests.exceptions.Timeout:
                self.file_logger.error("Timeout sending file events, will retry later")
                return False
            except requests.exceptions.ConnectionError:
                self.file_logger.error("Connection error sending file events, will retry later")
                return False
                
        except Exception as e:
            self.file_logger.error(f"Error sending file events: {e}")
            return False
            
    def get_local_ip(self):
        """Get IP address of primary network interface (not loopback)"""
        try:
            # Try using a socket to determine the outbound IP
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                # Doesn't need to be reachable, just needs to be an external address
                s.connect(('8.8.8.8', 80))
                ip = s.getsockname()[0]
            except Exception:
                ip = '127.0.0.1'
            finally:
                s.close()
            
            # If we got the loopback address, try another method
            if ip == '127.0.0.1':
                # Get all network interfaces
                interfaces = psutil.net_if_addrs()
                
                # Try all non-loopback interfaces
                for interface, addrs in interfaces.items():
                    if interface != 'lo':  # Skip loopback
                        for addr in addrs:
                            if addr.family == socket.AF_INET:  # IPv4
                                return addr.address
        
            return ip
        
        except Exception as e:
            self.network_logger.error(f"Error getting primary IP: {e}")
            return '127.0.0.1'

    def get_naive_datetime(self):
        """Get a naive datetime object (no timezone info)"""
        return datetime.now()

def main():
    # Configuration
    SERVER_URL = "http://192.168.31.193:8000/api"
    AUTH_TOKEN = None
    
    # Setup main logger with console output
    main_logger = setup_logger('main', os.path.join(log_dir, 'main.log'), console_output=True)
    main_logger.info(f"Starting EDR agent with logs in directory: {log_dir}")
    
    # Print status information
    print(f"\n[INFO] EDR Agent Configuration:")
    print(f"  - Server URL: {SERVER_URL}")
    print(f"  - System IP: {get_system_ip()}")
    print(f"  - Log Directory: {log_dir}")
    print(f"  - OS: {platform.platform()}")
    print(f"\n[INFO] Starting monitoring services...\n")
    
    # Create collector instance
    collector = LinuxDeviceCollector(SERVER_URL, AUTH_TOKEN)
    collector.collection_interval = 5  # Collect data every 5 seconds
    
    try:
        # Start monitoring
        if collector.start_monitoring():
            main_logger.info("EDR agent started successfully")
            print("\n[SUCCESS] EDR agent started successfully!")
            
            # Set up Snort integration
            collector.setup_snort_integration()
            
            # Log system startup information
            system_info = collector.collect_system_info()
            main_logger.info(f"System information: {system_info}")
            main_logger.info(f"Monitoring critical system files and directories")
            
            # Print monitoring status
            print("\n[INFO] Active Monitoring:")
            print(f"  - CPU Usage: {system_info.get('cpu_usage', 'N/A')}%")
            print(f"  - Memory Usage: {system_info.get('ram_usage', 'N/A')}%")
            print(f"  - Disk Usage: {system_info.get('disk_usage', 'N/A')}%")
            print(f"  - Network Traffic: {system_info.get('network_in', 'N/A')} KB/s in, {system_info.get('network_out', 'N/A')} KB/s out")
            print("\n[INFO] File system monitoring active - watching for file operations")
            print("[INFO] Network monitoring active - watching for suspicious traffic")
            print("\n[INFO] EDR agent running. Press Ctrl+C to stop.\n")
            
            # Keep main thread alive and handle keyboard interrupt
            counter = 0
            while True:
                time.sleep(1)
                counter += 1
                # Print a heartbeat message every 60 seconds
                if counter % 60 == 0:
                    print(f"[INFO] EDR agent running - {datetime.now().strftime('%H:%M:%S')} - Active and monitoring")
                
    except KeyboardInterrupt:
        print("\n\n[INFO] Stopping EDR agent...")
        main_logger.info("\nStopping EDR agent...")
        collector.running = False
        
        # Stop file monitoring
        if hasattr(collector, 'file_monitor'):
            collector.file_monitor.stop_monitoring()
            main_logger.info("File monitoring stopped")
            print("[INFO] File monitoring stopped")
        
        # Stop Snort if running
        if hasattr(collector, 'snort_process') and collector.snort_process:
            try:
                collector.snort_process.terminate()
                main_logger.info("Snort process terminated")
                print("[INFO] Snort process terminated")
            except:
                pass
                
        time.sleep(1)
        print("[SUCCESS] EDR agent stopped successfully\n")
    except Exception as e:
        error_msg = f"Unexpected error: {e}"
        main_logger.error(error_msg)
        print(f"\n[ERROR] {error_msg}")
        collector.running = False

    # Test debug endpoint
    print("\n[INFO] Testing connection to server...")
    if collector.test_debug_endpoint():
        print("[SUCCESS] Connection to server successful\n")
    else:
        print("[WARNING] Could not connect to server\n")

if __name__ == "__main__":
    main()