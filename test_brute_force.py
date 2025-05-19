#!/usr/bin/env python3
import time
import subprocess
import random
import argparse
import ipaddress

# Lists of common usernames and passwords to simulate
usernames = ['admin', 'root', 'user', 'administrator', 'system', 'guest', 'test', 'dev', 'support', 'oracle']
passwords = ['password123', 'admin123', '123456', 'qwerty', 'letmein', 'welcome1', 'P@ssw0rd', 'secret', 'changeme', 'admin1234']

# Different services to simulate attacks against
services = {
    'ssh': {
        'format': '{timestamp} localhost sshd[{pid}]: Failed password for invalid user {username} from {source_ip} port {port} ssh2 using password: {password}',
        'port_range': (22, 22)
    },
    'ftp': {
        'format': '{timestamp} localhost vsftpd[{pid}]: FAIL LOGIN: Client "{source_ip}" with username "{username}" and password "{password}"',
        'port_range': (21, 21)
    },
    'smtp': {
        'format': '{timestamp} localhost postfix/smtpd[{pid}]: warning: {source_ip}: SASL LOGIN authentication failed: authentication failure for user={username} password={password}',
        'port_range': (25, 25)
    },
    'web': {
        'format': '{timestamp} localhost apache2[{pid}]: [auth_basic:error] [pid {pid}] [client {source_ip}:{port}] AH01617: user {username} authentication failure: Password Mismatch',
        'port_range': (80, 443)
    }
}

def simulate_failed_login(source_ip, username, password, service='ssh', target_ip=None):
    """Simulate a failed login attempt with detailed information"""
    timestamp = time.strftime("%b %d %H:%M:%S", time.localtime())
    pid = random.randint(1000, 9999)
    port_range = services[service]['port_range']
    port = random.randint(port_range[0], port_range[1])
    
    # Get the log format for the selected service
    log_format = services[service]['format']
    
    # Format the log entry with all parameters
    log_entry = log_format.format(
        timestamp=timestamp,
        pid=pid,
        source_ip=source_ip,
        username=username,
        password=password,
        port=port,
        target_ip=target_ip or 'localhost'
    )
    
    # Write to auth.log (requires sudo)
    cmd = f'echo "{log_entry}" | sudo tee -a /var/log/auth.log'
    subprocess.run(cmd, shell=True)
    print(f"Added failed login attempt - Service: {service}, IP: {source_ip}, User: {username}, Password: {password}")

def simulate_attack_scenario(scenario, count=10, delay=1):
    """Simulate different attack scenarios"""
    if scenario == 'single_ip':
        # Single IP trying multiple username/password combinations
        source_ip = "192.168.31.247"
        print(f"\n[+] Simulating brute force attack from single IP {source_ip} with {count} attempts...")
        
        for i in range(count):
            username = random.choice(usernames)
            password = random.choice(passwords)
            service = random.choice(list(services.keys()))
            simulate_failed_login(source_ip, username, password, service)
            time.sleep(delay)
    
    elif scenario == 'credential_stuffing':
        # Multiple IPs trying the same username/password combinations
        print(f"\n[+] Simulating credential stuffing attack with {count} attempts...")
        username = random.choice(usernames)
        password = random.choice(passwords)
        
        for i in range(count):
            # Generate random IP in private range
            ip_parts = [192, 168, random.randint(1, 254), random.randint(1, 254)]
            source_ip = '.'.join(map(str, ip_parts))
            service = random.choice(list(services.keys()))
            simulate_failed_login(source_ip, username, password, service)
            time.sleep(delay)
    
    elif scenario == 'distributed':
        # Distributed attack from multiple IPs with different credentials
        print(f"\n[+] Simulating distributed brute force attack with {count} attempts...")
        
        for i in range(count):
            # Generate random IP in private range
            ip_parts = [192, 168, random.randint(1, 254), random.randint(1, 254)]
            source_ip = '.'.join(map(str, ip_parts))
            username = random.choice(usernames)
            password = random.choice(passwords)
            service = random.choice(list(services.keys()))
            simulate_failed_login(source_ip, username, password, service)
            time.sleep(delay)
    
    elif scenario == 'targeted':
        # Targeted attack against specific service with specific credentials
        source_ip = "192.168.31.247"
        print(f"\n[+] Simulating targeted attack against SSH from {source_ip} with {count} attempts...")
        
        # Use a more focused set of usernames for targeted attack
        targeted_usernames = ['root', 'admin', 'administrator']
        
        for i in range(count):
            username = random.choice(targeted_usernames)
            password = random.choice(passwords)
            simulate_failed_login(source_ip, username, password, 'ssh')
            time.sleep(delay)
    
    else:
        print(f"Unknown scenario: {scenario}")
        return
    
    print(f"[+] {scenario} attack simulation completed with {count} attempts.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description='Simulate brute force login attempts for EDR testing')
    parser.add_argument('--scenario', choices=['single_ip', 'credential_stuffing', 'distributed', 'targeted', 'all'], 
                        default='single_ip', help='Attack scenario to simulate')
    parser.add_argument('--count', type=int, default=10, help='Number of login attempts to simulate')
    parser.add_argument('--delay', type=float, default=1, help='Delay between attempts in seconds')
    
    args = parser.parse_args()
    
    print("=== Brute Force Attack Simulator for EDR Testing ===")
    print(f"Scenario: {args.scenario}")
    print(f"Count: {args.count}")
    print(f"Delay: {args.delay} seconds")
    
    if args.scenario == 'all':
        for scenario in ['single_ip', 'credential_stuffing', 'distributed', 'targeted']:
            simulate_attack_scenario(scenario, args.count, args.delay)
    else:
        simulate_attack_scenario(args.scenario, args.count, args.delay)
    
    print("\nTest completed. Check the EDR client for alerts.")
