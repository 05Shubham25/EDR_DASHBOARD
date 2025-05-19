export const mockFileEvents = [
  {
    id: 1,
    event_type: 'CREATED',
    path: '/home/user/Documents/project_report.pdf',
    is_suspicious: false,
    is_directory: false,
    file_type: 'application/pdf',
    file_size: 2457600, // 2.4 MB
    file_hash: 'a1b2c3d4e5f6g7h8i9j0',
    timestamp: new Date('2025-04-27T06:10:35').toISOString(),
    device_name: 'ubuntu-workstation'
  },
  {
    id: 2,
    event_type: 'MODIFIED',
    path: '/etc/cron.daily/backup_script.sh',
    is_suspicious: true,
    is_directory: false,
    file_type: 'text/x-shellscript',
    file_size: 1024, // 1 KB
    file_hash: 'h8g7f6e5d4c3b2a1',
    timestamp: new Date('2025-04-27T06:11:35').toISOString(),
    device_name: 'ubuntu-workstation'
  },
  {
    id: 3,
    event_type: 'MOVED',
    path: '/var/log/syslog.1',
    dest_path: '/var/log/syslog.2',
    is_suspicious: false,
    is_directory: false,
    file_type: 'text/plain',
    file_size: 5242880, // 5 MB
    file_hash: 'x9y8z7w6v5u4t3s2',
    timestamp: new Date('2025-04-27T06:11:40').toISOString(),
    device_name: 'ubuntu-workstation'
  },
  {
    id: 4,
    event_type: 'DELETED',
    path: '/tmp/temp_download.deb',
    is_suspicious: false,
    is_directory: false,
    timestamp: new Date('2025-04-27T06:11:45').toISOString(),
    device_name: 'ubuntu-workstation'
  },
  {
    id: 5,
    event_type: 'CREATED',
    path: '/home/user/.ssh/unknown_key',
    is_suspicious: true,
    is_directory: false,
    file_type: 'text/plain',
    file_size: 2048, // 2 KB
    file_hash: 'p9o8i7u6y5t4r3e2',
    timestamp: new Date('2025-04-27T06:11:50').toISOString(),
    device_name: 'ubuntu-workstation'
  }
];
