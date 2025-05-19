package main

import (
        "bufio"
        "bytes"
        "context"
        "crypto/sha256"
        "encoding/binary"
        "encoding/hex"
        "encoding/json"
        "fmt"
        "io"
        "io/ioutil"
        "log"
        "math/rand"
        "net"
        "net/http"
        "os"
        "os/exec"
        "os/signal"
        "path/filepath"
        "runtime"
        "strconv"
        "strings"
        "sync"
        "syscall"
        "time"

        "github.com/fsnotify/fsnotify"
        "github.com/google/gopacket"
        "github.com/shirou/gopsutil/cpu"
        "github.com/shirou/gopsutil/disk"
        "github.com/shirou/gopsutil/host"
        "github.com/shirou/gopsutil/mem"
        psnet "github.com/shirou/gopsutil/net"
)

// Configuration constants
// Configuration constants
const (
        // Network interface to monitor (should be configured via flags or env in production)
        iface = "ens33"

        // Traffic thresholds (packets per second)
        synThreshold  = 100
        icmpThreshold = 100
        udpThreshold  = 150

        // Brute force detection threshold (attempts per second to sensitive ports)
        bruteThreshold = 20

        // How long IPs remain blocked
        blockDuration = 30 * time.Minute

        // Counter reset interval
        counterResetInterval = 1 * time.Second

        // How often to unblock IPs that have served their time
        unblockCheckInterval = 1 * time.Minute

        // Snapshot length for packet capture
        snapLen = 65535

        // Packet capture timeout
        packetTimeout = 30 * time.Second

        // Base log directory
        baseLogDir = "./logs"

        // Filesystem monitoring
        fileMonitorInterval = 5 * time.Minute

        // Django server configuration
        serverBaseURL      = "http://localhost:8000/api"
        apiKey             = "your_secret_api_key"
        deviceRegistrationEndpoint = "/devices/"
        metricsEndpoint    = "/devices/%d/metrics/"
        eventsEndpoint     = "/devices/%d/events/"
        alertsEndpoint     = "/devices/%d/alerts/"
        logsEndpoint       = "/store-logs/"
        fileEventsEndpoint = "/devices/%d/file-events/"
        logForwardEndpoint = "/forward-logs/"

        // Log forwarding configuration
        logForwardInterval = 30 * time.Second
)

// Global variables
var (
        // File hash database path
        fileHashDbPath = filepath.Join(os.TempDir(), "edr_filehashes.db")

        // Device ID from server registration
        deviceID int

        // Dashboard server
        dashboardServer *http.Server
)

// Logger setup
var (
        infoLogger     = log.New(os.Stdout, "[INFO] ", log.Ldate|log.Ltime|log.Lshortfile)
        warnLogger     = log.New(os.Stdout, "[WARN] ", log.Ldate|log.Ltime|log.Lshortfile)
        errorLogger    = log.New(os.Stdout, "[ERROR] ", log.Ldate|log.Ltime|log.Lshortfile)
        alertLogger    = log.New(os.Stdout, "[ALERT] ", log.Ldate|log.Ltime|log.Lshortfile)
        securityLogger = log.New(os.Stdout, "[SECURITY] ", log.Ldate|log.Ltime|log.Lshortfile)

        networkLogger   *log.Logger
        dosLogger       *log.Logger
        bruteforceLogger *log.Logger
        filesystemLogger *log.Logger
        metricsLogger    *log.Logger

        // Log files
        networkLogFile   *os.File
        dosLogFile       *os.File
        bruteforceLogFile *os.File
        filesystemLogFile *os.File
        securityLogFile   *os.File
        metricsLogFile    *os.File
        
        // Log buffers for forwarding to server
        networkLogBuffer   []string
        dosLogBuffer       []string
        bruteforceLogBuffer []string
        filesystemLogBuffer []string
        securityLogBuffer   []string
        metricsLogBuffer    []string
        
        // Mutexes for log buffers
        networkLogMutex   sync.Mutex
        dosLogMutex       sync.Mutex
        bruteforceLogMutex sync.Mutex
        filesystemLogMutex sync.Mutex
        securityLogMutex   sync.Mutex
        metricsLogMutex    sync.Mutex
        
        // Device ID from server registration
        deviceID  int
)

// Port definitions and monitored file paths
var (
        // Sensitive ports that are commonly targeted for brute-force attacks
        sensitivePorts = map[uint16]bool{
                22:   true, // SSH
                21:   true, // FTP
                23:   true, // Telnet
                80:   true, // HTTP
                443:  true, // HTTPS
                3389: true, // RDP
                5900: true, // VNC
                8080: true, // Alternative HTTP
                1433: true, // MSSQL
                3306: true, // MySQL
                5432: true, // PostgreSQL
        }

        // Critical system directories to monitor for Ubuntu
        monitoredDirs = []string{
                "/etc",                // System configuration files
                "/bin",                // Essential command binaries
                "/sbin",               // System binaries
                "/usr/bin",            // User binaries
                "/usr/sbin",           // Additional system binaries
                "/lib",                // Essential shared libraries
                "/boot",               // Boot loader files
                "/var/log",            // Log files
                "/root",               // Root user home directory
                "/etc/cron.d",         // Cron job definitions
                "/etc/cron.daily",     // Daily cron jobs
                "/etc/init.d",         // Service startup scripts
                "/etc/systemd",        // Systemd service definitions
                "/etc/passwd",         // User account information
                "/etc/shadow",         // Encrypted passwords and account info
                "/etc/group",          // Group definitions
                "/etc/sudoers",        // Sudo privileges
                "/etc/ssh",            // SSH configuration
                "/etc/pam.d",          // PAM configuration
        }

        // Specific critical files to monitor
        criticalFiles = []string{
                "/etc/passwd",
                "/etc/shadow",
                "/etc/group",
                "/etc/sudoers",
                "/etc/ssh/sshd_config",
                "/etc/pam.d/common-auth",
                "/etc/hosts",
                "/etc/resolv.conf",
                "/etc/fstab",
                "/etc/crontab",
                "/etc/profile",
                "/etc/bash.bashrc",
                "/root/.bashrc",
                "/root/.bash_profile",
                "/root/.ssh/authorized_keys",
        }

        // Exclude patterns (files or dirs to ignore)
        excludePatterns = []string{
                ".git",
                "*.swp",
                "*.bak",
                "*.tmp",
                "*.log",
                "*.pid",
        }
)

// Security monitoring data structures

// TrafficCounter tracks packet statistics for a single IP
type TrafficCounter struct {
        synCount    int
        icmpCount   int
        udpCount    int
        bruteCount  map[uint16]int
        timestamp   time.Time
}

// SafeTrafficMap provides thread-safe access to traffic counters
type SafeTrafficMap struct {
        counters map[string]*TrafficCounter
        mutex    sync.RWMutex
}

// SafeBlockedIPMap provides thread-safe access to blocked IPs
type SafeBlockedIPMap struct {
        blockedIPs map[string]time.Time
        mutex      sync.RWMutex
}

// Get retrieves a traffic counter for an IP, creating it if it doesn't exist
func (stm *SafeTrafficMap) Get(ip string) *TrafficCounter {
        stm.mutex.RLock()
        counter, exists := stm.counters[ip]
        stm.mutex.RUnlock()

        if !exists {
                stm.mutex.Lock()
                defer stm.mutex.Unlock()

                // Double-check after acquiring write lock
                counter, exists = stm.counters[ip]
                if !exists {
                        counter = &TrafficCounter{
                                timestamp:  time.Now(),
                                bruteCount: make(map[uint16]int),
                        }
                        stm.counters[ip] = counter
                }
        }

        return counter
}

// Reset resets counters older than the specified duration
func (stm *SafeTrafficMap) Reset(age time.Duration) {
        now := time.Now()
        stm.mutex.Lock()
        defer stm.mutex.Unlock()

        for ip, counter := range stm.counters {
                if now.Sub(counter.timestamp) > age {
                        stm.counters[ip] = &TrafficCounter{
                                timestamp:  now,
                                bruteCount: make(map[uint16]int),
                        }
                }
        }
}

// IsBlocked checks if an IP is currently blocked
func (sbm *SafeBlockedIPMap) IsBlocked(ip string) bool {
        sbm.mutex.RLock()
        defer sbm.mutex.RUnlock()
        _, exists := sbm.blockedIPs[ip]
        return exists
}

// Block adds an IP to the blocked list
func (sbm *SafeBlockedIPMap) Block(ip string, duration time.Time) {
        sbm.mutex.Lock()
        defer sbm.mutex.Unlock()
        sbm.blockedIPs[ip] = duration
}

// Unblock removes an IP from the blocked list
func (sbm *SafeBlockedIPMap) Unblock(ip string) {
        sbm.mutex.Lock()
        defer sbm.mutex.Unlock()
        delete(sbm.blockedIPs, ip)
}

// CleanupExpired removes IPs that have exceeded their block duration
func (sbm *SafeBlockedIPMap) CleanupExpired() {
        now := time.Now()
        var ipsToUnblock []string

        sbm.mutex.RLock()
        for ip, blockTime := range sbm.blockedIPs {
                if now.After(blockTime) {
                        ipsToUnblock = append(ipsToUnblock, ip)
                }
        }
        sbm.mutex.RUnlock()

        // Unblock IPs in a separate loop to avoid holding the lock for too long
        for _, ip := range ipsToUnblock {
                err := unblockIPInFirewall(ip)
                if err != nil {
                        errorLogger.Printf("Failed to unblock IP %s: %v", ip, err)
                } else {
                        sbm.Unblock(ip)
                        infoLogger.Printf("Unblocked IP: %s", ip)
                        reportBlockedIP(ip, "Unblocked")
                }
        }
}

var (
        // Thread-safe maps
        traffic    = &SafeTrafficMap{counters: make(map[string]*TrafficCounter)}
        blockedIPs = &SafeBlockedIPMap{blockedIPs: make(map[string]time.Time)}
)

// Helper function to report blocked IP to dashboard
func reportBlockedIP(address, reason string) {
        addBlockedIP(address, reason, blockDuration)
}

// Helper function to report attack attempt to dashboard
func reportAttackAttempt(sourceIP string) {
        recordAttackAttempt(sourceIP, "Connection flood", "Exceeded connection threshold")
}

// Helper function to report file alert to dashboard
func reportFileAlert(path, alertType string) {
        addFileAlert(path, alertType, "")
}

// setupDashboardRoutes configures the HTTP routes for the dashboard
func setupDashboardRoutes() http.Handler {
        mux := http.NewServeMux()

        // Serve static files
        mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir("static"))))

        // Dashboard home page
        mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
                w.Header().Set("Content-Type", "text/html")
                fmt.Fprintf(w, "<h1>EDR Dashboard</h1>")
                fmt.Fprintf(w, "<p>Device ID: %d</p>", deviceID)
        })

        // API endpoints
        mux.HandleFunc("/api/metrics", func(w http.ResponseWriter, r *http.Request) {
                // Get system metrics
                metrics, err := getSystemMetrics()
                if err != nil {
                        http.Error(w, err.Error(), http.StatusInternalServerError)
                        return
                }

                // Return as JSON
                w.Header().Set("Content-Type", "application/json")
                json.NewEncoder(w).Encode(metrics)
        })

        return mux
}

// blockIPInFirewall adds an IP to the firewall block list
func blockIPInFirewall(ip string) error {
        securityLogger.Printf("Would execute: iptables -A INPUT -s %s -j DROP", ip)
        return nil
}

// unblockIPInFirewall removes an IP from the firewall block list
func unblockIPInFirewall(ip string) error {
        securityLogger.Printf("Would execute: iptables -D INPUT -s %s -j DROP", ip)
        return nil
}

// attemptIPBlock tries to block an IP if it's not already blocked
func attemptIPBlock(ip string, reason string) {
        // Check if already blocked
        if blockedIPs.IsBlocked(ip) {
                return
        }

        // Block the IP
        alertLogger.Printf("Blocking IP %s for %s", ip, reason)
        blockedIPs.Block(ip, time.Now().Add(blockDuration))

        // Simulate adding to firewall
        if err := blockIPInFirewall(ip); err != nil {
                errorLogger.Printf("Failed to block IP %s in firewall: %v", ip, err)
        }

        // Report to dashboard
        reportBlockedIP(ip, reason)
}

// analyzePacket inspects a packet for potential attacks
func analyzePacket(packet []byte) {
        // Check if packet is long enough for IP header
        if len(packet) < 20 {
                return
        }

        // Get source IP from packet
        srcIP := net.IP(packet[12:16]).String()

        // Skip already blocked IPs to save processing
        if blockedIPs.IsBlocked(srcIP) {
                return
        }

        // Get or create traffic counter for this IP
        tc := traffic.Get(srcIP)

        // SYN flood detection (TCP)
        if len(packet) >= 40 { // Minimum TCP header size
                flags := packet[33] // TCP flags are in the 14th byte of the TCP header
                if flags&0x02 != 0 { // Check SYN flag
                        tc.synCount++
                        if tc.synCount > synThreshold {
                                reason := fmt.Sprintf("SYN flood detected (%d SYNs/sec)", tc.synCount)
                                attemptIPBlock(srcIP, reason)
                                // Report attack attempt to dashboard
                                reportAttackAttempt("syn")
                                return
                        }

                        // Brute-force detection for sensitive ports
                        dstPort := binary.BigEndian.Uint16(packet[34:36])
                        if sensitivePorts[dstPort] {
                                tc.bruteCount[dstPort]++
                                if tc.bruteCount[dstPort] > bruteThreshold {
                                        reason := fmt.Sprintf("Possible brute-force attack on port %d (%d attempts/sec)",
                                                dstPort, tc.bruteCount[dstPort])
                                        attemptIPBlock(srcIP, reason)
                                        // Report attack attempt to dashboard
                                        reportAttackAttempt("brute")
                                        return
                                }
                        }
                }
        }

        // ICMP flood detection
        if packet[9] == 1 { // ICMP protocol
                tc.icmpCount++
                if tc.icmpCount > icmpThreshold {
                        reason := fmt.Sprintf("ICMP flood detected (%d ICMPs/sec)", tc.icmpCount)
                        attemptIPBlock(srcIP, reason)
                        // Report attack attempt to dashboard
                        reportAttackAttempt("icmp")
                        return
                }
        }

        // UDP flood detection
        if packet[9] == 17 { // UDP protocol
                tc.udpCount++
                if tc.udpCount > udpThreshold {
                        reason := fmt.Sprintf("UDP flood detected (%d UDPs/sec)", tc.udpCount)
                        attemptIPBlock(srcIP, reason)
                        // Report attack attempt to dashboard
                        reportAttackAttempt("udp")
                        return
                }
        }
}

// capturePackets simulates packet capture without requiring root privileges
func capturePackets(ctx context.Context, wg *sync.WaitGroup) {
        defer wg.Done()

        infoLogger.Printf("DoS + Brute-force Detection started (simulation mode)")

        // Sample IP addresses for simulation
        sampleIPs := []string{
                "192.168.1.100",
                "10.0.0.5",
                "172.16.0.10",
                "192.168.0.50",
                "10.10.10.10",
                "192.168.184.129", // Add the local machine IP for testing
        }

        // Ticker for simulating packet arrivals
        ticker := time.NewTicker(500 * time.Millisecond)
        defer ticker.Stop()

        // Create a separate ticker for simulating brute force attempts
        bruteTicker := time.NewTicker(5 * time.Second)
        defer bruteTicker.Stop()

        for {
                select {
                case <-ctx.Done():
                        return
                case <-bruteTicker.C:
                        // Simulate brute force attempts
                        simulateBruteForce(sampleIPs)
                case <-ticker.C:
                        // Simulate a packet from a random IP
                        srcIP := sampleIPs[rand.Intn(len(sampleIPs))]

                        // Check if IP is blocked
                        if blockedIPs.IsBlocked(srcIP) {
                                dosLogger.Printf("Skipping packet from blocked IP %s", srcIP)
                                continue
                        }

                        // Get traffic counter for this IP
                        tc := traffic.Get(srcIP)

                        // Randomly simulate different types of traffic
                        packetType := rand.Intn(3)
                        switch packetType {
                        case 0: // SYN packet
                                tc.synCount++
                                infoLogger.Printf("Simulated SYN packet from %s (count: %d)", srcIP, tc.synCount)
                                if tc.synCount > synThreshold {
                                        reason := fmt.Sprintf("SYN flood detected (%d SYNs/sec)", tc.synCount)
                                        attemptIPBlock(srcIP, reason)
                                        // Report attack attempt to dashboard
                                        reportAttackAttempt("syn")
                                }
                        case 1: // ICMP packet
                                tc.icmpCount++
                                infoLogger.Printf("Simulated ICMP packet from %s (count: %d)", srcIP, tc.icmpCount)
                                if tc.icmpCount > icmpThreshold {
                                        reason := fmt.Sprintf("ICMP flood detected (%d ICMPs/sec)", tc.icmpCount)
                                        attemptIPBlock(srcIP, reason)
                                        // Report attack attempt to dashboard
                                        reportAttackAttempt("icmp")
                                }
                        case 2: // UDP packet
                                tc.udpCount++
                                infoLogger.Printf("Simulated UDP packet from %s (count: %d)", srcIP, tc.udpCount)
                                if tc.udpCount > udpThreshold {
                                        reason := fmt.Sprintf("UDP flood detected (%d UDPs/sec)", tc.udpCount)
                                        attemptIPBlock(srcIP, reason)
                                        // Report attack attempt to dashboard
                                        reportAttackAttempt("udp")
                                }
                        }
                }
        }
}

// simulateBruteForce simulates brute force login attempts
func simulateBruteForce(sampleIPs []string) {
        // Pick a random IP to simulate brute force from
        srcIP := sampleIPs[rand.Intn(len(sampleIPs))]

        // Check if IP is blocked
        if blockedIPs.IsBlocked(srcIP) {
                bruteforceLogger.Printf("Skipping brute force attempt from blocked IP %s", srcIP)
                return
        }

        // Get traffic counter for this IP
        tc := traffic.Get(srcIP)

        // Simulate brute force attempts to SSH port
        port := uint16(22)

        // Initialize the brute force counter map if it doesn't exist
        if tc.bruteCount == nil {
                tc.bruteCount = make(map[uint16]int)
        }

        // Increment the counter for this port
        tc.bruteCount[port] += rand.Intn(5) + 1 // Add 1-5 attempts

        bruteforceLogger.Printf("Simulated brute force attempts from %s to port %d (count: %d)",
                srcIP, port, tc.bruteCount[port])

        // Detect brute force attempts
        for port, count := range tc.bruteCount {
                if count > bruteThreshold {
                        reason := fmt.Sprintf("Brute force attack detected on port %d (%d attempts/sec)", port, count)
                        attemptIPBlock(srcIP, reason)
                        // Report attack attempt to dashboard
                        reportAttackAttempt("brute")
                        break
                }
        }
}

// FileInfo represents file metadata for integrity monitoring
type FileInfo struct {
        Path       string    // File path
        Hash       string    // SHA-256 hash
        Permissions string   // File permissions
        Owner      string    // User owner
        Group      string    // Group owner
        LastSeen   time.Time // Last time checked
}

// FileDatabase manages file integrity information
type FileDatabase struct {
        files map[string]FileInfo
        mutex sync.RWMutex
}

// FileWatcher manages real-time file system monitoring
type FileWatcher struct {
        watcher   *fsnotify.Watcher
        watchDirs map[string]bool
        watchList map[string]bool
        db        *FileDatabase
}

// NewFileDatabase creates a new file database
func NewFileDatabase() *FileDatabase {
        return &FileDatabase{
                files: make(map[string]FileInfo),
        }
}

// Add adds or updates a file in the database
func (db *FileDatabase) Add(info FileInfo) {
        db.mutex.Lock()
        defer db.mutex.Unlock()
        db.files[info.Path] = info
}

// Get retrieves file information from the database
func (db *FileDatabase) Get(path string) (FileInfo, bool) {
        db.mutex.RLock()
        defer db.mutex.RUnlock()
        info, exists := db.files[path]
        return info, exists
}

// SaveToFile saves the database to a file
func (db *FileDatabase) SaveToFile(filepath string) error {
        db.mutex.RLock()
        defer db.mutex.RUnlock()

        // Ensure directory exists
        dir := filepath[:strings.LastIndex(filepath, "/")]
        if err := os.MkdirAll(dir, 0755); err != nil {
                return fmt.Errorf("failed to create directory: %w", err)
        }

        file, err := os.Create(filepath)
        if err != nil {
                return fmt.Errorf("failed to create file: %w", err)
        }
        defer file.Close()

        // Write each file entry
        for _, info := range db.files {
                line := fmt.Sprintf("%s|%s|%s|%s|%s|%d\n",
                        info.Path,
                        info.Hash,
                        info.Permissions,
                        info.Owner,
                        info.Group,
                        info.LastSeen.Unix())
                if _, err := file.WriteString(line); err != nil {
                        return fmt.Errorf("failed to write entry: %w", err)
                }
        }

        return nil
}

// LoadFromFile loads the database from a file
func (db *FileDatabase) LoadFromFile(filepath string) error {
        db.mutex.Lock()
        defer db.mutex.Unlock()

        // Check if file exists
        if _, err := os.Stat(filepath); os.IsNotExist(err) {
                // No existing database, that's fine
                return nil
        }

        file, err := os.Open(filepath)
        if err != nil {
                return fmt.Errorf("failed to open file: %w", err)
        }
        defer file.Close()

        db.files = make(map[string]FileInfo)
        scanner := bufio.NewScanner(file)

        for scanner.Scan() {
                line := scanner.Text()
                parts := strings.Split(line, "|")

                if len(parts) != 6 {
                        continue // Invalid entry
                }

                timestamp, err := strconv.ParseInt(parts[5], 10, 64)
                if err != nil {
                        continue // Invalid timestamp
                }

                info := FileInfo{
                        Path:        parts[0],
                        Hash:        parts[1],
                        Permissions: parts[2],
                        Owner:       parts[3],
                        Group:       parts[4],
                        LastSeen:    time.Unix(timestamp, 0),
                }

                db.files[info.Path] = info
        }

        if err := scanner.Err(); err != nil {
                return fmt.Errorf("error reading database: %w", err)
        }

        return nil
}

// NewFileWatcher creates and initializes a new file watcher
func NewFileWatcher(db *FileDatabase) (*FileWatcher, error) {
        watcher, err := fsnotify.NewWatcher()
        if err != nil {
                return nil, fmt.Errorf("failed to create watcher: %w", err)
        }

        return &FileWatcher{
                watcher:   watcher,
                watchDirs: make(map[string]bool),
                watchList: make(map[string]bool),
                db:        db,
        }, nil
}

// Close closes the file watcher
func (fw *FileWatcher) Close() error {
        return fw.watcher.Close()
}

// shouldExclude checks if a path should be excluded from monitoring
func shouldExclude(path string) bool {
        for _, pattern := range excludePatterns {
                if strings.Contains(path, pattern) {
                        return true
                }

                // Handle glob patterns
                if strings.HasPrefix(pattern, "*") {
                        suffix := pattern[1:]
                        if strings.HasSuffix(path, suffix) {
                                return true
                        }
                }
        }
        return false
}

// AddDirectory adds a directory and its subdirectories to the watch list
func (fw *FileWatcher) AddDirectory(dirPath string) error {
        return filepath.Walk(dirPath, func(path string, info os.FileInfo, err error) error {
                if err != nil {
                        // Skip errors and continue walking
                        filesystemLogger.Printf("Error accessing path %s: %v", path, err)
                        return nil
                }

                // Skip excluded patterns
                if shouldExclude(path) {
                        return filepath.SkipDir
                }

                // For directories, add a watch
                if info.IsDir() {
                        if _, exists := fw.watchDirs[path]; !exists {
                                if err := fw.watcher.Add(path); err != nil {
                                        filesystemLogger.Printf("Error watching directory %s: %v", path, err)
                                        return nil // Continue despite error
                                }
                                fw.watchDirs[path] = true
                                infoLogger.Printf("Watching directory: %s", path)
                        }
                } else {
                        // For files, add to watch list for hash checks
                        fw.watchList[path] = true

                        // Compute initial hash for baseline
                        fileInfo, err := getFileInfo(path)
                        if err == nil {
                                fw.db.Add(fileInfo)
                        }
                }

                return nil
        })
}

// getFilePermissions gets file permissions and ownership as strings
func getFilePermissions(path string) (perms string, owner string, group string, err error) {
        info, err := os.Stat(path)
        if err != nil {
                return "", "", "", err
        }

        perms = info.Mode().String()

        // Get file ownership (Unix-specific)
        if sys, ok := info.Sys().(*syscall.Stat_t); ok {
                ownerUID := fmt.Sprintf("%d", sys.Uid)
                groupGID := fmt.Sprintf("%d", sys.Gid)

                // Try to resolve UID/GID to names (best effort)
                // This is simplified and might not work for all setups
                // For production, consider using a more robust library
                if cmdOut, err := exec.Command("id", "-un", ownerUID).Output(); err == nil {
                        owner = strings.TrimSpace(string(cmdOut))
                } else {
                        owner = ownerUID
                }

                if cmdOut, err := exec.Command("getent", "group", groupGID).Output(); err == nil {
                        parts := strings.Split(string(cmdOut), ":")
                        if len(parts) > 0 {
                                group = strings.TrimSpace(parts[0])
                        } else {
                                group = groupGID
                        }
                } else {
                        group = groupGID
                }
        }

        return perms, owner, group, nil
}

// calculateFileHash calculates SHA-256 hash of a file
func calculateFileHash(filePath string) (string, error) {
        file, err := os.Open(filePath)
        if err != nil {
                return "", err
        }
        defer file.Close()

        hash := sha256.New()
        if _, err := io.Copy(hash, file); err != nil {
                return "", err
        }

        return hex.EncodeToString(hash.Sum(nil)), nil
}

// getFileInfo gets comprehensive file information
func getFileInfo(path string) (FileInfo, error) {
        hash, err := calculateFileHash(path)
        if err != nil {
                return FileInfo{}, err
        }

        perms, owner, group, err := getFilePermissions(path)
        if err != nil {
                return FileInfo{}, err
        }

        return FileInfo{
                Path:        path,
                Hash:        hash,
                Permissions: perms,
                Owner:       owner,
                Group:       group,
                LastSeen:    time.Now(),
        }, nil
}

// handleFileEvent processes a file system event
func (fw *FileWatcher) handleFileEvent(event fsnotify.Event) {
        // Get file info
        fileInfo, err := os.Stat(event.Name)
        if err != nil {
                // File might have been deleted
                if os.IsNotExist(err) && event.Op&fsnotify.Remove != 0 {
                        infoLogger.Printf("File removed: %s", event.Name)
                        
                        // Send file removal event to server if device is registered
                        if deviceID > 0 {
                                fileEvent := FileEventData{
                                        DeviceID:    deviceID,
                                        Timestamp:   time.Now(),
                                        EventType:   "REMOVE",
                                        IsDirectory: false,
                                        Path:        event.Name,
                                        IsSuspicious: isSuspiciousPath(event.Name),
                                }
                                
                                go func(e FileEventData) {
                                        if err := sendFileEventToServer(e); err != nil {
                                                filesystemLogger.Printf("Failed to send file event to server: %v", err)
                                        }
                                }(fileEvent)
                        }
                        return
                }
                warnLogger.Printf("Error getting file info: %v", err)
                return
        }

        // Ignore excluded paths
        if shouldExclude(event.Name) {
                return
        }

        // Check if this is a directory
        if fileInfo.IsDir() && event.Op&fsnotify.Create != 0 {
                if err := fw.AddDirectory(event.Name); err != nil {
                        filesystemLogger.Printf("Error adding new directory to watch list: %v", err)
                }
                
                // Send directory creation event to server
                if deviceID > 0 {
                        fileEvent := FileEventData{
                                DeviceID:    deviceID,
                                Timestamp:   time.Now(),
                                EventType:   "CREATE",
                                IsDirectory: true,
                                Path:        event.Name,
                                IsSuspicious: isSuspiciousPath(event.Name),
                        }
                        
                        go func(e FileEventData) {
                                if err := sendFileEventToServer(e); err != nil {
                                        filesystemLogger.Printf("Failed to send directory event to server: %v", err)
                                }
                        }(fileEvent)
                }
        }

        // Only process regular files
        if !fileInfo.Mode().IsRegular() {
                return
        }

        // Handle different operations
        if event.Op&fsnotify.Create != 0 {
                // New file created
                infoLogger.Printf("File created: %s", event.Name)
                
                // Get file info and store in database
                info, err := getFileInfo(event.Name)
                if err != nil {
                        warnLogger.Printf("Error getting info for new file %s: %v", event.Name, err)
                        return
                }
                
                fw.db.Add(info)
                
                // Send file creation event to server
                if deviceID > 0 {
                        // Get file type based on extension
                        fileType := filepath.Ext(event.Name)
                        if fileType == "" {
                                fileType = "unknown"
                        } else {
                                fileType = fileType[1:] // Remove leading dot
                        }
                        
                        fileEvent := FileEventData{
                                DeviceID:    deviceID,
                                Timestamp:   time.Now(),
                                EventType:   "CREATE",
                                IsDirectory: false,
                                Path:        event.Name,
                                FileType:    fileType,
                                FileSize:    fileInfo.Size(),
                                FileHash:    info.Hash,
                                IsSuspicious: isSuspiciousPath(event.Name),
                        }
                        
                        go func(e FileEventData) {
                                if err := sendFileEventToServer(e); err != nil {
                                        filesystemLogger.Printf("Failed to send file creation event to server: %v", err)
                                }
                        }(fileEvent)
                }
        } else if event.Op&fsnotify.Write != 0 {
                // File modified
                infoLogger.Printf("File modified: %s", event.Name)
                
                // Get current file info
                newInfo, err := getFileInfo(event.Name)
                if err != nil {
                        filesystemLogger.Printf("Error getting file info for %s: %v", event.Name, err)
                        return
                }
                
                // Check if file was previously known
                oldInfo, exists := fw.db.Get(event.Name)
                if exists {
                        // Check if hash changed
                        hashChanged := oldInfo.Hash != newInfo.Hash
                        if hashChanged {
                                securityLogger.Printf("ALERT: File content changed: %s", event.Name)
                                // Report to dashboard
                                reportFileAlert(event.Name, "Modified")
                        }
                        
                        // Check if permissions changed
                        permissionsChanged := oldInfo.Permissions != newInfo.Permissions
                        if permissionsChanged {
                                securityLogger.Printf("ALERT: File permissions changed: %s (from %s to %s)", 
                                        event.Name, oldInfo.Permissions, newInfo.Permissions)
                                // Report to dashboard
                                reportFileAlert(event.Name, "Permissions Changed")
                        }
                        
                        // Check if ownership changed
                        ownershipChanged := oldInfo.Owner != newInfo.Owner || oldInfo.Group != newInfo.Group
                        if ownershipChanged {
                                securityLogger.Printf("ALERT: File ownership changed: %s (from %s:%s to %s:%s)", 
                                        event.Name, oldInfo.Owner, oldInfo.Group, newInfo.Owner, newInfo.Group)
                                // Report to dashboard
                                reportFileAlert(event.Name, "Ownership Changed")
                        }
                        
                        // Send file modification event to server
                        if deviceID > 0 {
                                // Get file type based on extension
                                fileType := filepath.Ext(event.Name)
                                if fileType == "" {
                                        fileType = "unknown"
                                } else {
                                        fileType = fileType[1:] // Remove leading dot
                                }
                                
                                fileEvent := FileEventData{
                                        DeviceID:    deviceID,
                                        Timestamp:   time.Now(),
                                        EventType:   "MODIFY",
                                        IsDirectory: false,
                                        Path:        event.Name,
                                        FileType:    fileType,
                                        FileSize:    fileInfo.Size(),
                                        FileHash:    newInfo.Hash,
                                        IsSuspicious: isSuspiciousPath(event.Name) || hashChanged || permissionsChanged || ownershipChanged,
                                }
                                
                                go func(e FileEventData) {
                                        if err := sendFileEventToServer(e); err != nil {
                                                filesystemLogger.Printf("Failed to send file modification event to server: %v", err)
                                        }
                                }(fileEvent)
                        }
                }
                
                // Update database with new info
                fw.db.Add(newInfo)
        }
}
// monitorFiles runs the file system monitoring loop
func (fw *FileWatcher) monitorFiles(ctx context.Context, wg *sync.WaitGroup) {
        watcher, err := fsnotify.NewWatcher()
        if err != nil {
                filesystemLogger.Printf("Error creating file watcher: %v", err)
                return
        }
        defer watcher.Close()

        for {
                select {
                case event, ok := <-watcher.Events:
                        if !ok {
                                return
                        }
                        fw.handleFileEvent(event)

                case err, ok := <-watcher.Errors:
                        if !ok {
                                return
                        }
                        filesystemLogger.Printf("Error from file watcher: %v", err)

                case <-ctx.Done():
                        infoLogger.Println("Stopping file monitor")
                        return
                }
        }
}

// periodicFileCheck runs a periodic full scan of all monitored files
func periodicFileCheck(ctx context.Context, wg *sync.WaitGroup, db *FileDatabase) {
        defer wg.Done()

        ticker := time.NewTicker(fileMonitorInterval)
        defer ticker.Stop()

        for {
                select {
                case <-ticker.C:
                        infoLogger.Println("Starting periodic file integrity check...")

                        // Check all critical files
                        for _, filePath := range criticalFiles {
                                // Skip if file doesn't exist
                                if _, err := os.Stat(filePath); os.IsNotExist(err) {
                                        // Check if this file was in our database before
                                        if oldInfo, exists := db.Get(filePath); exists {
                                                securityLogger.Printf("ALERT: Critical file is missing: %s (last hash: %s)", filePath, oldInfo.Hash)
                                                // Report to dashboard
                                                reportFileAlert(filePath, "Missing")
                                        }
                                        continue
                                }

                                // Get current file info
                                newInfo, err := getFileInfo(filePath)
                                if err != nil {
                                        filesystemLogger.Printf("Error checking file %s: %v", filePath, err)
                                        continue
                                }

                                // Compare with database entry
                                if oldInfo, exists := db.Get(filePath); exists {
                                        // Compare file hash to detect content changes
                                        if oldInfo.Hash != newInfo.Hash {
                                                securityLogger.Printf("ALERT: Critical file has been modified: %s", filePath)
                                                // Report to dashboard
                                                reportFileAlert(filePath, "Modified")
                                        }

                                        // Compare permissions
                                        if oldInfo.Permissions != newInfo.Permissions {
                                                securityLogger.Printf("ALERT: File permissions changed: %s (from %s to %s)",
                                                        filePath, oldInfo.Permissions, newInfo.Permissions)
                                                // Report to dashboard
                                                reportFileAlert(filePath, "Permissions Changed")
                                        }

                                        // Compare ownership
                                        if oldInfo.Owner != newInfo.Owner || oldInfo.Group != newInfo.Group {
                                                securityLogger.Printf("ALERT: File ownership changed: %s (from %s:%s to %s:%s)",
                                                        filePath, oldInfo.Owner, oldInfo.Group, newInfo.Owner, newInfo.Group)
                                                // Report to dashboard
                                                reportFileAlert(filePath, "Ownership Changed")
                                        }
                                }

                                // Update database
                                db.Add(newInfo)
                        }

                        // Save the updated database
                        if err := db.SaveToFile(fileHashDbPath); err != nil {
                                filesystemLogger.Printf("Failed to save file database: %v", err)
                        }

                        infoLogger.Println("Periodic file integrity check completed")

                case <-ctx.Done():
                        infoLogger.Println("Stopping periodic file checks")
                        return
                }
        }
}

// CustomLogWriter is a custom io.Writer that captures logs for forwarding
type CustomLogWriter struct {
        file   *os.File
        buffer *[]string
        mutex  *sync.Mutex
}

// Write implements io.Writer
func (w *CustomLogWriter) Write(p []byte) (n int, err error) {
        // Write to file
        n, err = w.file.Write(p)
        if err != nil {
                return n, err
        }
        
        // Add to buffer for forwarding
        w.mutex.Lock()
        *w.buffer = append(*w.buffer, string(p))
        w.mutex.Unlock()
        
        // Also write to stdout
        return os.Stdout.Write(p)
}

// initLogging initializes logging with custom writers for log forwarding
func initLogging() error {
        // Get system IP address
        ipAddress := getLocalIP()
        
        // Create IP-specific log directory
        logDir := fmt.Sprintf("%s/%s-logs", baseLogDir, ipAddress)
        if err := os.MkdirAll(logDir, 0755); err != nil {
                return fmt.Errorf("failed to create logs directory: %v", err)
        }
        
        // Set log file paths
        networkLogPath := fmt.Sprintf("%s/network.log", logDir)
        dosLogPath := fmt.Sprintf("%s/dos.log", logDir)
        bruteforceLogPath := fmt.Sprintf("%s/bruteforce.log", logDir)
        filesystemLogPath := fmt.Sprintf("%s/filesystem.log", logDir)
        securityLogPath := fmt.Sprintf("%s/security.log", logDir)
        metricsLogPath := fmt.Sprintf("%s/metrics.log", logDir)
        
        // Set file hash database path
        fileHashDbPath = filepath.Join(os.TempDir(), "edr_filehashes.db")

        // Initialize log buffers
        networkLogBuffer = make([]string, 0, 100)
        dosLogBuffer = make([]string, 0, 100)
        bruteforceLogBuffer = make([]string, 0, 100)
        filesystemLogBuffer = make([]string, 0, 100)
        securityLogBuffer = make([]string, 0, 100)
        metricsLogBuffer = make([]string, 0, 100)
        
        // Open log files
        var err error
        networkLogFile, err = os.OpenFile(networkLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
        if err != nil {
                return fmt.Errorf("failed to open network log file: %v", err)
        }
        
        dosLogFile, err = os.OpenFile(dosLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
        if err != nil {
                return fmt.Errorf("failed to open DoS log file: %v", err)
        }
        
        bruteforceLogFile, err = os.OpenFile(bruteforceLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
        if err != nil {
                return fmt.Errorf("failed to open bruteforce log file: %v", err)
        }
        
        filesystemLogFile, err = os.OpenFile(filesystemLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
        if err != nil {
                return fmt.Errorf("failed to open filesystem log file: %v", err)
        }
        
        securityLogFile, err = os.OpenFile(securityLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
        if err != nil {
                return fmt.Errorf("failed to open security log file: %v", err)
        }
        
        metricsLogFile, err = os.OpenFile(metricsLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
        if err != nil {
                return fmt.Errorf("failed to open metrics log file: %v", err)
        }
        
        // Create custom writers
        networkWriter := &CustomLogWriter{file: networkLogFile, buffer: &networkLogBuffer, mutex: &networkLogMutex}
        dosWriter := &CustomLogWriter{file: dosLogFile, buffer: &dosLogBuffer, mutex: &dosLogMutex}
        bruteforceWriter := &CustomLogWriter{file: bruteforceLogFile, buffer: &bruteforceLogBuffer, mutex: &bruteforceLogMutex}
        filesystemWriter := &CustomLogWriter{file: filesystemLogFile, buffer: &filesystemLogBuffer, mutex: &filesystemLogMutex}
        securityWriter := &CustomLogWriter{file: securityLogFile, buffer: &securityLogBuffer, mutex: &securityLogMutex}
        metricsWriter := &CustomLogWriter{file: metricsLogFile, buffer: &metricsLogBuffer, mutex: &metricsLogMutex}
        
        // Initialize loggers with custom writers
        networkLogger = log.New(networkWriter, "NETWORK: ", log.Ldate|log.Ltime|log.Lshortfile)
        dosLogger = log.New(dosWriter, "DOS: ", log.Ldate|log.Ltime|log.Lshortfile)
        bruteforceLogger = log.New(bruteforceWriter, "BRUTEFORCE: ", log.Ldate|log.Ltime|log.Lshortfile)
        filesystemLogger = log.New(filesystemWriter, "FILESYSTEM: ", log.Ldate|log.Ltime|log.Lshortfile)
        securityLogger = log.New(securityWriter, "SECURITY: ", log.Ldate|log.Ltime|log.Lshortfile)
        metricsLogger = log.New(metricsWriter, "METRICS: ", log.Ldate|log.Ltime|log.Lshortfile)

        return nil
}

// getLocalIP returns the non-loopback local IP of the host
func getLocalIP() string {
        addrs, err := net.InterfaceAddrs()
        if err != nil {
                return "127.0.0.1"
        }
        for _, address := range addrs {
                // check the address type and if it is not a loopback
                if ipnet, ok := address.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
                        if ipnet.IP.To4() != nil {
                                return ipnet.IP.String()
                        }
                }
        }
        return "127.0.0.1"
}

// LogData represents the log data to be sent to the server
type LogData struct {
        DeviceID int      `json:"device_id"`
        LogType  string   `json:"log_type"`
        Logs     []string `json:"logs"`
        Timestamp time.Time `json:"timestamp"`
}

// FileEventData represents a file system event to be sent to the server
type FileEventData struct {
        DeviceID     int       `json:"device_id"`
        Timestamp    time.Time `json:"timestamp"`
        EventType    string    `json:"event_type"`
        IsDirectory  bool      `json:"is_directory"`
        Path         string    `json:"path"`
        FileType     string    `json:"file_type,omitempty"`
        FileSize     int64     `json:"file_size,omitempty"`
        FileHash     string    `json:"file_hash,omitempty"`
        SrcPath      string    `json:"src_path,omitempty"`
        DestPath     string    `json:"dest_path,omitempty"`
        IsSuspicious bool      `json:"is_suspicious"`
}

// BlockedIP represents an IP that has been blocked due to suspicious activity
type BlockedIP struct {
        IP        string
        Reason    string
        Timestamp time.Time
        Duration  time.Duration
}

// FileAlert represents a file system alert
type FileAlert struct {
        Path      string
        EventType string
        Timestamp time.Time
        Details   string
}

// forwardLogs sends logs to the Django server
func forwardLogs(ctx context.Context) {
        ticker := time.NewTicker(logForwardInterval)
        defer ticker.Stop()
        
        for {
                select {
                case <-ticker.C:
                        // Only forward logs if device is registered
                        if deviceID <= 0 {
                                continue
                        }
                        
                        // Forward each type of log
                        forwardLogType("network", &networkLogBuffer, &networkLogMutex)
                        forwardLogType("dos", &dosLogBuffer, &dosLogMutex)
                        forwardLogType("bruteforce", &bruteforceLogBuffer, &bruteforceLogMutex)
                        forwardLogType("filesystem", &filesystemLogBuffer, &filesystemLogMutex)
                        forwardLogType("security", &securityLogBuffer, &securityLogMutex)
                        forwardLogType("metrics", &metricsLogBuffer, &metricsLogMutex)
                        
                case <-ctx.Done():
                        // Final log forwarding before shutdown
                        forwardLogType("network", &networkLogBuffer, &networkLogMutex)
                        forwardLogType("dos", &dosLogBuffer, &dosLogMutex)
                        forwardLogType("bruteforce", &bruteforceLogBuffer, &bruteforceLogMutex)
                        forwardLogType("filesystem", &filesystemLogBuffer, &filesystemLogMutex)
                        forwardLogType("security", &securityLogBuffer, &securityLogMutex)
                        forwardLogType("metrics", &metricsLogBuffer, &metricsLogMutex)
                        return
                }
        }
}

// forwardLogType sends a specific type of log to the server
func forwardLogType(logType string, buffer *[]string, mutex *sync.Mutex) {
        // Lock the buffer
        mutex.Lock()
        
        // Check if there are logs to forward
        if len(*buffer) == 0 {
                mutex.Unlock()
                return
        }
        
        // Copy logs and clear buffer
        logs := make([]string, len(*buffer))
        copy(logs, *buffer)
        *buffer = (*buffer)[:0] // Clear buffer
        
        // Unlock the buffer
        mutex.Unlock()
        
        // Create log data
        logData := LogData{
                DeviceID:  deviceID,
                LogType:   logType,
                Logs:      logs,
                Timestamp: time.Now(),
        }
        
        // Send logs to server
        go sendLogsToServer(logData)
}

// sendLogsToServer sends logs to the Django server
func sendLogsToServer(logData LogData) {
        // Convert to JSON
        jsonData, err := json.Marshal(logData)
        if err != nil {
                errorLogger.Printf("Error marshaling log data: %v", err)
                return
        }
        
        // Create request
        req, err := http.NewRequest("POST", serverBaseURL+logForwardEndpoint, bytes.NewBuffer(jsonData))
        if err != nil {
                errorLogger.Printf("Error creating log forward request: %v", err)
                return
        }
        
        // Set headers
        req.Header.Set("Content-Type", "application/json")
        req.Header.Set("X-API-Key", apiKey)
        
        // Send request
        client := &http.Client{Timeout: 5 * time.Second}
        resp, err := client.Do(req)
        if err != nil {
                errorLogger.Printf("Error sending logs to server: %v", err)
                return
        }
        defer resp.Body.Close()
        
        // Check response
        if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
                body, _ := ioutil.ReadAll(resp.Body)
                errorLogger.Printf("Server error when forwarding logs: %s", body)
                return
        }
        
        infoLogger.Printf("Successfully forwarded %d %s logs to server", len(logData.Logs), logData.LogType)
}

// sendFileEventToServer sends a file event to the Django server
func sendFileEventToServer(event FileEventData) error {
        // Create URL with device ID
        url := fmt.Sprintf(serverBaseURL+fileEventsEndpoint, event.DeviceID)
        
        // Convert to JSON
        jsonData, err := json.Marshal(event)
        if err != nil {
                return fmt.Errorf("error marshaling file event: %v", err)
        }
        
        // Create request
        req, err := http.NewRequest("POST", url, bytes.NewBuffer(jsonData))
        if err != nil {
                return fmt.Errorf("error creating request: %v", err)
        }
        
        // Set headers
        req.Header.Set("Content-Type", "application/json")
        req.Header.Set("X-API-Key", apiKey)
        
        // Send request
        client := &http.Client{Timeout: 10 * time.Second}
        resp, err := client.Do(req)
        if err != nil {
                return fmt.Errorf("error sending request: %v", err)
        }
        defer resp.Body.Close()
        
        // Check status code
        if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
                body, _ := ioutil.ReadAll(resp.Body)
                return fmt.Errorf("server returned error: %s", body)
        }
        
        return nil
}

// addBlockedIP adds an IP to the blocked list
func addBlockedIP(ip string, reason string, duration time.Duration) {
        // In a real implementation, this would add the IP to a thread-safe map
        // and potentially update firewall rules
        securityLogger.Printf("Blocked IP %s for %s: %s", ip, duration, reason)
        
        // Block the IP in firewall
        blockIPInFirewall(ip)
}

// recordAttackAttempt records an attack attempt for analysis
func recordAttackAttempt(sourceIP string, attackType string, details string) {
        // In a real implementation, this would store the attack details in a database
        // and potentially trigger alerts
        securityLogger.Printf("Attack attempt from %s: %s - %s", sourceIP, attackType, details)
        
        // Send to server if device is registered
        if deviceID > 0 {
                go func() {
                        // Create alert data
                        alertData := map[string]interface{}{
                                "device_id":      deviceID,
                                "type":          attackType,
                                "source_ip":     sourceIP,
                                "severity":      "HIGH",
                                "description":   details,
                        }
                        
                        // Convert to JSON
                        jsonData, err := json.Marshal(alertData)
                        if err != nil {
                                errorLogger.Printf("Error marshaling alert data: %v", err)
                                return
                        }
                        
                        // Create URL with device ID
                        url := fmt.Sprintf(serverBaseURL+alertsEndpoint, deviceID)
                        
                        // Send request
                        req, err := http.NewRequest("POST", url, bytes.NewBuffer(jsonData))
                        if err != nil {
                                errorLogger.Printf("Error creating alert request: %v", err)
                                return
                        }
                        
                        // Set headers
                        req.Header.Set("Content-Type", "application/json")
                        req.Header.Set("X-API-Key", apiKey)
                        
                        // Send request
                        client := &http.Client{Timeout: 5 * time.Second}
                        resp, err := client.Do(req)
                        if err != nil {
                                errorLogger.Printf("Error sending alert to server: %v", err)
                                return
                        }
                        defer resp.Body.Close()
                }
        }
}

// addFileAlert adds a file alert for suspicious file activity
func addFileAlert(path string, eventType string, details string) {
        // Log the alert
        securityLogger.Printf("File Alert: %s - %s - %s", path, eventType, details)
        
        // Send to server
        if deviceID > 0 {
                reportFileAlertToServer(path, eventType)
        }
}

// reportFileAlert reports a file alert to the dashboard and server
func reportFileAlertToServer(path string, alertType string) {
        // Log locally
        securityLogger.Printf("File alert: %s - %s", path, alertType)
        
        // Add to alerts
        addFileAlert(path, alertType, "Suspicious file activity detected")
        
        // Send to server if device is registered
        if deviceID > 0 {
                go func() {
                        // Create file event
                        fileEvent := FileEventData{
                                DeviceID:     deviceID,
                                Timestamp:    time.Now(),
                                EventType:    alertType,
                                IsDirectory:  false,
                                Path:         path,
                                IsSuspicious: true,
                        }
                        
                        // Send to server
                        if err := sendFileEventToServer(fileEvent); err != nil {
                                errorLogger.Printf("Failed to send file alert to server: %v", err)
                        }
                }
        }
}

// isSuspiciousPath determines if a file path is suspicious based on various criteria
func isSuspiciousPath(path string) bool {
        // Check if path contains suspicious patterns
        suspiciousPatterns := []string{
                "/tmp/", "/dev/shm/", ".php", ".sh", "backdoor", "rootkit",
                "exploit", "hack", "crack", "password", "passwd", "shadow",
                ".py", ".pl", ".rb", ".go", "nc ", "netcat", "nmap", "wireshark",
                "tcpdump", "kali", "metasploit", ".bin", ".elf", ".so",
        }
        
        // Check if the path is in a critical directory
        criticalDirPatterns := []string{
                "/etc/", "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/",
                "/boot/", "/lib/", "/lib64/", "/usr/lib/", "/var/log/",
        }
        
        // Check for suspicious file extensions
        suspiciousExtensions := []string{
                ".php", ".sh", ".pl", ".py", ".rb", ".go", ".bin", ".elf",
                ".so", ".ko", ".o", ".c", ".h", ".cpp", ".hpp",
        }
        
        // Check if file is in a critical directory
        for _, pattern := range criticalDirPatterns {
                if strings.Contains(path, pattern) {
                        // Check if it's a new file in a critical directory
                        for _, ext := range suspiciousExtensions {
                                if strings.HasSuffix(path, ext) {
                                        return true
                                }
                        }
                }
        }
        
        // Check for suspicious patterns
        for _, pattern := range suspiciousPatterns {
                if strings.Contains(path, pattern) {
                        return true
                }
        }
        
        return false
}

// registerDevice registers the device with the Django server
func registerDevice() (int, error) {
        // Get hostname
        hostname, err := os.Hostname()
        if err != nil {
                return 0, fmt.Errorf("failed to get hostname: %v", err)
        }
        
        // Collect system info
        deviceInfo := map[string]interface{}{
                "hostname":                hostname,
                "device_type":            "workstation",
                "ip_address":             getLocalIP(),
                "os_type":                runtime.GOOS,
                "os_version":             "1.0", // Would get actual OS version
                "total_ram":              8192.0, // MB
                "used_ram":               4096.0, // MB
                "ram_usage_percentage":   50.0,
                "total_storage":          102400.0, // MB
                "used_storage":           51200.0,  // MB
                "storage_usage_percentage": 50.0,
                "total_network_packets":  1000,
                "incoming_packets":       600,
                "outgoing_packets":       400,
                "api_key":                apiKey,
        }
        
        // Convert to JSON
        jsonData, err := json.Marshal(deviceInfo)
        if err != nil {
                return 0, fmt.Errorf("error marshaling device info: %v", err)
        }
        
        // Create request
        req, err := http.NewRequest("POST", serverBaseURL+deviceRegistrationEndpoint, bytes.NewBuffer(jsonData))
        if err != nil {
                return 0, fmt.Errorf("error creating request: %v", err)
        }
        
        // Set headers
        req.Header.Set("Content-Type", "application/json")
        
        // Send request
        client := &http.Client{Timeout: 10 * time.Second}
        resp, err := client.Do(req)
        if err != nil {
                return 0, fmt.Errorf("error sending request: %v", err)
        }
        defer resp.Body.Close()
        
        // Read response
        body, err := ioutil.ReadAll(resp.Body)
        if err != nil {
                return 0, fmt.Errorf("error reading response: %v", err)
        }
        
        // Check status code
        if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
                return 0, fmt.Errorf("server returned error: %s", body)
        }
        
        // Parse response
        var response map[string]interface{}
        if err := json.Unmarshal(body, &response); err != nil {
                return 0, fmt.Errorf("error parsing response: %v", err)
        }
        
        // Get device ID
        deviceID, ok := response["id"].(float64)
        if !ok {
                return 0, fmt.Errorf("device ID not found in response")
        }
        
        return int(deviceID), nil
}

func main() {
        // Seed the random number generator
        rand.Seed(time.Now().UnixNano())

        // Setup logging
        log.SetOutput(os.Stdout)
        log.SetFlags(log.Ldate | log.Ltime | log.Lshortfile)

        // Initialize all logging
        if err := initLogging(); err != nil {
                errorLogger.Fatalf("Failed to initialize logging: %v", err)
        }
        
        // Defer closing log files
        defer func() {
                networkLogFile.Close()
                dosLogFile.Close()
                bruteforceLogFile.Close()
                filesystemLogFile.Close()
                securityLogFile.Close()
                metricsLogFile.Close()
        }()
        
        // Register device with server
        var err error
        deviceID, err = registerDevice()
        if err != nil {
                errorLogger.Printf("Failed to register device: %v", err)
        } else {
                infoLogger.Printf("Device registered with ID: %d", deviceID)
        }
        
        // Create context for graceful shutdown
        ctx, cancel := context.WithCancel(context.Background())
        defer cancel()
        
        // Start log forwarding
        go forwardLogs(ctx)
        
        // Initialize firewall (simulated)
        infoLogger.Println("Initializing firewall (simulated)")
        fileDB := NewFileDatabase()

        // Load existing database if available
        if err := fileDB.LoadFromFile(fileHashDbPath); err != nil {
                warnLogger.Printf("Failed to load existing file database: %v", err)
        }

        // Initialize file watcher
        fileWatcher, err := NewFileWatcher(fileDB)
        if err != nil {
                errorLogger.Fatalf("Failed to initialize file watcher: %v", err)
        }
        defer fileWatcher.Close()

        // Add critical directories to watch list
        for _, dir := range monitoredDirs {
                if err := fileWatcher.AddDirectory(dir); err != nil {
                        warnLogger.Printf("Failed to watch directory %s: %v", dir, err)
                }
        }

        // Create context for graceful shutdown
        ctx, cancel := context.WithCancel(context.Background())
        defer cancel()

        // Setup signal handling for graceful shutdown
        sigChan := make(chan os.Signal, 1)
        signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

        // WaitGroup to track all goroutines
        var wg sync.WaitGroup

        // Start background routines
        wg.Add(3)
        go capturePackets(ctx, &wg)
        go fileWatcher.monitorFiles(ctx)
        go periodicFileCheck(ctx, &wg, fileDB)

        // Start dashboard server in a separate goroutine
        dashboardServer = &http.Server{
                Addr:    ":8080",
                Handler: setupDashboardRoutes(),
        }
        go func() {
                infoLogger.Printf("Starting dashboard server on %s", dashboardServer.Addr)
                if err := dashboardServer.ListenAndServe(); err != http.ErrServerClosed {
                        errorLogger.Printf("Dashboard server error: %v", err)
                }
        }()

        securityLogger.Println("Security monitoring system started")

        // Wait for termination signal
        sig := <-sigChan
        infoLogger.Printf("Received signal %v, shutting down...", sig)

        // Save file database before exit
        if err := fileDB.SaveToFile(fileHashDbPath); err != nil {
                errorLogger.Printf("Failed to save file database: %v", err)
        }

        // Cancel context to signal all goroutines to stop
        cancel()

        // Wait for all goroutines to finish
        wg.Wait()
        infoLogger.Println("Shutdown complete")
}