package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net/http"
	"time"
)

// APIClient handles communication with the Django server
type APIClient struct {
	BaseURL    string
	APIKey     string
	HTTPClient *http.Client
	DeviceInfo DeviceInfoData
}

// DeviceInfoData represents the device information sent to the server
type DeviceInfoData struct {
	Hostname              string  `json:"hostname"`
	DeviceType           string  `json:"device_type"`
	IPAddress            string  `json:"ip_address"`
	OSType               string  `json:"os_type"`
	OSVersion            string  `json:"os_version"`
	TotalRAM             float64 `json:"total_ram"`
	UsedRAM              float64 `json:"used_ram"`
	RAMUsagePercentage   float64 `json:"ram_usage_percentage"`
	TotalStorage         float64 `json:"total_storage"`
	UsedStorage          float64 `json:"used_storage"`
	StorageUsagePercentage float64 `json:"storage_usage_percentage"`
	TotalNetworkPackets  int     `json:"total_network_packets"`
	IncomingPackets      int     `json:"incoming_packets"`
	OutgoingPackets      int     `json:"outgoing_packets"`
	APIKey               string  `json:"api_key"`
}

// MetricsData represents system metrics sent to the server
type MetricsData struct {
	DeviceID        int     `json:"device_id"`
	CPUUsage        float64 `json:"cpu_usage"`
	MemoryUsage     float64 `json:"memory_usage"`
	DiskUsage       float64 `json:"disk_usage"`
	NetworkIn       float64 `json:"network_in"`
	NetworkOut      float64 `json:"network_out"`
	DetailedMetrics map[string]interface{} `json:"detailed_metrics,omitempty"`
}

// SecurityAlertData represents a security alert sent to the server
type SecurityAlertData struct {
	DeviceID         int    `json:"device_id"`
	Type             string `json:"type"`
	SourceIP         string `json:"source_ip,omitempty"`
	DestinationIP    string `json:"destination_ip,omitempty"`
	Severity         string `json:"severity"`
	Description      string `json:"description"`
	PacketCount      int    `json:"packet_count,omitempty"`
	PacketsPerSecond int    `json:"packets_per_second,omitempty"`
}

// FileEventData represents a file system event sent to the server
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

// LogData represents system logs sent to the server
type LogData struct {
	DeviceID           int       `json:"device_id"`
	Logs               []LogEntry `json:"logs"`
	AnalyzeWithDeepseek bool      `json:"analyze_with_deepseek"`
}

// LogEntry represents a single log entry
type LogEntry struct {
	Content       string    `json:"content"`
	LogType       string    `json:"log_type"`
	SourceIP      string    `json:"source_ip,omitempty"`
	DestinationIP string    `json:"destination_ip,omitempty"`
	Timestamp     time.Time `json:"timestamp"`
}

// ServerResponse represents a generic response from the server
type ServerResponse struct {
	Status  string      `json:"status"`
	Message string      `json:"message"`
	ID      int         `json:"id,omitempty"`
	Data    interface{} `json:"data,omitempty"`
}

// NewAPIClient creates a new API client
func NewAPIClient(baseURL, apiKey string) *APIClient {
	return &APIClient{
		BaseURL: baseURL,
		APIKey:  apiKey,
		HTTPClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// RegisterDevice registers the device with the server or updates existing device
func (c *APIClient) RegisterDevice(deviceInfo DeviceInfoData) (int, error) {
	// Add API key to device info
	deviceInfo.APIKey = c.APIKey
	c.DeviceInfo = deviceInfo

	// Convert to JSON
	jsonData, err := json.Marshal(deviceInfo)
	if err != nil {
		return 0, fmt.Errorf("error marshaling device info: %v", err)
	}

	// Create request
	req, err := http.NewRequest("POST", c.BaseURL+deviceRegistrationEndpoint, bytes.NewBuffer(jsonData))
	if err != nil {
		return 0, fmt.Errorf("error creating request: %v", err)
	}

	// Set headers
	req.Header.Set("Content-Type", "application/json")

	// Send request
	resp, err := c.HTTPClient.Do(req)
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

// SendMetrics sends system metrics to the server
func (c *APIClient) SendMetrics(metrics MetricsData) error {
	// Convert to JSON
	jsonData, err := json.Marshal(metrics)
	if err != nil {
		return fmt.Errorf("error marshaling metrics: %v", err)
	}

	// Create URL with device ID
	url := fmt.Sprintf(c.BaseURL+metricsEndpoint, metrics.DeviceID)

	// Create request
	req, err := http.NewRequest("POST", url, bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("error creating request: %v", err)
	}

	// Set headers
	req.Header.Set("Content-Type", "application/json")

	// Send request
	resp, err := c.HTTPClient.Do(req)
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

// SendSecurityAlert sends a security alert to the server
func (c *APIClient) SendSecurityAlert(alert SecurityAlertData) error {
	// Convert to JSON
	jsonData, err := json.Marshal(alert)
	if err != nil {
		return fmt.Errorf("error marshaling alert: %v", err)
	}

	// Create URL with device ID
	url := fmt.Sprintf(c.BaseURL+alertsEndpoint, alert.DeviceID)

	// Create request
	req, err := http.NewRequest("POST", url, bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("error creating request: %v", err)
	}

	// Set headers
	req.Header.Set("Content-Type", "application/json")

	// Send request
	resp, err := c.HTTPClient.Do(req)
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

// SendFileEvent sends a file system event to the server
func (c *APIClient) SendFileEvent(event FileEventData) error {
	// Convert to JSON
	jsonData, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("error marshaling file event: %v", err)
	}

	// Create URL with device ID
	url := fmt.Sprintf(c.BaseURL+fileEventsEndpoint, event.DeviceID)

	// Create request
	req, err := http.NewRequest("POST", url, bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("error creating request: %v", err)
	}

	// Set headers
	req.Header.Set("Content-Type", "application/json")

	// Send request
	resp, err := c.HTTPClient.Do(req)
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

// SendLogs sends system logs to the server
func (c *APIClient) SendLogs(logData LogData) error {
	// Convert to JSON
	jsonData, err := json.Marshal(logData)
	if err != nil {
		return fmt.Errorf("error marshaling logs: %v", err)
	}

	// Create request
	req, err := http.NewRequest("POST", c.BaseURL+logsEndpoint, bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("error creating request: %v", err)
	}

	// Set headers
	req.Header.Set("Content-Type", "application/json")

	// Send request
	resp, err := c.HTTPClient.Do(req)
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

// CollectSystemMetrics collects current system metrics
func CollectSystemMetrics() MetricsData {
	// This would normally use system libraries to collect real metrics
	// For simulation, we'll return dummy data
	return MetricsData{
		CPUUsage:    float64(30 + rand.Intn(50)),
		MemoryUsage: float64(40 + rand.Intn(40)),
		DiskUsage:   float64(50 + rand.Intn(30)),
		NetworkIn:   float64(1000 + rand.Intn(5000)),
		NetworkOut:  float64(800 + rand.Intn(4000)),
		DetailedMetrics: map[string]interface{}{
			"cpu_cores":        4,
			"cpu_temperature":  float64(40 + rand.Intn(20)),
			"memory_available": float64(8000 - (2000 + rand.Intn(4000))),
			"memory_total":     8000,
		},
	}
}
