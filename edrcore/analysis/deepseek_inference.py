import torch
from transformers import AutoModelForCausalLM, AutoTokenizer
import logging
import json
from typing import Dict, Any

logger = logging.getLogger(__name__)

class DeepSeekR1Analyzer:
    """
    Advanced AI Analyzer using DeepSeek R1 model for device and log analysis
    """
    def __init__(self):
        # Initialize DeepSeek model
        try:
            self.model_name = "deepseek-ai/deepseek-coder-1.3b-instruct"
            self.tokenizer = AutoTokenizer.from_pretrained(self.model_name)
            
            # Force CPU usage instead of GPU
            self.model = AutoModelForCausalLM.from_pretrained(
                self.model_name,
                torch_dtype=torch.float32,  # Use float32 for CPU
                device_map="cpu"  # Force CPU usage
            )
            self.initialized = True
            logging.info("DeepSeek-R1 model initialized successfully on CPU")
        except Exception as e:
            logging.error(f"Failed to initialize DeepSeek-R1 model: {e}")
            self.initialized = False

    def analyze_system_behavior(self, device_data, logs, max_length=2048):
        """
        Analyze system behavior using DeepSeek-R1
        
        Args:
            device_data: Device information and metrics
            logs: System logs
            max_length: Maximum token length for input
        
        Returns:
            Analysis results
        """
        try:
            # Print status to terminal
            print("\n[INFO] DeepSeek-R1 analysis is running...\n")
            
            # Prepare input data
            input_text = self._prepare_input(device_data, logs)
            
            # Tokenize the input
            inputs = self.tokenizer(input_text, return_tensors="pt")
            
            # Move inputs to the same device as the model
            inputs = {k: v.to(self.model.device) for k, v in inputs.items()}
            
            # Generate analysis
            with torch.no_grad():
                outputs = self.model.generate(
                    **inputs,
                    max_new_tokens=1024,
                    do_sample=True,  # Enable sampling
                    temperature=0.1,
                    top_p=0.9,
                    top_k=50,
                    repetition_penalty=1.1,
                    pad_token_id=self.tokenizer.eos_token_id
                )
            
            # Decode the generated text
            generated_text = self.tokenizer.decode(outputs[0], skip_special_tokens=True)
            
            # Extract the model's response (after the input)
            if input_text in generated_text:
                analysis_text = generated_text[len(input_text):].strip()
            else:
                analysis_text = generated_text
            
            # Parse the analysis
            analysis_result = self._parse_analysis(analysis_text)
            
            # Print completion message
            print("\n[SUCCESS] DeepSeek-R1 analysis completed successfully\n")
            
            return analysis_result
            
        except Exception as e:
            logging.error(f"Error analyzing with DeepSeek-R1: {e}")
            print(f"\n[ERROR] Error analyzing with DeepSeek-R1: {e}\n")
            
            # Return a default analysis result
            return {
                "error": str(e),
                "analysis_summary": "Analysis failed due to an error",
                "threat_level": "UNKNOWN",
                "recommendations": ["Check system logs for more information"]
            }

    def _prepare_input(self, device_data, logs):
        """
        Prepare input data for DeepSeek-R1 analysis
        
        Args:
            device_data: Device information and metrics
            logs: System logs
            
        Returns:
            Formatted input text for the model
        """
        # Format device information
        device_info = f"""
System Information:
- Hostname: {device_data.get('hostname', 'unknown')}
- IP Address: {device_data.get('ip_address', 'unknown')}
- OS: {device_data.get('os_type', 'unknown')} {device_data.get('os_version', '')}

System Metrics:
- CPU Usage: {device_data.get('cpu_usage', 0)}%
- Memory Usage: {device_data.get('memory_usage', 0)}%
- Disk Usage: {device_data.get('disk_usage', 0)}%
"""

        # Format logs (limit to 50 most recent logs to avoid token limits)
        logs_text = "\n".join(logs[-50:]) if logs else "No logs available"
        
        # Create the full prompt
        prompt = f"""You are a cybersecurity expert analyzing system behavior. 
Analyze the following system information and logs for security issues:

{device_info}

Recent System Logs:
```
{logs_text}
```

Provide a comprehensive security analysis with:
1. A brief summary of the system state
2. Any suspicious or malicious activities detected
3. Risk level assessment (LOW, MEDIUM, HIGH, or CRITICAL)
4. Specific recommendations to address any issues found

Analysis:
"""
        return prompt

    def _prepare_analysis_prompt(self, metrics_data, events_data):
        """
        Prepare the prompt for the model
        """
        prompt = f"""Analyze the following system behavior for security threats:

System Metrics:
{self._format_metrics(metrics_data)}

System Events:
{self._format_events(events_data)}

Provide a security analysis with:
1. Risk Level (LOW/MEDIUM/HIGH/CRITICAL)
2. Confidence Score (0-1)
3. Detailed Analysis
4. Recommendations

Analysis:"""
        return prompt

    def _format_metrics(self, metrics):
        """Format metrics data for the prompt"""
        return "\n".join([
            f"- CPU Usage: {metrics.get('cpu_usage')}%",
            f"- Memory Usage: {metrics.get('memory_usage')}%",
            f"- Disk Usage: {metrics.get('disk_usage')}%",
            f"- Network In: {metrics.get('network_in')} KB/s",
            f"- Network Out: {metrics.get('network_out')} KB/s"
        ])

    def _format_events(self, events):
        """Format events data for the prompt"""
        return "\n".join([
            f"- [{event.get('severity')}] {event.get('description')}"
            for event in events
        ])

    def _parse_analysis_result(self, raw_analysis):
        """Parse the model's output into structured data"""
        try:
            # Basic parsing of the model's response
            lines = raw_analysis.split('\n')
            risk_level = "UNKNOWN"
            confidence = 0.0
            details = []
            recommendations = []

            for line in lines:
                if "Risk Level:" in line:
                    risk_level = line.split(":")[1].strip()
                elif "Confidence:" in line:
                    confidence = float(line.split(":")[1].strip())
                elif "Analysis:" in line:
                    details.append(line.split(":")[1].strip())
                elif "Recommendation:" in line:
                    recommendations.append(line.split(":")[1].strip())

            return {
                "status": "success",
                "risk_level": risk_level,
                "confidence": confidence,
                "details": "\n".join(details),
                "recommendations": recommendations
            }
        except Exception as e:
            logger.error(f"Failed to parse analysis: {e}")
            return {
                "status": "error",
                "risk_level": "UNKNOWN",
                "confidence": 0.0,
                "details": str(e)
            }

    def analyze_device_security(self, device_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Perform comprehensive device security analysis
        
        :param device_data: Dictionary containing device metrics
        :return: Detailed security analysis
        """
        if not self.model or not self.tokenizer:
            return {
                'status': 'error',
                'message': 'Model not initialized'
            }
        
        try:
            # Construct detailed prompt
            prompt = self._construct_security_prompt(device_data)
            
            # Generate analysis
            inputs = self.tokenizer(prompt, return_tensors="pt").to(self.model.device)
            outputs = self.model.generate(
                inputs.input_ids, 
                max_new_tokens=500,
                do_sample=True,
                temperature=0.6,  # Slightly reduced for more focused output
                top_p=0.9
            )
            
            # Decode and process response
            analysis_text = self.tokenizer.decode(outputs[0], skip_special_tokens=True)
            
            # Extract key insights
            insights = self._extract_insights(analysis_text)
            
            return {
                'status': 'success',
                'raw_analysis': analysis_text,
                'insights': insights,
                'risk_score': self._calculate_risk_score(device_data, insights)
            }
        
        except Exception as e:
            logger.error(f"Analysis error: {e}")
            return {
                'status': 'error',
                'message': str(e)
            }
    
    def _construct_security_prompt(self, device_data: Dict[str, Any]) -> str:
        """
        Create a structured, comprehensive prompt for security analysis
        
        :param device_data: Device metrics
        :return: Detailed prompt for AI analysis
        """
        prompt = f"""Perform a comprehensive security and performance analysis 
        based on the following device metrics:

        System Details:
        - Hostname: {device_data.get('hostname', 'Unknown')}
        - Device Type: {device_data.get('device_type', 'Unknown')}
        - IP Address: {device_data.get('ip_address', 'N/A')}

        Resource Utilization:
        - RAM Usage: {device_data.get('ram_usage_percentage', 0)}%
        - Storage Usage: {device_data.get('storage_usage_percentage', 0)}%
        - Total Network Packets: {device_data.get('total_network_packets', 0)}

        Log Analysis:
        - Total Logs: {device_data.get('total_logs', 0)}
        - Safe Logs: {device_data.get('safe_logs', 0)}
        - Suspicious Logs: {device_data.get('suspicious_logs', 0)}
        - Malicious Logs: {device_data.get('malicious_logs', 0)}

        Provide a detailed analysis that includes:
        1. Potential security vulnerabilities
        2. Performance bottlenecks
        3. Anomaly detection
        4. Recommended mitigation strategies
        5. Predictive insights

        Comprehensive Analysis:"""
        
        return prompt
    
    def _extract_insights(self, analysis_text: str) -> Dict[str, Any]:
        """
        Extract key insights from the AI-generated analysis
        
        :param analysis_text: Raw AI analysis text
        :return: Structured insights
        """
        # Basic insight extraction (can be enhanced with more advanced NLP)
        insights = {
            'security_risks': [],
            'performance_issues': [],
            'recommendations': []
        }
        
        # Simple keyword-based extraction
        risk_keywords = ['vulnerability', 'risk', 'threat', 'attack']
        performance_keywords = ['bottleneck', 'slow', 'inefficient', 'overload']
        recommendation_keywords = ['recommend', 'suggest', 'improve', 'mitigate']
        
        # Placeholder extraction logic
        for keyword in risk_keywords:
            if keyword in analysis_text.lower():
                insights['security_risks'].append(keyword.capitalize())
        
        for keyword in performance_keywords:
            if keyword in analysis_text.lower():
                insights['performance_issues'].append(keyword.capitalize())
        
        for keyword in recommendation_keywords:
            if keyword in analysis_text.lower():
                insights['recommendations'].append(keyword.capitalize())
        
        return insights
    
    def _calculate_risk_score(self, device_data: Dict[str, Any], insights: Dict[str, Any]) -> int:
        """
        Calculate a comprehensive risk score
        
        :param device_data: Device metrics
        :param insights: Extracted insights
        :return: Risk score (0-100)
        """
        risk_score = 0
        
        # Resource utilization risks
        if device_data.get('ram_usage_percentage', 0) > 85:
            risk_score += 20
        
        if device_data.get('storage_usage_percentage', 0) > 90:
            risk_score += 15
        
        # Log-based risks
        total_logs = device_data.get('total_logs', 0)
        suspicious_logs = device_data.get('suspicious_logs', 0)
        malicious_logs = device_data.get('malicious_logs', 0)
        
        if total_logs > 0:
            log_risk_percentage = (suspicious_logs + malicious_logs) / total_logs * 100
            if log_risk_percentage > 10:
                risk_score += 25
        
        # Insights-based additional risk
        risk_score += len(insights.get('security_risks', [])) * 10
        risk_score += len(insights.get('performance_issues', [])) * 5
        
        # Normalize risk score
        return min(max(risk_score, 0), 100)
    
    def save_analysis(self, analysis_result: Dict[str, Any], output_path: str = 'device_analysis.json'):
        """
        Save analysis results to a JSON file
        
        :param analysis_result: Analysis dictionary
        :param output_path: Path to save the analysis
        """
        try:
            with open(output_path, 'w') as f:
                json.dump(analysis_result, f, indent=4)
            logger.info(f"Analysis saved to {output_path}")
        except Exception as e:
            logger.error(f"Failed to save analysis: {e}")

    def analyze_logs(self, log_content, log_type="SYSTEM"):
        """Analyze logs using DeepSeek-R1"""
        if not self.initialized:
            return {
                "error": "DeepSeek-R1 model not initialized",
                "classification": "unknown",
                "summary": "Unable to analyze logs due to model initialization failure"
            }
            
        try:
            # Create prompt for log analysis
            prompt = f"""
            You are a cybersecurity expert analyzing system logs. Analyze the following {log_type} logs for security issues:
            
            ```
            {log_content[:2000]}  # Limit to 2000 chars to avoid token limits
            ```
            
            Provide a detailed analysis with:
            1. A brief summary of what these logs show
            2. Any suspicious or malicious activities detected
            3. Classification as "safe", "suspicious", or "malicious"
            4. Recommended actions if issues are found
            
            Format your response as JSON with the following structure:
            {{
                "summary": "Brief summary of logs",
                "suspicious_activities": ["List of suspicious activities found"],
                "classification": "safe|suspicious|malicious",
                "risk_level": "low|medium|high",
                "recommendations": ["List of recommended actions"]
            }}
            """
            
            # Generate response
            inputs = self.tokenizer.encode(prompt, return_tensors="pt").to(self.model.device)
            outputs = self.model.generate(
                inputs,
                max_length=1024,
                temperature=0.2,
                do_sample=True,
                top_p=0.95,
            )
            response = self.tokenizer.decode(outputs[0], skip_special_tokens=True)
            
            # Extract JSON from response
            try:
                # Find JSON in the response
                json_start = response.find('{')
                json_end = response.rfind('}') + 1
                if json_start >= 0 and json_end > json_start:
                    json_str = response[json_start:json_end]
                    result = json.loads(json_str)
                else:
                    # Fallback: parse the response manually
                    result = {
                        "summary": "Failed to extract structured analysis",
                        "classification": "suspicious",  # Default to suspicious on parsing failure
                        "raw_response": response
                    }
            except json.JSONDecodeError:
                result = {
                    "summary": "Failed to parse structured analysis",
                    "classification": "suspicious",  # Default to suspicious on parsing failure
                    "raw_response": response
                }
                
            return result
            
        except Exception as e:
            logger.error(f"Error analyzing logs with DeepSeek-R1: {e}")
            return {
                "error": str(e),
                "classification": "unknown",
                "summary": "Error occurred during log analysis"
            }

def main():
    """
    Example usage of DeepSeekR1Analyzer
    """
    # Sample device data
    sample_device_data = {
        'hostname': 'test-server-01',
        'device_type': 'linux',
        'ip_address': '192.168.1.100',
        'ram_usage_percentage': 87,
        'storage_usage_percentage': 92,
        'total_network_packets': 150000,
        'total_logs': 5000,
        'safe_logs': 4500,
        'suspicious_logs': 350,
        'malicious_logs': 150
    }
    
    # Initialize analyzer
    analyzer = DeepSeekR1Analyzer()
    
    # Perform analysis
    analysis_result = analyzer.analyze_system_behavior(sample_device_data, [])
    
    # Print and save results
    print(json.dumps(analysis_result, indent=2))
    analyzer.save_analysis(analysis_result)

if __name__ == "__main__":
    main()