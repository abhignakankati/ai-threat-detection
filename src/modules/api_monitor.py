"""
API Abuse & Anomaly Detection Module
Monitors API usage patterns and detects abnormal behavior
"""

import numpy as np
from collections import defaultdict, deque
from datetime import datetime, timedelta
import json

class APIMonitor:
    """
    Monitors API requests and detects abuse patterns
    """
    
    def __init__(self, window_size=100, rate_threshold=50):
        """
        Args:
            window_size: Number of recent requests to keep in memory
            rate_threshold: Max requests per minute before flagging
        """
        self.window_size = window_size
        self.rate_threshold = rate_threshold
        
        # Track requests per IP/token
        self.request_history = defaultdict(lambda: deque(maxlen=window_size))
        
        # Track endpoint usage
        self.endpoint_stats = defaultdict(int)
        
        # Known malicious patterns
        self.suspicious_user_agents = [
            'bot', 'crawler', 'spider', 'scraper', 'curl', 'wget'
        ]
        
        # Valid endpoints (whitelist)
        self.valid_endpoints = set()
    
    def register_endpoint(self, endpoint):
        """Register a valid API endpoint"""
        self.valid_endpoints.add(endpoint)
    
    def analyze_request(self, request_data):
        """
        Analyze a single API request for suspicious patterns
        
        Args:
            request_data: dict with keys: ip, endpoint, timestamp, user_agent, method, token
        
        Returns:
            dict: Analysis results
        """
        ip = request_data.get('ip', 'unknown')
        endpoint = request_data.get('endpoint', '')
        timestamp = request_data.get('timestamp', datetime.now())
        user_agent = request_data.get('user_agent', '').lower()
        method = request_data.get('method', 'GET')
        token = request_data.get('token', '')
        
        # Add to history
        self.request_history[ip].append({
            'timestamp': timestamp,
            'endpoint': endpoint
        })
        self.endpoint_stats[endpoint] += 1
        
        # Initialize risk score
        risk_score = 0
        indicators = []
        
        # Check 1: Rate limiting
        recent_requests = [
            r for r in self.request_history[ip]
            if timestamp - r['timestamp'] <= timedelta(minutes=1)
        ]
        
        if len(recent_requests) > self.rate_threshold:
            risk_score += 30
            indicators.append(f"High request rate: {len(recent_requests)} requests/minute")
        
        # Check 2: Endpoint validity
        if self.valid_endpoints and endpoint not in self.valid_endpoints:
            risk_score += 25
            indicators.append(f"Accessing unauthorized endpoint: {endpoint}")
        
        # Check 3: Suspicious user agent
        if any(pattern in user_agent for pattern in self.suspicious_user_agents):
            risk_score += 20
            indicators.append(f"Suspicious user agent detected")
        
        # Check 4: Method anomaly
        if method in ['DELETE', 'PUT'] and endpoint.startswith('/public'):
            risk_score += 15
            indicators.append(f"Unusual method {method} for public endpoint")
        
        # Check 5: Token anomaly
        if not token or len(token) < 10:
            risk_score += 10
            indicators.append("Missing or invalid authentication token")
        
        # Check 6: Burst pattern detection
        if self._detect_burst_pattern(ip):
            risk_score += 20
            indicators.append("Burst access pattern detected")
        
        # Determine risk level
        if risk_score < 30:
            risk_level = "Safe"
        elif risk_score < 60:
            risk_level = "Suspicious"
        else:
            risk_level = "Malicious"
        
        return {
            'ip': ip,
            'endpoint': endpoint,
            'risk_level': risk_level,
            'risk_score': min(risk_score, 100),
            'indicators': indicators,
            'request_count': len(self.request_history[ip]),
            'explanation': self._generate_explanation(risk_level, indicators, risk_score)
        }
    
    def _detect_burst_pattern(self, ip):
        """
        Detect if IP shows burst access patterns (many requests in short time)
        """
        if len(self.request_history[ip]) < 10:
            return False
        
        timestamps = [r['timestamp'] for r in self.request_history[ip]]
        
        # Check last 10 requests
        recent_10 = timestamps[-10:]
        if len(recent_10) >= 10:
            time_span = (recent_10[-1] - recent_10[0]).total_seconds()
            if time_span < 5:  # 10 requests in 5 seconds
                return True
        
        return False
    
    def detect_anomalies(self, request_logs):
        """
        Batch anomaly detection on request logs
        
        Args:
            request_logs: List of request dictionaries
        
        Returns:
            List of anomalous requests
        """
        anomalies = []
        
        for log in request_logs:
            result = self.analyze_request(log)
            if result['risk_level'] in ['Suspicious', 'Malicious']:
                anomalies.append(result)
        
        return anomalies
    
    def get_statistics(self):
        """Get current monitoring statistics"""
        return {
            'total_ips_tracked': len(self.request_history),
            'total_requests': sum(len(hist) for hist in self.request_history.values()),
            'endpoint_distribution': dict(self.endpoint_stats),
            'top_ips': self._get_top_ips(5)
        }
    
    def _get_top_ips(self, n=5):
        """Get top N IPs by request count"""
        ip_counts = [(ip, len(hist)) for ip, hist in self.request_history.items()]
        ip_counts.sort(key=lambda x: x[1], reverse=True)
        return ip_counts[:n]
    
    def _generate_explanation(self, risk_level, indicators, score):
        """Generate human-readable explanation"""
        if risk_level == "Safe":
            return "API usage appears normal with no suspicious patterns."
        
        explanation = f"API request classified as {risk_level} (risk score: {score}/100). "
        
        if indicators:
            explanation += "Issues detected: " + "; ".join(indicators) + ". "
        
        if risk_level == "Malicious":
            explanation += "This pattern suggests API abuse or automated attack. Consider blocking this source."
        elif risk_level == "Suspicious":
            explanation += "Monitor this source closely for continued suspicious activity."
        
        return explanation


if __name__ == "__main__":
    # Example usage
    monitor = APIMonitor(rate_threshold=10)
    
    # Register valid endpoints
    monitor.register_endpoint('/api/users')
    monitor.register_endpoint('/api/products')
    monitor.register_endpoint('/api/auth')
    
    # Simulate API requests
    print("API Monitoring Results:\n" + "="*80)
    
    # Normal request
    normal_request = {
        'ip': '192.168.1.100',
        'endpoint': '/api/users',
        'timestamp': datetime.now(),
        'user_agent': 'Mozilla/5.0',
        'method': 'GET',
        'token': 'valid_token_12345'
    }
    
    result = monitor.analyze_request(normal_request)
    print(f"\nNormal Request:")
    print(f"Risk Level: {result['risk_level']}")
    print(f"Risk Score: {result['risk_score']}/100")
    print(f"Explanation: {result['explanation']}")
    
    # Suspicious request
    suspicious_request = {
        'ip': '10.0.0.50',
        'endpoint': '/api/admin/delete',
        'timestamp': datetime.now(),
        'user_agent': 'python-requests/2.0 bot',
        'method': 'DELETE',
        'token': 'abc'
    }
    
    result = monitor.analyze_request(suspicious_request)
    print(f"\nSuspicious Request:")
    print(f"Risk Level: {result['risk_level']}")
    print(f"Risk Score: {result['risk_score']}/100")
    print(f"Explanation: {result['explanation']}")
    print(f"Indicators: {', '.join(result['indicators'])}")
    
    # Simulate burst attack
    print(f"\nSimulating burst attack...")
    attacker_ip = '203.0.113.50'
    for i in range(15):
        burst_request = {
            'ip': attacker_ip,
            'endpoint': '/api/users',
            'timestamp': datetime.now(),
            'user_agent': 'curl/7.0',
            'method': 'GET',
            'token': 'token123'
        }
        result = monitor.analyze_request(burst_request)
    
    print(f"Risk Level: {result['risk_level']}")
    print(f"Risk Score: {result['risk_score']}/100")
    print(f"Explanation: {result['explanation']}")
    print(f"Indicators: {', '.join(result['indicators'])}")
    
    print("\n" + "="*80)
    print("Monitoring Statistics:")
    stats = monitor.get_statistics()
    print(json.dumps(stats, indent=2, default=str))
