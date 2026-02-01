"""
Application Threat Scanning Module
Detects common web application vulnerabilities (SQL Injection, XSS, etc.)
"""

import re
from urllib.parse import unquote

class ApplicationScanner:
    """
    Scans application inputs for common security vulnerabilities
    """
    
    def __init__(self):
        # SQL Injection patterns
        self.sql_patterns = [
            r"(\bor\b|\band\b).*?['\"]?\s*=\s*['\"]?",  # OR/AND with equals
            r";\s*drop\s+table",
            r";\s*delete\s+from",
            r";\s*insert\s+into",
            r"union.*?select",
            r"exec\s*\(",
            r"execute\s*\(",
            r"--\s*$",  # SQL comment
            r"/\*.*?\*/",  # SQL comment
            r"xp_cmdshell",
            r"1\s*=\s*1",
            r"'\s*or\s*'1'\s*=\s*'1"
        ]
        
        # XSS patterns
        self.xss_patterns = [
            r"<script[^>]*>.*?</script>",
            r"javascript:",
            r"onerror\s*=",
            r"onload\s*=",
            r"onclick\s*=",
            r"<iframe",
            r"<embed",
            r"<object",
            r"eval\s*\(",
            r"alert\s*\(",
            r"document\.cookie",
            r"document\.write"
        ]
        
        # Path traversal patterns
        self.path_traversal_patterns = [
            r"\.\./",
            r"\.\.",
            r"%2e%2e",
            r"\.\.%2f",
            r"%252e%252e"
        ]
        
        # Command injection patterns
        self.command_injection_patterns = [
            r";\s*ls",
            r";\s*cat",
            r";\s*rm",
            r"\|\s*nc",
            r"&&\s*",
            r"\|\|",
            r"`.*?`",
            r"\$\(.*?\)"
        ]
        
        # OWASP Top 10 categories
        self.owasp_categories = {
            'A03': 'Injection',
            'A07': 'Cross-Site Scripting (XSS)',
            'A01': 'Path Traversal',
            'A03': 'Command Injection'
        }
    
    def scan_sql_injection(self, input_data):
        """Scan for SQL injection patterns"""
        input_lower = input_data.lower()
        decoded_input = unquote(input_data)
        
        findings = []
        for pattern in self.sql_patterns:
            if re.search(pattern, input_lower, re.IGNORECASE) or \
               re.search(pattern, decoded_input.lower(), re.IGNORECASE):
                findings.append({
                    'type': 'SQL Injection',
                    'pattern': pattern,
                    'severity': 'High',
                    'owasp': 'A03:2021-Injection'
                })
        
        return findings
    
    def scan_xss(self, input_data):
        """Scan for XSS patterns"""
        input_lower = input_data.lower()
        decoded_input = unquote(input_data)
        
        findings = []
        for pattern in self.xss_patterns:
            if re.search(pattern, input_lower, re.IGNORECASE) or \
               re.search(pattern, decoded_input.lower(), re.IGNORECASE):
                findings.append({
                    'type': 'Cross-Site Scripting (XSS)',
                    'pattern': pattern,
                    'severity': 'High',
                    'owasp': 'A07:2021-XSS'
                })
        
        return findings
    
    def scan_path_traversal(self, input_data):
        """Scan for path traversal patterns"""
        decoded_input = unquote(input_data)
        
        findings = []
        for pattern in self.path_traversal_patterns:
            if re.search(pattern, decoded_input, re.IGNORECASE):
                findings.append({
                    'type': 'Path Traversal',
                    'pattern': pattern,
                    'severity': 'Medium',
                    'owasp': 'A01:2021-Broken Access Control'
                })
        
        return findings
    
    def scan_command_injection(self, input_data):
        """Scan for command injection patterns"""
        input_lower = input_data.lower()
        decoded_input = unquote(input_data)
        
        findings = []
        for pattern in self.command_injection_patterns:
            if re.search(pattern, input_lower) or \
               re.search(pattern, decoded_input.lower()):
                findings.append({
                    'type': 'Command Injection',
                    'pattern': pattern,
                    'severity': 'Critical',
                    'owasp': 'A03:2021-Injection'
                })
        
        return findings
    
    def scan_malicious_file_upload(self, filename, content_type=''):
        """Scan for malicious file upload attempts"""
        findings = []
        
        # Dangerous extensions
        dangerous_extensions = [
            '.php', '.jsp', '.asp', '.aspx', '.exe', '.sh', '.bat',
            '.cmd', '.ps1', '.vbs', '.jar'
        ]
        
        # Check double extensions (e.g., file.jpg.php)
        if any(ext in filename.lower() for ext in dangerous_extensions):
            findings.append({
                'type': 'Malicious File Upload',
                'pattern': 'Dangerous file extension',
                'severity': 'High',
                'owasp': 'A04:2021-Insecure Design',
                'detail': f'Filename: {filename}'
            })
        
        # Check for null byte injection
        if '\x00' in filename or '%00' in filename:
            findings.append({
                'type': 'Null Byte Injection',
                'pattern': 'Null byte in filename',
                'severity': 'High',
                'owasp': 'A03:2021-Injection',
                'detail': 'Null byte detected in filename'
            })
        
        return findings
    
    def scan_headers(self, headers):
        """Scan HTTP headers for anomalies"""
        findings = []
        
        user_agent = headers.get('User-Agent', '').lower()
        
        # Check for suspicious user agents
        suspicious_agents = ['sqlmap', 'nikto', 'nmap', 'masscan', 'nessus']
        if any(agent in user_agent for agent in suspicious_agents):
            findings.append({
                'type': 'Suspicious User Agent',
                'pattern': 'Known attack tool',
                'severity': 'Medium',
                'owasp': 'A05:2021-Security Misconfiguration',
                'detail': f'User-Agent: {user_agent}'
            })
        
        # Check for missing security headers in response (if applicable)
        # This would be used when scanning outgoing responses
        
        return findings
    
    def comprehensive_scan(self, input_data, filename=None, headers=None):
        """
        Perform comprehensive security scan
        
        Args:
            input_data: String to scan
            filename: Optional filename for file upload checks
            headers: Optional dict of HTTP headers
        
        Returns:
            dict: Scan results with risk assessment
        """
        all_findings = []
        
        # Run all scans
        all_findings.extend(self.scan_sql_injection(input_data))
        all_findings.extend(self.scan_xss(input_data))
        all_findings.extend(self.scan_path_traversal(input_data))
        all_findings.extend(self.scan_command_injection(input_data))
        
        if filename:
            all_findings.extend(self.scan_malicious_file_upload(filename))
        
        if headers:
            all_findings.extend(self.scan_headers(headers))
        
        # Calculate risk score
        severity_scores = {
            'Critical': 40,
            'High': 25,
            'Medium': 15,
            'Low': 5
        }
        
        risk_score = sum(severity_scores.get(f['severity'], 0) for f in all_findings)
        risk_score = min(risk_score, 100)
        
        # Determine risk level
        if risk_score == 0:
            risk_level = "Safe"
        elif risk_score < 50:
            risk_level = "Suspicious"
        else:
            risk_level = "Malicious"
        
        # Generate indicators
        indicators = [f"{f['type']} ({f['severity']})" for f in all_findings]
        
        # Get unique OWASP categories
        owasp_categories = list(set(f['owasp'] for f in all_findings))
        
        return {
            'risk_level': risk_level,
            'risk_score': risk_score,
            'total_findings': len(all_findings),
            'findings': all_findings,
            'indicators': indicators,
            'owasp_categories': owasp_categories,
            'explanation': self._generate_explanation(risk_level, all_findings, risk_score)
        }
    
    def _generate_explanation(self, risk_level, findings, score):
        """Generate human-readable explanation"""
        if risk_level == "Safe":
            return "No security vulnerabilities detected in the input."
        
        explanation = f"Input classified as {risk_level} (risk score: {score}/100). "
        
        if findings:
            vuln_types = list(set(f['type'] for f in findings))
            explanation += f"Detected {len(findings)} potential vulnerability/ies: " + \
                          ", ".join(vuln_types) + ". "
        
        if risk_level == "Malicious":
            explanation += "This input contains clear attack patterns and should be blocked immediately."
        elif risk_level == "Suspicious":
            explanation += "This input contains suspicious patterns that require validation."
        
        return explanation


if __name__ == "__main__":
    # Example usage
    scanner = ApplicationScanner()
    
    test_cases = [
        {
            'name': 'Normal Input',
            'data': 'John Doe',
            'filename': None
        },
        {
            'name': 'SQL Injection',
            'data': "admin' OR '1'='1",
            'filename': None
        },
        {
            'name': 'XSS Attack',
            'data': '<script>alert("XSS")</script>',
            'filename': None
        },
        {
            'name': 'Path Traversal',
            'data': '../../etc/passwd',
            'filename': None
        },
        {
            'name': 'Malicious File',
            'data': 'file content',
            'filename': 'innocent.jpg.php'
        },
        {
            'name': 'Command Injection',
            'data': 'test; rm -rf /',
            'filename': None
        }
    ]
    
    print("Application Security Scan Results:\n" + "="*80)
    
    for test in test_cases:
        result = scanner.comprehensive_scan(
            test['data'],
            filename=test['filename']
        )
        
        print(f"\nTest Case: {test['name']}")
        print(f"Input: {test['data']}")
        if test['filename']:
            print(f"Filename: {test['filename']}")
        print(f"Risk Level: {result['risk_level']}")
        print(f"Risk Score: {result['risk_score']}/100")
        print(f"Total Findings: {result['total_findings']}")
        if result['indicators']:
            print(f"Indicators: {', '.join(result['indicators'])}")
        print(f"Explanation: {result['explanation']}")
        print("-" * 80)
