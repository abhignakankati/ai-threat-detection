"""
Main Unified Threat Detection System
Integrates all detection modules and provides unified threat assessment
"""

import sys
import os

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from modules.phishing_detector import PhishingDetector
from modules.url_analyzer import URLAnalyzer
from modules.api_monitor import APIMonitor
from modules.app_scanner import ApplicationScanner
from utils.risk_scoring import RiskScoringEngine
from utils.explainer import ThreatExplainer


class UnifiedThreatDetector:
    """
    Main class that coordinates all detection modules
    """
    
    def __init__(self):
        print("Initializing Unified Threat Detection System...")
        
        # Initialize all modules
        self.phishing_detector = PhishingDetector()
        self.url_analyzer = URLAnalyzer()
        self.api_monitor = APIMonitor()
        self.app_scanner = ApplicationScanner()
        
        # Initialize utilities
        self.risk_engine = RiskScoringEngine()
        self.explainer = ThreatExplainer()
        
        print("✓ All modules initialized successfully")
    
    def analyze_message(self, text, url=None):
        """
        Analyze a text message (email, SMS, etc.) for threats
        
        Args:
            text: Message content
            url: Optional URL found in message
        
        Returns:
            dict: Comprehensive threat assessment
        """
        results = {}
        
        # Run phishing detection
        print("Running phishing detection...")
        results['phishing'] = self.phishing_detector.analyze(text)
        
        # Run URL analysis if URL provided
        if url:
            print("Running URL analysis...")
            results['url'] = self.url_analyzer.check_url(url)
        
        # Calculate unified risk
        unified = self.risk_engine.calculate_unified_score(results)
        
        # Generate explanation
        primary_threat = 'phishing' if not url else 'url'
        explanation = self.explainer.explain_assessment(
            unified, 
            primary_threat
        )
        
        return {
            'module_results': results,
            'unified_assessment': unified,
            'explanation': explanation
        }
    
    def analyze_url(self, url):
        """
        Analyze a URL for threats
        
        Returns:
            dict: URL threat assessment
        """
        print(f"Analyzing URL: {url}")
        
        results = {'url': self.url_analyzer.check_url(url)}
        unified = self.risk_engine.calculate_unified_score(results)
        explanation = self.explainer.explain_assessment(unified, 'url')
        
        return {
            'module_results': results,
            'unified_assessment': unified,
            'explanation': explanation
        }
    
    def analyze_api_request(self, request_data):
        """
        Analyze an API request for abuse
        
        Args:
            request_data: Dict containing request details
        
        Returns:
            dict: API threat assessment
        """
        print(f"Analyzing API request from {request_data.get('ip', 'unknown')}")
        
        results = {'api': self.api_monitor.analyze_request(request_data)}
        unified = self.risk_engine.calculate_unified_score(results)
        explanation = self.explainer.explain_assessment(unified, 'api')
        
        return {
            'module_results': results,
            'unified_assessment': unified,
            'explanation': explanation
        }
    
    def analyze_application_input(self, input_data, filename=None, headers=None):
        """
        Analyze application input for vulnerabilities
        
        Returns:
            dict: Application threat assessment
        """
        print("Analyzing application input...")
        
        results = {
            'application': self.app_scanner.comprehensive_scan(
                input_data, 
                filename, 
                headers
            )
        }
        unified = self.risk_engine.calculate_unified_score(results)
        explanation = self.explainer.explain_assessment(unified, 'application')
        
        return {
            'module_results': results,
            'unified_assessment': unified,
            'explanation': explanation
        }
    
    def comprehensive_analysis(self, data):
        """
        Run all applicable analyses on provided data
        
        Args:
            data: Dict with keys: text, url, api_request, app_input
        
        Returns:
            dict: Complete threat analysis
        """
        all_results = {}
        
        if 'text' in data:
            phishing_result = self.phishing_detector.analyze(data['text'])
            all_results['phishing'] = phishing_result
        
        if 'url' in data:
            url_result = self.url_analyzer.check_url(data['url'])
            all_results['url'] = url_result
        
        if 'api_request' in data:
            api_result = self.api_monitor.analyze_request(data['api_request'])
            all_results['api'] = api_result
        
        if 'app_input' in data:
            app_result = self.app_scanner.comprehensive_scan(
                data['app_input'],
                data.get('filename'),
                data.get('headers')
            )
            all_results['application'] = app_result
        
        # Calculate unified risk
        unified = self.risk_engine.calculate_unified_score(all_results)
        
        return {
            'module_results': all_results,
            'unified_assessment': unified,
            'timestamp': str(os.path.getctime(__file__))
        }


def demo():
    """Run demonstration of the system"""
    print("\n" + "="*80)
    print("AI-POWERED UNIFIED THREAT DETECTION SYSTEM - DEMO")
    print("="*80 + "\n")
    
    detector = UnifiedThreatDetector()
    
    # Test Case 1: Phishing Message
    print("\n" + "-"*80)
    print("TEST 1: Phishing Message Detection")
    print("-"*80)
    
    phishing_msg = """
    URGENT: Your PayPal account has been suspended!
    Click here immediately to verify your identity: http://bit.ly/paypal-verify123
    You have 24 hours before permanent closure.
    """
    
    result = detector.analyze_message(phishing_msg, "http://bit.ly/paypal-verify123")
    
    print(f"\nMessage: {phishing_msg[:100]}...")
    print(f"\nUnified Risk Level: {result['unified_assessment']['unified_risk_level']}")
    print(f"Unified Risk Score: {result['unified_assessment']['unified_risk_score']}/100")
    print(f"\nExplanation Summary:")
    print(result['explanation']['summary'])
    print(f"\nPotential Impact:")
    print(result['explanation']['potential_impact'])
    
    # Test Case 2: URL Analysis
    print("\n" + "-"*80)
    print("TEST 2: Malicious URL Detection")
    print("-"*80)
    
    malicious_url = "http://g00gle-login.tk/verify"
    result = detector.analyze_url(malicious_url)
    
    print(f"\nURL: {malicious_url}")
    print(f"Risk Level: {result['unified_assessment']['unified_risk_level']}")
    print(f"Risk Score: {result['unified_assessment']['unified_risk_score']}/100")
    if result['module_results']['url']['indicators']:
        print(f"Indicators: {', '.join(result['module_results']['url']['indicators'])}")
    
    # Test Case 3: Application Input
    print("\n" + "-"*80)
    print("TEST 3: Application Vulnerability Detection")
    print("-"*80)
    
    sql_injection = "admin' OR '1'='1"
    result = detector.analyze_application_input(sql_injection)
    
    print(f"\nInput: {sql_injection}")
    print(f"Risk Level: {result['unified_assessment']['unified_risk_level']}")
    print(f"Risk Score: {result['unified_assessment']['unified_risk_score']}/100")
    print(f"Findings: {result['module_results']['application']['total_findings']}")
    
    # Test Case 4: Comprehensive Analysis
    print("\n" + "-"*80)
    print("TEST 4: Comprehensive Multi-Vector Analysis")
    print("-"*80)
    
    complex_data = {
        'text': 'URGENT: Verify your account now!',
        'url': 'http://suspicious-bank.xyz',
        'app_input': '<script>alert("XSS")</script>'
    }
    
    result = detector.comprehensive_analysis(complex_data)
    
    print(f"\nAnalyzed Vectors: {', '.join(result['module_results'].keys())}")
    print(f"Unified Risk Level: {result['unified_assessment']['unified_risk_level']}")
    print(f"Unified Risk Score: {result['unified_assessment']['unified_risk_score']}/100")
    print(f"\nModule Scores:")
    for module, score in result['unified_assessment']['module_scores'].items():
        print(f"  {module.capitalize()}: {score}/100")
    
    print("\n" + "="*80)
    print("DEMO COMPLETE")
    print("="*80 + "\n")


if __name__ == "__main__":
    # Run demo
    demo()
    
    print("\n💡 Tip: Use this system via:")
    print("  1. Web Dashboard: streamlit run app/dashboard.py")
    print("  2. REST API: uvicorn app.api:app --reload")
    print("  3. Python Import: from src.main import UnifiedThreatDetector\n")
