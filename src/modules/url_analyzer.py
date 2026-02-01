"""
URL & Domain Analysis Module
Analyzes URLs and domains for malicious indicators
"""

import re
import requests
from urllib.parse import urlparse
import tldextract
from datetime import datetime

class URLAnalyzer:
    """
    Analyzes URLs and domains for security threats
    """
    
    def __init__(self):
        # Suspicious TLDs often used in phishing
        self.suspicious_tlds = [
            '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.work',
            '.click', '.link', '.online', '.site', '.website'
        ]
        
        # Legitimate domains (for typosquatting detection)
        self.legitimate_domains = [
            'google', 'facebook', 'amazon', 'microsoft', 'apple',
            'paypal', 'netflix', 'instagram', 'twitter', 'linkedin'
        ]
        
        # URL shortener domains
        self.url_shorteners = [
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
            'is.gd', 'buff.ly', 'adf.ly'
        ]
    
    def extract_url_features(self, url):
        """
        Extract security-relevant features from URL
        """
        parsed = urlparse(url)
        extracted = tldextract.extract(url)
        
        features = {
            'has_https': parsed.scheme == 'https',
            'domain': extracted.domain,
            'subdomain': extracted.subdomain,
            'tld': extracted.suffix,
            'url_length': len(url),
            'has_ip': self._has_ip_address(url),
            'suspicious_tld': extracted.suffix in self.suspicious_tlds,
            'is_shortened': extracted.domain in [u.split('.')[0] for u in self.url_shorteners],
            'has_suspicious_chars': self._has_suspicious_characters(url),
            'subdomain_count': len(extracted.subdomain.split('.')) if extracted.subdomain else 0,
            'path_depth': len([p for p in parsed.path.split('/') if p]),
            'has_port': parsed.port is not None
        }
        
        return features
    
    def _has_ip_address(self, url):
        """Check if URL contains IP address instead of domain"""
        ip_pattern = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
        return bool(re.search(ip_pattern, url))
    
    def _has_suspicious_characters(self, url):
        """Check for suspicious characters often used in phishing"""
        suspicious_patterns = [
            r'@',  # @ symbol in URL
            r'--',  # Double dash
            r'\.\.',  # Double dots
        ]
        return any(re.search(pattern, url) for pattern in suspicious_patterns)
    
    def check_typosquatting(self, domain):
        """
        Check if domain is attempting to impersonate a legitimate domain
        """
        domain_lower = domain.lower()
        
        for legit in self.legitimate_domains:
            # Check for common typosquatting techniques
            if legit in domain_lower and legit != domain_lower:
                # Character substitution (e.g., paypa1, g00gle)
                if self._is_similar(legit, domain_lower):
                    return True, legit
                
                # Addition of characters (e.g., paypal-secure)
                if domain_lower.startswith(legit) or domain_lower.endswith(legit):
                    return True, legit
        
        return False, None
    
    def _is_similar(self, str1, str2):
        """Check if strings are similar (potential typosquatting)"""
        # Simple similarity check
        common_substitutions = {
            'o': '0', 'i': '1', 'l': '1', 'a': '@', 's': '$'
        }
        
        str1_modified = str1
        for char, sub in common_substitutions.items():
            str1_modified = str1_modified.replace(char, sub)
        
        return str1_modified in str2 or str2 in str1_modified
    
    def calculate_risk_score(self, features, typosquatting_result):
        """
        Calculate overall risk score for URL
        """
        score = 0
        
        # Negative indicators (reduce security)
        if not features['has_https']:
            score += 20
        if features['has_ip']:
            score += 25
        if features['suspicious_tld']:
            score += 15
        if features['is_shortened']:
            score += 20
        if features['has_suspicious_chars']:
            score += 15
        if features['subdomain_count'] > 2:
            score += 10
        if features['url_length'] > 75:
            score += 10
        if features['has_port']:
            score += 5
        if typosquatting_result[0]:
            score += 30
        
        return min(score, 100)
    
    def check_url(self, url):
        """
        Comprehensive URL security analysis
        
        Returns:
            dict: Analysis results with risk assessment
        """
        try:
            # Extract features
            features = self.extract_url_features(url)
            typosquatting = self.check_typosquatting(features['domain'])
            
            # Calculate risk
            risk_score = self.calculate_risk_score(features, typosquatting)
            
            # Determine risk level
            if risk_score < 30:
                risk_level = "Safe"
            elif risk_score < 60:
                risk_level = "Suspicious"
            else:
                risk_level = "Malicious"
            
            # Generate indicators
            indicators = []
            if not features['has_https']:
                indicators.append("No HTTPS encryption")
            if features['has_ip']:
                indicators.append("URL contains IP address")
            if features['suspicious_tld']:
                indicators.append(f"Suspicious TLD: {features['tld']}")
            if features['is_shortened']:
                indicators.append("URL shortener detected")
            if typosquatting[0]:
                indicators.append(f"Possible typosquatting of {typosquatting[1]}")
            if features['has_suspicious_chars']:
                indicators.append("Contains suspicious characters")
            
            return {
                'url': url,
                'risk_level': risk_level,
                'risk_score': risk_score,
                'features': features,
                'indicators': indicators,
                'explanation': self._generate_explanation(risk_level, indicators, risk_score)
            }
            
        except Exception as e:
            return {
                'url': url,
                'risk_level': "Error",
                'risk_score': 0,
                'error': str(e),
                'explanation': f"Error analyzing URL: {str(e)}"
            }
    
    def _generate_explanation(self, risk_level, indicators, score):
        """Generate human-readable explanation"""
        if risk_level == "Safe":
            return "This URL appears to be legitimate with standard security features."
        
        explanation = f"This URL is classified as {risk_level} (risk score: {score}/100). "
        
        if indicators:
            explanation += "Concerns identified: " + "; ".join(indicators) + ". "
        
        if risk_level == "Malicious":
            explanation += "Avoid visiting this URL and do not enter any personal information."
        elif risk_level == "Suspicious":
            explanation += "Exercise caution and verify the source before visiting."
        
        return explanation
    
    def batch_analyze(self, urls):
        """Analyze multiple URLs"""
        results = []
        for url in urls:
            results.append(self.check_url(url))
        return results


if __name__ == "__main__":
    # Example usage
    analyzer = URLAnalyzer()
    
    test_urls = [
        "https://www.google.com",
        "http://192.168.1.1/login",
        "http://paypa1-secure.tk/verify",
        "https://bit.ly/xyz123",
        "https://www.amazon.com/products",
        "http://free-iphone.click/claim"
    ]
    
    print("URL Analysis Results:\n" + "="*80)
    for url in test_urls:
        result = analyzer.check_url(url)
        print(f"\nURL: {url}")
        print(f"Risk Level: {result['risk_level']}")
        print(f"Risk Score: {result['risk_score']}/100")
        print(f"Explanation: {result['explanation']}")
        if result['indicators']:
            print(f"Indicators: {', '.join(result['indicators'])}")
        print("-" * 80)
