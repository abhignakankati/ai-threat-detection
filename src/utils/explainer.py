"""
AI Explainability Module
Generates human-readable explanations for security assessments
"""

class ThreatExplainer:
    """
    Generates clear, educational explanations for detected threats
    """
    
    def __init__(self):
        # Educational context for different threat types
        self.threat_contexts = {
            'phishing': {
                'description': 'Phishing is a social engineering attack where attackers impersonate legitimate entities to steal sensitive information.',
                'common_tactics': [
                    'Creating urgency to pressure quick action',
                    'Impersonating trusted brands or contacts',
                    'Using threatening language about account suspension',
                    'Hiding malicious links with URL shorteners'
                ],
                'prevention': 'Always verify sender identity, check URLs carefully, and never provide sensitive information through unsolicited messages.'
            },
            'url': {
                'description': 'Malicious URLs can lead to phishing sites, malware downloads, or fake login pages designed to steal credentials.',
                'common_tactics': [
                    'Typosquatting (mimicking legitimate domains)',
                    'Using suspicious or newly registered domains',
                    'Hiding destination with URL shorteners',
                    'Using HTTP instead of HTTPS'
                ],
                'prevention': 'Hover over links before clicking, verify domain legitimacy, and ensure HTTPS is present for sensitive sites.'
            },
            'api': {
                'description': 'API abuse occurs when attackers exploit API endpoints through excessive requests, unauthorized access, or data manipulation.',
                'common_tactics': [
                    'Brute force attacks through rapid requests',
                    'Accessing unauthorized endpoints',
                    'Token theft and replay attacks',
                    'Scraping data through automated tools'
                ],
                'prevention': 'Implement rate limiting, use strong authentication, monitor access patterns, and validate all API inputs.'
            },
            'application': {
                'description': 'Application-level attacks target vulnerabilities in web applications to gain unauthorized access or execute malicious code.',
                'common_tactics': [
                    'SQL Injection to manipulate databases',
                    'Cross-Site Scripting (XSS) to inject malicious scripts',
                    'Path Traversal to access unauthorized files',
                    'Command Injection to execute system commands'
                ],
                'prevention': 'Sanitize all user inputs, use parameterized queries, implement input validation, and follow secure coding practices.'
            }
        }
        
        # Risk level descriptions
        self.risk_descriptions = {
            'Safe': {
                'icon': '✅',
                'message': 'No significant threats detected',
                'action': 'Continue normally'
            },
            'Suspicious': {
                'icon': '⚠️',
                'message': 'Potentially concerning patterns detected',
                'action': 'Verify and proceed with caution'
            },
            'Malicious': {
                'icon': '🚨',
                'message': 'Clear threat indicators present',
                'action': 'Block and investigate'
            }
        }
    
    def explain_assessment(self, assessment_result, threat_type):
        """
        Generate comprehensive explanation for a security assessment
        
        Args:
            assessment_result: Dict containing risk_level, risk_score, indicators, etc.
            threat_type: Type of threat ('phishing', 'url', 'api', 'application')
        
        Returns:
            dict: Detailed explanation with educational content
        """
        risk_level = assessment_result.get('risk_level', 'Unknown')
        risk_score = assessment_result.get('risk_score', 0)
        indicators = assessment_result.get('indicators', [])
        
        # Get risk description
        risk_info = self.risk_descriptions.get(risk_level, {})
        
        # Build explanation
        explanation = {
            'summary': f"{risk_info.get('icon', '')} {risk_info.get('message', '')}",
            'risk_level': risk_level,
            'risk_score': risk_score,
            'confidence': self._calculate_confidence(risk_score),
            'threat_type': threat_type,
            'what_happened': self._explain_what_happened(indicators, threat_type),
            'why_flagged': self._explain_why_flagged(indicators, risk_level),
            'potential_impact': self._explain_impact(threat_type, risk_level),
            'recommended_action': risk_info.get('action', 'Review carefully'),
            'detailed_actions': self._get_detailed_actions(threat_type, risk_level),
            'learn_more': self.threat_contexts.get(threat_type, {})
        }
        
        return explanation
    
    def _calculate_confidence(self, risk_score):
        """Calculate confidence level based on risk score"""
        if risk_score < 20 or risk_score > 80:
            return "High"
        elif risk_score < 40 or risk_score > 60:
            return "Medium"
        else:
            return "Low"
    
    def _explain_what_happened(self, indicators, threat_type):
        """Explain what was detected"""
        if not indicators:
            return "The analyzed content passed all security checks without raising concerns."
        
        explanation = f"The analysis detected {len(indicators)} concerning pattern(s) "
        explanation += f"commonly associated with {threat_type} threats:"
        
        return explanation
    
    def _explain_why_flagged(self, indicators, risk_level):
        """Explain why content was flagged"""
        if risk_level == "Safe":
            return "No suspicious patterns were identified that would indicate malicious intent."
        
        if not indicators:
            return "General risk assessment flagged potential concerns."
        
        explanation = "The following specific indicators raised concerns:\n"
        for i, indicator in enumerate(indicators[:5], 1):  # Top 5 indicators
            explanation += f"{i}. {indicator}\n"
        
        return explanation
    
    def _explain_impact(self, threat_type, risk_level):
        """Explain potential impact if threat is real"""
        impacts = {
            'phishing': {
                'Malicious': 'Could result in credential theft, financial fraud, or identity theft.',
                'Suspicious': 'May lead to compromised accounts or data exposure if legitimate.',
                'Safe': 'Minimal risk of security compromise.'
            },
            'url': {
                'Malicious': 'Could download malware, steal credentials, or compromise your device.',
                'Suspicious': 'May redirect to unwanted sites or attempt data collection.',
                'Safe': 'URL appears legitimate and safe to visit.'
            },
            'api': {
                'Malicious': 'Could indicate ongoing attack, data breach, or service disruption.',
                'Suspicious': 'May result in degraded service or unauthorized data access.',
                'Safe': 'Normal API usage with no security concerns.'
            },
            'application': {
                'Malicious': 'Could lead to database compromise, code execution, or data breach.',
                'Suspicious': 'May indicate vulnerability probing or attempted exploitation.',
                'Safe': 'Input appears safe with no injection patterns.'
            }
        }
        
        return impacts.get(threat_type, {}).get(risk_level, 'Unknown impact level.')
    
    def _get_detailed_actions(self, threat_type, risk_level):
        """Get specific recommended actions"""
        actions = {
            'phishing': {
                'Malicious': [
                    'Do not click any links in the message',
                    'Do not reply or provide any information',
                    'Report as phishing to your email provider',
                    'Delete the message immediately',
                    'Change passwords if you already clicked links'
                ],
                'Suspicious': [
                    'Verify sender through independent channels',
                    'Check the actual URL before clicking (hover over links)',
                    'Contact the organization directly using official channels',
                    'Be cautious of any urgency or threats'
                ],
                'Safe': [
                    'Message appears legitimate',
                    'Still verify sender if requesting sensitive actions'
                ]
            },
            'url': {
                'Malicious': [
                    'Do not visit this URL',
                    'Do not enter any personal information',
                    'Clear browser cache if already visited',
                    'Run antivirus scan if files were downloaded',
                    'Report the URL to security authorities'
                ],
                'Suspicious': [
                    'Verify URL legitimacy before visiting',
                    'Check for HTTPS and valid certificate',
                    'Use URL scanning services for verification',
                    'Access the site directly instead of clicking links'
                ],
                'Safe': [
                    'URL appears legitimate',
                    'Ensure HTTPS for any sensitive transactions'
                ]
            },
            'api': {
                'Malicious': [
                    'Block the source IP immediately',
                    'Revoke associated API tokens',
                    'Review access logs for data breach',
                    'Implement additional rate limiting',
                    'Investigate for further compromise'
                ],
                'Suspicious': [
                    'Monitor this source closely',
                    'Verify API client legitimacy',
                    'Check for unusual access patterns',
                    'Consider implementing CAPTCHA'
                ],
                'Safe': [
                    'Continue normal operations',
                    'Maintain regular monitoring'
                ]
            },
            'application': {
                'Malicious': [
                    'Block this input immediately',
                    'Log the attempt for investigation',
                    'Review similar recent inputs',
                    'Update input validation rules',
                    'Consider implementing WAF rules'
                ],
                'Suspicious': [
                    'Validate and sanitize the input',
                    'Monitor for repeated attempts',
                    'Implement stricter input validation',
                    'Log for security review'
                ],
                'Safe': [
                    'Input appears safe to process',
                    'Maintain standard security practices'
                ]
            }
        }
        
        return actions.get(threat_type, {}).get(risk_level, ['Review and assess manually'])
    
    def generate_report_summary(self, multiple_assessments):
        """
        Generate summary report for multiple assessments
        
        Args:
            multiple_assessments: List of assessment results
        
        Returns:
            dict: Summary report
        """
        total = len(multiple_assessments)
        malicious = sum(1 for a in multiple_assessments if a.get('risk_level') == 'Malicious')
        suspicious = sum(1 for a in multiple_assessments if a.get('risk_level') == 'Suspicious')
        safe = sum(1 for a in multiple_assessments if a.get('risk_level') == 'Safe')
        
        avg_score = sum(a.get('risk_score', 0) for a in multiple_assessments) / total if total > 0 else 0
        
        return {
            'total_analyzed': total,
            'distribution': {
                'malicious': malicious,
                'suspicious': suspicious,
                'safe': safe
            },
            'percentages': {
                'malicious': round(malicious / total * 100, 1) if total > 0 else 0,
                'suspicious': round(suspicious / total * 100, 1) if total > 0 else 0,
                'safe': round(safe / total * 100, 1) if total > 0 else 0
            },
            'average_risk_score': round(avg_score, 2),
            'overall_status': self._determine_overall_status(malicious, suspicious, total)
        }
    
    def _determine_overall_status(self, malicious, suspicious, total):
        """Determine overall security status"""
        if total == 0:
            return "No data"
        
        threat_ratio = (malicious + suspicious) / total
        
        if threat_ratio > 0.5:
            return "High Risk - Immediate attention required"
        elif threat_ratio > 0.2:
            return "Moderate Risk - Review and monitor"
        else:
            return "Low Risk - Continue monitoring"


if __name__ == "__main__":
    # Example usage
    explainer = ThreatExplainer()
    
    # Example assessment result
    assessment = {
        'risk_level': 'Malicious',
        'risk_score': 85,
        'indicators': [
            'Contains urgency keywords',
            'Shortened URL detected',
            'Impersonating known brand',
            'Requesting immediate action'
        ]
    }
    
    print("Threat Explanation Example:\n" + "="*80)
    
    explanation = explainer.explain_assessment(assessment, 'phishing')
    
    print(f"Summary: {explanation['summary']}")
    print(f"Risk Level: {explanation['risk_level']}")
    print(f"Risk Score: {explanation['risk_score']}/100")
    print(f"Confidence: {explanation['confidence']}")
    print(f"\nWhat Happened:\n{explanation['what_happened']}")
    print(f"\nWhy Flagged:\n{explanation['why_flagged']}")
    print(f"\nPotential Impact:\n{explanation['potential_impact']}")
    print(f"\nRecommended Actions:")
    for action in explanation['detailed_actions']:
        print(f"  • {action}")
    
    print("\n" + "="*80)
    print("\nLearn More About Phishing:")
    learn_more = explanation['learn_more']
    print(f"Description: {learn_more['description']}")
    print(f"Prevention: {learn_more['prevention']}")
