"""
Risk Scoring Engine
Aggregates scores from different detection modules and provides unified risk assessment
"""

class RiskScoringEngine:
    """
    Unified risk scoring engine that combines multiple detection modules
    """
    
    def __init__(self, weights=None):
        """
        Args:
            weights: Dict of module weights (default: equal weights)
        """
        self.default_weights = {
            'phishing': 0.30,
            'url': 0.25,
            'api': 0.25,
            'application': 0.20
        }
        
        self.weights = weights if weights else self.default_weights
        
        # Ensure weights sum to 1.0
        weight_sum = sum(self.weights.values())
        if weight_sum != 1.0:
            self.weights = {k: v/weight_sum for k, v in self.weights.items()}
    
    def calculate_unified_score(self, module_results):
        """
        Calculate unified risk score from multiple module results
        
        Args:
            module_results: Dict with keys matching weight keys, values are dicts with 'risk_score'
            
        Returns:
            dict: Unified risk assessment
        """
        # Calculate weighted score
        total_score = 0
        used_weights = 0
        
        for module, result in module_results.items():
            if module in self.weights and result:
                score = result.get('risk_score', 0)
                weight = self.weights[module]
                total_score += score * weight
                used_weights += weight
        
        # Normalize if not all modules were used
        if used_weights > 0 and used_weights < 1.0:
            total_score = total_score / used_weights
        
        # Determine unified risk level
        if total_score < 30:
            risk_level = "Safe"
            confidence = "High"
        elif total_score < 60:
            risk_level = "Suspicious"
            confidence = "Medium"
        else:
            risk_level = "Malicious"
            confidence = "High"
        
        # Aggregate indicators from all modules
        all_indicators = []
        for module, result in module_results.items():
            if result and 'indicators' in result:
                all_indicators.extend(result['indicators'])
        
        # Generate unified explanation
        explanation = self._generate_unified_explanation(
            risk_level, 
            total_score, 
            module_results, 
            all_indicators
        )
        
        return {
            'unified_risk_level': risk_level,
            'unified_risk_score': round(total_score, 2),
            'confidence': confidence,
            'module_scores': {
                module: result.get('risk_score', 0) 
                for module, result in module_results.items() 
                if result
            },
            'all_indicators': all_indicators,
            'explanation': explanation,
            'weights_used': {k: v for k, v in self.weights.items() if k in module_results}
        }
    
    def _generate_unified_explanation(self, risk_level, score, module_results, indicators):
        """Generate comprehensive explanation combining all modules"""
        
        if risk_level == "Safe":
            explanation = f"Overall assessment: Safe (score: {score:.1f}/100). "
            explanation += "No significant threats detected across analyzed vectors."
            return explanation
        
        explanation = f"Overall assessment: {risk_level} (score: {score:.1f}/100). "
        
        # Identify highest risk modules
        high_risk_modules = []
        for module, result in module_results.items():
            if result and result.get('risk_score', 0) >= 60:
                high_risk_modules.append(module.capitalize())
        
        if high_risk_modules:
            explanation += f"Primary concerns from: {', '.join(high_risk_modules)}. "
        
        # Add key indicators
        if indicators:
            unique_indicators = list(set(indicators))[:5]  # Top 5 unique indicators
            explanation += f"Key issues: {'; '.join(unique_indicators)}. "
        
        # Add recommendation
        if risk_level == "Malicious":
            explanation += "Recommendation: Block and investigate immediately."
        elif risk_level == "Suspicious":
            explanation += "Recommendation: Monitor closely and verify legitimacy."
        
        return explanation
    
    def compare_risks(self, risk_assessments):
        """
        Compare multiple risk assessments and rank them
        
        Args:
            risk_assessments: List of risk assessment dicts
            
        Returns:
            List of assessments sorted by risk score (highest first)
        """
        sorted_risks = sorted(
            risk_assessments,
            key=lambda x: x.get('unified_risk_score', 0),
            reverse=True
        )
        
        return sorted_risks
    
    def get_risk_distribution(self, risk_assessments):
        """
        Get distribution of risk levels across multiple assessments
        
        Returns:
            dict: Count of each risk level
        """
        distribution = {
            'Safe': 0,
            'Suspicious': 0,
            'Malicious': 0
        }
        
        for assessment in risk_assessments:
            level = assessment.get('unified_risk_level', 'Unknown')
            if level in distribution:
                distribution[level] += 1
        
        return distribution


if __name__ == "__main__":
    # Example usage
    engine = RiskScoringEngine()
    
    # Simulate results from different modules
    module_results = {
        'phishing': {
            'risk_score': 75,
            'risk_level': 'Malicious',
            'indicators': ['Urgency keywords detected', 'Shortened URL']
        },
        'url': {
            'risk_score': 60,
            'risk_level': 'Suspicious',
            'indicators': ['No HTTPS', 'Suspicious TLD']
        },
        'api': {
            'risk_score': 20,
            'risk_level': 'Safe',
            'indicators': []
        },
        'application': {
            'risk_score': 85,
            'risk_level': 'Malicious',
            'indicators': ['SQL Injection pattern', 'XSS attempt']
        }
    }
    
    print("Unified Risk Scoring Example:\n" + "="*80)
    
    # Calculate unified score
    unified = engine.calculate_unified_score(module_results)
    
    print(f"Unified Risk Level: {unified['unified_risk_level']}")
    print(f"Unified Risk Score: {unified['unified_risk_score']}/100")
    print(f"Confidence: {unified['confidence']}")
    print(f"\nModule Scores:")
    for module, score in unified['module_scores'].items():
        print(f"  {module.capitalize()}: {score}/100")
    
    print(f"\nAll Indicators:")
    for indicator in unified['all_indicators']:
        print(f"  - {indicator}")
    
    print(f"\nExplanation:")
    print(f"{unified['explanation']}")
    
    print("\n" + "="*80)
    
    # Example: Compare multiple assessments
    assessments = [
        {'unified_risk_score': 75, 'unified_risk_level': 'Malicious', 'source': 'Email 1'},
        {'unified_risk_score': 45, 'unified_risk_level': 'Suspicious', 'source': 'Email 2'},
        {'unified_risk_score': 90, 'unified_risk_level': 'Malicious', 'source': 'Email 3'},
        {'unified_risk_score': 15, 'unified_risk_level': 'Safe', 'source': 'Email 4'}
    ]
    
    print("\nRanked Threats:")
    ranked = engine.compare_risks(assessments)
    for i, assessment in enumerate(ranked, 1):
        print(f"{i}. {assessment['source']}: {assessment['unified_risk_score']}/100 ({assessment['unified_risk_level']})")
    
    print("\nRisk Distribution:")
    distribution = engine.get_risk_distribution(assessments)
    for level, count in distribution.items():
        print(f"  {level}: {count}")
