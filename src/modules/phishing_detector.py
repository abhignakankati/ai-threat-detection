"""
Phishing Detection Module
Detects phishing patterns in emails, SMS, and messages using NLP techniques
"""

import re
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
import pickle
import os

class PhishingDetector:
    """
    Detects phishing attempts in text messages using ML and rule-based approaches
    """
    
    def __init__(self, model_path=None):
        self.model = None
        self.vectorizer = None
        self.model_path = model_path
        
        # Phishing keywords and patterns
        self.urgency_keywords = [
            'urgent', 'immediate', 'act now', 'limited time', 'expires',
            'suspend', 'locked', 'verify', 'confirm', 'update'
        ]
        
        self.threat_keywords = [
            'account closed', 'suspended', 'unusual activity', 'unauthorized',
            'security alert', 'fraud', 'blocked'
        ]
        
        self.impersonation_patterns = [
            r'(bank|paypal|amazon|netflix|microsoft|apple|google)',
            r'(click here|click now|verify now)',
            r'(bit\.ly|tinyurl|goo\.gl)',  # URL shorteners
        ]
        
        if model_path and os.path.exists(model_path):
            self.load_model(model_path)
    
    def extract_features(self, text):
        """
        Extract rule-based features from text
        """
        text_lower = text.lower()
        
        features = {
            'urgency_score': sum(1 for keyword in self.urgency_keywords if keyword in text_lower),
            'threat_score': sum(1 for keyword in self.threat_keywords if keyword in text_lower),
            'has_url': 1 if re.search(r'http[s]?://|www\.', text) else 0,
            'has_shortened_url': 1 if re.search(r'bit\.ly|tinyurl|goo\.gl', text) else 0,
            'has_phone': 1 if re.search(r'\d{3}[-.]?\d{3}[-.]?\d{4}', text) else 0,
            'has_email': 1 if re.search(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', text) else 0,
            'exclamation_count': text.count('!'),
            'capital_ratio': sum(1 for c in text if c.isupper()) / max(len(text), 1),
            'text_length': len(text)
        }
        
        # Check for impersonation patterns
        impersonation_score = 0
        for pattern in self.impersonation_patterns:
            if re.search(pattern, text_lower):
                impersonation_score += 1
        features['impersonation_score'] = impersonation_score
        
        return features
    
    def train(self, texts, labels):
        """
        Train the phishing detection model
        
        Args:
            texts: List of text messages
            labels: List of labels (0=safe, 1=phishing)
        """
        # Create TF-IDF features
        self.vectorizer = TfidfVectorizer(max_features=1000, ngram_range=(1, 2))
        X_tfidf = self.vectorizer.fit_transform(texts)
        
        # Train Random Forest classifier
        self.model = RandomForestClassifier(n_estimators=100, random_state=42)
        self.model.fit(X_tfidf, labels)
        
        print(f"Model trained on {len(texts)} samples")
    
    def predict_proba(self, text):
        """
        Predict probability of phishing
        
        Returns:
            float: Probability score (0-1)
        """
        if self.model is None or self.vectorizer is None:
            # Fall back to rule-based scoring
            features = self.extract_features(text)
            score = (
                features['urgency_score'] * 0.2 +
                features['threat_score'] * 0.25 +
                features['has_shortened_url'] * 0.3 +
                features['impersonation_score'] * 0.25
            )
            return min(score / 3.0, 1.0)  # Normalize to 0-1
        
        X = self.vectorizer.transform([text])
        return self.model.predict_proba(X)[0][1]
    
    def analyze(self, text):
        """
        Comprehensive analysis of text for phishing indicators
        
        Returns:
            dict: Analysis results with risk score and explanation
        """
        features = self.extract_features(text)
        phishing_prob = self.predict_proba(text)
        
        # Determine risk level
        if phishing_prob < 0.3:
            risk_level = "Safe"
        elif phishing_prob < 0.7:
            risk_level = "Suspicious"
        else:
            risk_level = "Malicious"
        
        # Generate explanation
        indicators = []
        if features['urgency_score'] > 0:
            indicators.append(f"Contains {features['urgency_score']} urgency keyword(s)")
        if features['threat_score'] > 0:
            indicators.append(f"Contains {features['threat_score']} threat keyword(s)")
        if features['has_shortened_url']:
            indicators.append("Contains shortened URL")
        if features['impersonation_score'] > 0:
            indicators.append("Possible brand impersonation detected")
        if features['exclamation_count'] > 2:
            indicators.append(f"Excessive exclamation marks ({features['exclamation_count']})")
        
        return {
            'risk_level': risk_level,
            'risk_score': round(phishing_prob * 100, 2),
            'features': features,
            'indicators': indicators,
            'explanation': self._generate_explanation(risk_level, indicators, phishing_prob)
        }
    
    def _generate_explanation(self, risk_level, indicators, score):
        """Generate human-readable explanation"""
        if risk_level == "Safe":
            return "This message appears to be legitimate with no significant phishing indicators."
        
        explanation = f"This message is classified as {risk_level} (confidence: {score*100:.1f}%). "
        
        if indicators:
            explanation += "Key concerns: " + "; ".join(indicators) + "."
        
        if risk_level == "Malicious":
            explanation += " Do not click any links or provide personal information."
        elif risk_level == "Suspicious":
            explanation += " Verify the sender's identity before taking any action."
        
        return explanation
    
    def save_model(self, path):
        """Save trained model and vectorizer"""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'wb') as f:
            pickle.dump({'model': self.model, 'vectorizer': self.vectorizer}, f)
        print(f"Model saved to {path}")
    
    def load_model(self, path):
        """Load trained model and vectorizer"""
        with open(path, 'rb') as f:
            data = pickle.load(f)
            self.model = data['model']
            self.vectorizer = data['vectorizer']
        print(f"Model loaded from {path}")


if __name__ == "__main__":
    # Example usage
    detector = PhishingDetector()
    
    # Test messages
    test_messages = [
        "Your account has been suspended! Click here immediately to verify: http://bit.ly/xyz123",
        "Hi, can we meet for coffee tomorrow at 3pm?",
        "URGENT: Your bank account will be closed in 24 hours. Verify now!",
        "Meeting reminder: Project review scheduled for Monday 10am"
    ]
    
    print("Phishing Detection Results:\n" + "="*60)
    for msg in test_messages:
        result = detector.analyze(msg)
        print(f"\nMessage: {msg[:60]}...")
        print(f"Risk Level: {result['risk_level']}")
        print(f"Risk Score: {result['risk_score']}%")
        print(f"Explanation: {result['explanation']}")
        print("-" * 60)
