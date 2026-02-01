"""
Streamlit Web Dashboard for Threat Detection
"""

import streamlit as st
import sys
import os
from datetime import datetime

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from main import UnifiedThreatDetector

# Page configuration
st.set_page_config(
    page_title="AI Threat Detection Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    .main-header {
        font-size: 2.5rem;
        font-weight: bold;
        color: #1f77b4;
        text-align: center;
        margin-bottom: 2rem;
    }
    .risk-safe {
        background-color: #d4edda;
        border-left: 5px solid #28a745;
        padding: 1rem;
        border-radius: 5px;
    }
    .risk-suspicious {
        background-color: #fff3cd;
        border-left: 5px solid #ffc107;
        padding: 1rem;
        border-radius: 5px;
    }
    .risk-malicious {
        background-color: #f8d7da;
        border-left: 5px solid #dc3545;
        padding: 1rem;
        border-radius: 5px;
    }
    .metric-card {
        background-color: #f8f9fa;
        padding: 1.5rem;
        border-radius: 10px;
        box-shadow: 0 2px 4px rgba(0,0,0,0.1);
    }
</style>
""", unsafe_allow_html=True)

# Initialize detector
@st.cache_resource
def load_detector():
    return UnifiedThreatDetector()

detector = load_detector()

# Header
st.markdown('<div class="main-header">🛡️ AI-Powered Unified Threat Detection</div>', unsafe_allow_html=True)
st.markdown("**Detect phishing, malicious URLs, API abuse, and application vulnerabilities**")

# Sidebar
with st.sidebar:
    st.header("⚙️ Settings")
    
    analysis_type = st.selectbox(
        "Select Analysis Type",
        ["📧 Message Analysis", "🔗 URL Analysis", "🔌 API Request", "💻 Application Input", "🔍 Comprehensive"]
    )
    
    st.markdown("---")
    st.markdown("### About")
    st.info("""
    This platform combines multiple AI-powered detection modules to identify cyber threats:
    
    - **Phishing Detection**: Analyzes messages for social engineering
    - **URL Analysis**: Checks domains for malicious indicators
    - **API Monitoring**: Detects abuse patterns
    - **App Scanning**: Identifies OWASP vulnerabilities
    """)
    
    st.markdown("---")
    st.markdown("### Quick Stats")
    if 'analysis_count' not in st.session_state:
        st.session_state.analysis_count = 0
    st.metric("Analyses Run", st.session_state.analysis_count)

# Main content area
if analysis_type == "📧 Message Analysis":
    st.header("📧 Message Threat Analysis")
    st.write("Analyze emails, SMS, or chat messages for phishing attempts")
    
    col1, col2 = st.columns([2, 1])
    
    with col1:
        message_text = st.text_area(
            "Enter message content:",
            height=200,
            placeholder="Paste the suspicious message here..."
        )
        
        message_url = st.text_input(
            "URL from message (optional):",
            placeholder="https://example.com"
        )
    
    with col2:
        st.markdown("### Examples")
        if st.button("Load Phishing Example"):
            st.session_state.example_msg = """URGENT: Your account has been suspended!
Click here immediately to verify: http://bit.ly/verify123
You have 24 hours before permanent closure."""
        
        if st.button("Load Legit Example"):
            st.session_state.example_msg = "Hi! Just wanted to confirm our meeting tomorrow at 2pm. See you then!"
    
    if st.button("🔍 Analyze Message", type="primary"):
        if message_text or 'example_msg' in st.session_state:
            text_to_analyze = message_text if message_text else st.session_state.get('example_msg', '')
            
            with st.spinner("Analyzing..."):
                result = detector.analyze_message(text_to_analyze, message_url if message_url else None)
                st.session_state.analysis_count += 1
            
            # Display results
            unified = result['unified_assessment']
            explanation = result['explanation']
            
            # Risk level display
            risk_level = unified['unified_risk_level']
            risk_class = f"risk-{risk_level.lower()}"
            
            st.markdown(f'<div class="{risk_class}">', unsafe_allow_html=True)
            st.markdown(f"## {explanation['summary']}")
            st.markdown(f"**Risk Score:** {unified['unified_risk_score']}/100")
            st.markdown(f"**Confidence:** {explanation['confidence']}")
            st.markdown('</div>', unsafe_allow_html=True)
            
            # Detailed results
            col1, col2 = st.columns(2)
            
            with col1:
                st.subheader("📊 Module Scores")
                for module, score in unified['module_scores'].items():
                    st.metric(module.capitalize(), f"{score}/100")
            
            with col2:
                st.subheader("⚠️ Indicators")
                if unified['all_indicators']:
                    for indicator in unified['all_indicators']:
                        st.warning(indicator)
                else:
                    st.success("No threats detected")
            
            # Explanation
            with st.expander("📖 Detailed Explanation", expanded=True):
                st.markdown(f"**What Happened:** {explanation['what_happened']}")
                st.markdown(f"**Why Flagged:** {explanation['why_flagged']}")
                st.markdown(f"**Potential Impact:** {explanation['potential_impact']}")
                
                st.markdown("**Recommended Actions:**")
                for action in explanation['detailed_actions']:
                    st.markdown(f"- {action}")

elif analysis_type == "🔗 URL Analysis":
    st.header("🔗 URL Threat Analysis")
    st.write("Check if a URL is safe to visit")
    
    url_input = st.text_input(
        "Enter URL to analyze:",
        placeholder="https://example.com"
    )
    
    col1, col2, col3 = st.columns(3)
    with col1:
        if st.button("Example: Safe URL"):
            url_input = "https://www.google.com"
    with col2:
        if st.button("Example: Suspicious URL"):
            url_input = "http://paypa1-secure.tk"
    with col3:
        if st.button("Example: Shortened URL"):
            url_input = "http://bit.ly/xyz123"
    
    if st.button("🔍 Analyze URL", type="primary"):
        if url_input:
            with st.spinner("Analyzing URL..."):
                result = detector.analyze_url(url_input)
                st.session_state.analysis_count += 1
            
            unified = result['unified_assessment']
            url_data = result['module_results']['url']
            
            risk_class = f"risk-{unified['unified_risk_level'].lower()}"
            
            st.markdown(f'<div class="{risk_class}">', unsafe_allow_html=True)
            st.markdown(f"## Risk Level: {unified['unified_risk_level']}")
            st.markdown(f"**Risk Score:** {unified['unified_risk_score']}/100")
            st.markdown('</div>', unsafe_allow_html=True)
            
            col1, col2 = st.columns(2)
            
            with col1:
                st.subheader("🔍 URL Features")
                features = url_data['features']
                st.write(f"**HTTPS:** {'✅' if features['has_https'] else '❌'}")
                st.write(f"**Domain:** {features['domain']}")
                st.write(f"**TLD:** {features['tld']}")
                st.write(f"**URL Length:** {features['url_length']}")
            
            with col2:
                st.subheader("⚠️ Security Indicators")
                if url_data['indicators']:
                    for indicator in url_data['indicators']:
                        st.warning(indicator)
                else:
                    st.success("No suspicious indicators")
            
            st.info(url_data['explanation'])

elif analysis_type == "🔌 API Request":
    st.header("🔌 API Request Analysis")
    st.write("Monitor API requests for abuse patterns")
    
    col1, col2 = st.columns(2)
    
    with col1:
        api_ip = st.text_input("IP Address:", value="192.168.1.100")
        api_endpoint = st.text_input("Endpoint:", value="/api/users")
        api_method = st.selectbox("Method:", ["GET", "POST", "PUT", "DELETE"])
    
    with col2:
        api_user_agent = st.text_input("User Agent:", value="Mozilla/5.0")
        api_token = st.text_input("Token:", value="valid_token_12345")
    
    if st.button("🔍 Analyze Request", type="primary"):
        request_data = {
            'ip': api_ip,
            'endpoint': api_endpoint,
            'timestamp': datetime.now(),
            'user_agent': api_user_agent,
            'method': api_method,
            'token': api_token
        }
        
        with st.spinner("Analyzing API request..."):
            result = detector.analyze_api_request(request_data)
            st.session_state.analysis_count += 1
        
        unified = result['unified_assessment']
        risk_class = f"risk-{unified['unified_risk_level'].lower()}"
        
        st.markdown(f'<div class="{risk_class}">', unsafe_allow_html=True)
        st.markdown(f"## {unified['unified_risk_level']} Request")
        st.markdown(f"**Risk Score:** {unified['unified_risk_score']}/100")
        st.markdown('</div>', unsafe_allow_html=True)
        
        if unified['all_indicators']:
            st.subheader("⚠️ Issues Detected")
            for indicator in unified['all_indicators']:
                st.warning(indicator)

elif analysis_type == "💻 Application Input":
    st.header("💻 Application Security Scan")
    st.write("Scan for SQL injection, XSS, and other vulnerabilities")
    
    app_input = st.text_area(
        "Enter input to scan:",
        height=150,
        placeholder="Enter potentially malicious input..."
    )
    
    col1, col2, col3 = st.columns(3)
    with col1:
        if st.button("Example: SQL Injection"):
            st.session_state.app_example = "admin' OR '1'='1"
    with col2:
        if st.button("Example: XSS"):
            st.session_state.app_example = '<script>alert("XSS")</script>'
    with col3:
        if st.button("Example: Safe Input"):
            st.session_state.app_example = "John Doe"
    
    filename = st.text_input("Filename (optional):", placeholder="document.pdf")
    
    if st.button("🔍 Scan Input", type="primary"):
        input_to_scan = app_input if app_input else st.session_state.get('app_example', '')
        
        if input_to_scan:
            with st.spinner("Scanning..."):
                result = detector.analyze_application_input(
                    input_to_scan,
                    filename if filename else None
                )
                st.session_state.analysis_count += 1
            
            unified = result['unified_assessment']
            app_data = result['module_results']['application']
            
            risk_class = f"risk-{unified['unified_risk_level'].lower()}"
            
            st.markdown(f'<div class="{risk_class}">', unsafe_allow_html=True)
            st.markdown(f"## {unified['unified_risk_level']} Input")
            st.markdown(f"**Risk Score:** {unified['unified_risk_score']}/100")
            st.markdown(f"**Findings:** {app_data['total_findings']}")
            st.markdown('</div>', unsafe_allow_html=True)
            
            if app_data['findings']:
                st.subheader("🔍 Vulnerabilities Found")
                for finding in app_data['findings']:
                    with st.expander(f"{finding['type']} - {finding['severity']}"):
                        st.write(f"**OWASP Category:** {finding['owasp']}")
                        st.write(f"**Pattern:** {finding.get('pattern', 'N/A')}")

elif analysis_type == "🔍 Comprehensive":
    st.header("🔍 Comprehensive Multi-Vector Analysis")
    st.write("Analyze multiple threat vectors simultaneously")
    
    text_input = st.text_area("Message/Text:", height=100)
    url_input = st.text_input("URL:")
    app_input = st.text_input("Application Input:")
    
    if st.button("🔍 Run Comprehensive Analysis", type="primary"):
        if any([text_input, url_input, app_input]):
            data = {}
            if text_input:
                data['text'] = text_input
            if url_input:
                data['url'] = url_input
            if app_input:
                data['app_input'] = app_input
            
            with st.spinner("Running comprehensive analysis..."):
                result = detector.comprehensive_analysis(data)
                st.session_state.analysis_count += 1
            
            unified = result['unified_assessment']
            
            # Overall risk
            st.markdown(f"## Overall Risk: {unified['unified_risk_level']}")
            st.markdown(f"**Unified Score:** {unified['unified_risk_score']}/100")
            
            # Module scores
            st.subheader("📊 Module Scores")
            cols = st.columns(len(unified['module_scores']))
            for idx, (module, score) in enumerate(unified['module_scores'].items()):
                with cols[idx]:
                    st.metric(module.capitalize(), f"{score}/100")
            
            # All indicators
            if unified['all_indicators']:
                st.subheader("⚠️ All Detected Indicators")
                for indicator in unified['all_indicators']:
                    st.warning(indicator)

# Footer
st.markdown("---")
st.markdown("""
<div style='text-align: center; color: #666;'>
    <p>AI-Powered Unified Threat Detection Platform | Built with ❤️ for Cybersecurity</p>
</div>
""", unsafe_allow_html=True)
