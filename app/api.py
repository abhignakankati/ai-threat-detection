"""
FastAPI REST API for Threat Detection
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional, Dict, Any
from datetime import datetime
import sys
import os

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from main import UnifiedThreatDetector

# Initialize FastAPI app
app = FastAPI(
    title="AI Threat Detection API",
    description="Unified threat detection across multiple security vectors",
    version="1.0.0"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize detector
detector = UnifiedThreatDetector()

# Request models
class MessageAnalysisRequest(BaseModel):
    text: str
    url: Optional[str] = None

class URLAnalysisRequest(BaseModel):
    url: str

class APIRequestAnalysis(BaseModel):
    ip: str
    endpoint: str
    user_agent: str
    method: str
    token: Optional[str] = None

class ApplicationInputRequest(BaseModel):
    input_data: str
    filename: Optional[str] = None
    headers: Optional[Dict[str, str]] = None

class ComprehensiveRequest(BaseModel):
    text: Optional[str] = None
    url: Optional[str] = None
    api_request: Optional[Dict[str, Any]] = None
    app_input: Optional[str] = None
    filename: Optional[str] = None
    headers: Optional[Dict[str, str]] = None

# API Endpoints

@app.get("/")
def root():
    """Root endpoint with API information"""
    return {
        "service": "AI Threat Detection API",
        "version": "1.0.0",
        "status": "operational",
        "endpoints": {
            "message_analysis": "/api/analyze/message",
            "url_analysis": "/api/analyze/url",
            "api_request_analysis": "/api/analyze/api-request",
            "application_input": "/api/analyze/app-input",
            "comprehensive": "/api/analyze/comprehensive"
        },
        "documentation": "/docs"
    }

@app.get("/health")
def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "service": "AI Threat Detection"
    }

@app.post("/api/analyze/message")
def analyze_message(request: MessageAnalysisRequest):
    """
    Analyze a text message for phishing and threats
    
    - **text**: Message content to analyze
    - **url**: Optional URL found in the message
    """
    try:
        result = detector.analyze_message(request.text, request.url)
        return {
            "status": "success",
            "timestamp": datetime.now().isoformat(),
            "analysis": result
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/analyze/url")
def analyze_url(request: URLAnalysisRequest):
    """
    Analyze a URL for security threats
    
    - **url**: URL to analyze
    """
    try:
        result = detector.analyze_url(request.url)
        return {
            "status": "success",
            "timestamp": datetime.now().isoformat(),
            "analysis": result
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/analyze/api-request")
def analyze_api_request(request: APIRequestAnalysis):
    """
    Analyze an API request for abuse patterns
    
    - **ip**: Source IP address
    - **endpoint**: API endpoint accessed
    - **user_agent**: User agent string
    - **method**: HTTP method
    - **token**: Optional authentication token
    """
    try:
        request_data = {
            'ip': request.ip,
            'endpoint': request.endpoint,
            'user_agent': request.user_agent,
            'method': request.method,
            'token': request.token,
            'timestamp': datetime.now()
        }
        result = detector.analyze_api_request(request_data)
        return {
            "status": "success",
            "timestamp": datetime.now().isoformat(),
            "analysis": result
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/analyze/app-input")
def analyze_app_input(request: ApplicationInputRequest):
    """
    Analyze application input for vulnerabilities
    
    - **input_data**: Input string to scan
    - **filename**: Optional filename for file upload checks
    - **headers**: Optional HTTP headers to analyze
    """
    try:
        result = detector.analyze_application_input(
            request.input_data,
            request.filename,
            request.headers
        )
        return {
            "status": "success",
            "timestamp": datetime.now().isoformat(),
            "analysis": result
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/analyze/comprehensive")
def comprehensive_analysis(request: ComprehensiveRequest):
    """
    Run comprehensive analysis across all vectors
    
    - **text**: Optional message text
    - **url**: Optional URL
    - **api_request**: Optional API request data
    - **app_input**: Optional application input
    - **filename**: Optional filename
    - **headers**: Optional headers
    """
    try:
        data = {}
        
        if request.text:
            data['text'] = request.text
        if request.url:
            data['url'] = request.url
        if request.api_request:
            data['api_request'] = request.api_request
        if request.app_input:
            data['app_input'] = request.app_input
            if request.filename:
                data['filename'] = request.filename
            if request.headers:
                data['headers'] = request.headers
        
        if not data:
            raise HTTPException(
                status_code=400,
                detail="At least one analysis parameter must be provided"
            )
        
        result = detector.comprehensive_analysis(data)
        return {
            "status": "success",
            "timestamp": datetime.now().isoformat(),
            "analysis": result
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/stats")
def get_statistics():
    """Get API monitoring statistics"""
    try:
        stats = detector.api_monitor.get_statistics()
        return {
            "status": "success",
            "timestamp": datetime.now().isoformat(),
            "statistics": stats
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# Example responses for documentation
@app.get("/api/examples")
def get_examples():
    """Get example requests and responses"""
    return {
        "message_analysis": {
            "request": {
                "text": "URGENT: Your account will be closed! Click here: http://bit.ly/verify",
                "url": "http://bit.ly/verify"
            },
            "expected_response": {
                "unified_assessment": {
                    "unified_risk_level": "Malicious",
                    "unified_risk_score": 75.5
                }
            }
        },
        "url_analysis": {
            "request": {
                "url": "http://paypa1-secure.tk"
            },
            "expected_response": {
                "unified_assessment": {
                    "unified_risk_level": "Suspicious",
                    "unified_risk_score": 60.0
                }
            }
        }
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
