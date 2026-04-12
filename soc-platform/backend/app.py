from flask import Flask, jsonify, request, send_file
from flask_cors import CORS
from services.alert_service import fetch_alerts, fetch_agents
from services.report_service import generate_pdf_report
from utils.logger import get_logger
import io

app = Flask(__name__)
CORS(app) # Enable CORS for all routes

logger = get_logger(__name__)

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint to verify backend status."""
    return jsonify({"status": "healthy", "service": "SOC Automation Backend"}), 200

@app.route('/alerts', methods=['GET'])
def get_alerts():
    """Endpoint to fetch security alerts."""
    limit = request.args.get('limit', default=100, type=int)
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({"error": "Missing or invalid token", "status": "error"}), 401
    token = auth_header.split(' ')[1]

    try:
        alerts, status = fetch_alerts(limit=limit, token=token)
        return jsonify({"status": status, "data": alerts}), 200
    except Exception as e:
        logger.error(f"Error fetching alerts: {e}")
        status_code = 401 if "401" in str(e) else 500
        return jsonify({"error": str(e), "status": "error"}), status_code

@app.route('/agents', methods=['GET'])
def get_agents():
    """Endpoint to fetch active agents."""
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({"error": "Missing or invalid token", "status": "error"}), 401
    token = auth_header.split(' ')[1]

    try:
        agents, status = fetch_agents(token=token)
        return jsonify({"status": status, "data": agents}), 200
    except Exception as e:
        logger.error(f"Error fetching agents: {e}")
        status_code = 401 if "401" in str(e) else 500
        return jsonify({"error": str(e), "status": "error"}), status_code

@app.route('/report', methods=['GET'])
def get_report():
    """Endpoint to generate and download a PDF report of current alerts."""
    limit = request.args.get('limit', default=100, type=int)
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({"error": "Missing or invalid token", "status": "error"}), 401
    token = auth_header.split(' ')[1]

    try:
        # Fetch alerts first
        alerts, _ = fetch_alerts(limit=limit, token=token)
        
        # Generate PDF
        pdf_bytes = generate_pdf_report(alerts)
        
        return send_file(
            io.BytesIO(pdf_bytes),
            mimetype='application/pdf',
            as_attachment=True,
            download_name='SOC_Security_Report.pdf'
        )
    except Exception as e:
        logger.error(f"Error generating report: {e}")
        return jsonify({"error": str(e), "status": "error"}), 500


if __name__ == '__main__':
    logger.info("Starting SOC Automation Backend...")
    app.run(host='0.0.0.0', port=5000, debug=True)
