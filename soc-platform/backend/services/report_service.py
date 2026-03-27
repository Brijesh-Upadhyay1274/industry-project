import io
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from datetime import datetime

def generate_pdf_report(alerts):
    """
    Generate a PDF report summarising the alerts.
    Returns the binary content of the PDF.
    """
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=30, leftMargin=30, topMargin=30, bottomMargin=30)
    elements = []
    
    styles = getSampleStyleSheet()
    title_style = styles['Heading1']
    title_style.alignment = 1 # Center
    
    # Title
    elements.append(Paragraph("SOC Security Incident Report", title_style))
    elements.append(Spacer(1, 12))
    
    elements.append(Paragraph(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles['Normal']))
    elements.append(Spacer(1, 24))

    # Summary
    critical = sum(1 for a in alerts if a['severity'] == 'critical')
    high = sum(1 for a in alerts if a['severity'] == 'high')
    medium = sum(1 for a in alerts if a['severity'] == 'medium')
    low = sum(1 for a in alerts if a['severity'] == 'low')
    
    summary_data = [
        ['Total Alerts', 'Critical', 'High', 'Medium', 'Low'],
        [str(len(alerts)), str(critical), str(high), str(medium), str(low)]
    ]
    
    sm_table = Table(summary_data, colWidths=[100, 80, 80, 80, 80])
    sm_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#111827')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
        ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#f3f4f6')),
        ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#d1d5db')),
    ]))
    
    elements.append(Paragraph("Executive Summary", styles['Heading2']))
    elements.append(Spacer(1, 12))
    elements.append(sm_table)
    elements.append(Spacer(1, 24))

    elements.append(Paragraph("Detailed Critical & High Alerts", styles['Heading2']))
    elements.append(Spacer(1, 12))
    
    top_alerts = [a for a in alerts if a['severity'] in ('critical', 'high')][:20]
    
    if not top_alerts:
        elements.append(Paragraph("No critical or high alerts detected.", styles['Normal']))
        elements.append(Spacer(1, 12))
    
    # Custom styles for details
    bold_style = ParagraphStyle('BoldText', parent=styles['Normal'], fontName='Helvetica-Bold', spaceAfter=2)
    detail_style = ParagraphStyle('DetailText', parent=styles['Normal'], leftIndent=10, spaceAfter=8, textColor=colors.HexColor('#374151'))
    
    for a in top_alerts:
        time_str = a['timestamp'].replace('T', ' ')[:19]
        mitre = a.get('mitre_tactic', 'Unknown')
        
        # Header for the alert (ID + Severity)
        sev_color = "red" if a['severity'] == "critical" else "orange"
        alert_title = f"<font color='{sev_color}'>[{a['severity'].upper()}]</font> Alert {a['id']} at {time_str}"
        elements.append(Paragraph(alert_title, bold_style))
        
        # Details
        details_html = (
            f"<b>Rule/Description:</b> {a['description']} (Rule ID: {a['rule_id']})<br/>"
            f"<b>Agent:</b> {a['agent_name']} ({a['agent_ip']})<br/>"
            f"<b>Source IP:</b> {a.get('src_ip', 'N/A')} <br/>"
            f"<b>MITRE Tactic:</b> {mitre}"
        )
        elements.append(Paragraph(details_html, detail_style))
        elements.append(Spacer(1, 6))
        
    doc.build(elements)
    
    pdf_value = buffer.getvalue()
    buffer.close()
    return pdf_value
