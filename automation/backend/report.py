from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from datetime import datetime

def generate_structured_report(data, filename, report_type="Monthly"):
    doc = SimpleDocTemplate(filename, pagesize=letter)
    styles = getSampleStyleSheet()
    
    # Custom styles
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Title'],
        fontSize=24,
        spaceAfter=30,
        textColor=colors.HexColor("#ff2d55")
    )
    heading_style = ParagraphStyle(
        'CustomHeading',
        parent=styles['Heading2'],
        fontSize=16,
        spaceBefore=20,
        spaceAfter=10,
        textColor=colors.HexColor("#1e2d45"),
        borderPadding=5,
        borderWidth=0,
        leftIndent=0
    )
    
    content = []
    
    # Title
    content.append(Paragraph(f"{report_type} SIEM Report", title_style))
    content.append(Paragraph(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles["Normal"]))
    content.append(Spacer(1, 20))
    
    # 1. Executive Summary
    content.append(Paragraph("1. Executive Summary", heading_style))
    total_alerts = len(data)
    crit_alerts = len([a for a in data if a.get('severity') == 'critical'])
    high_alerts = len([a for a in data if a.get('severity') == 'high'])
    
    summary_text = (
        f"This report provides an overview of security events monitored by the SIEM system for the {report_type.lower()} period. "
        f"A total of {total_alerts} security incidents were identified. "
        f"Of these, {crit_alerts} were classified as critical and {high_alerts} as high severity, requiring immediate or prioritized review."
    )
    content.append(Paragraph(summary_text, styles["Normal"]))
    content.append(Spacer(1, 10))
    
    # 2. Incident Overview
    content.append(Paragraph("2. Incident Overview", heading_style))
    
    # Calculate most/least frequent
    descriptions = [a.get('description', 'Unknown') for a in data]
    freq = {}
    for d in descriptions:
        freq[d] = freq.get(d, 0) + 1
    
    sorted_freq = sorted(freq.items(), key=lambda x: x[1], reverse=True)
    most_freq = sorted_freq[0][0] if sorted_freq else "N/A"
    least_freq = sorted_freq[-1][0] if sorted_freq else "N/A"
    
    overview_data = [
        ["Total Incidents:", str(total_alerts)],
        ["Most Frequent Incident:", most_freq],
        ["Least Frequent Incident:", least_freq]
    ]
    t = Table(overview_data, colWidths=[150, 300])
    t.setStyle(TableStyle([
        ('FONTNAME', (0,0), (-1,-1), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0,0), (-1,-1), 8),
        ('TEXTCOLOR', (0,0), (0,-1), colors.HexColor("#4a5568")),
    ]))
    content.append(t)
    content.append(Spacer(1, 10))
    
    # 3. Incident Distribution
    content.append(Paragraph("3. Incident Distribution", heading_style))
    sev_counts = {
        "Critical": len([a for a in data if a.get('severity') == 'critical']),
        "High": len([a for a in data if a.get('severity') == 'high']),
        "Medium": len([a for a in data if a.get('severity') == 'medium']),
        "Low": len([a for a in data if a.get('severity') == 'low'])
    }
    
    dist_data = [["Severity", "Count", "Percentage"]]
    for sev, count in sev_counts.items():
        pct = f"{(count/total_alerts*100):.1f}%" if total_alerts > 0 else "0%"
        dist_data.append([sev, str(count), pct])
        
    dt = Table(dist_data, colWidths=[100, 100, 100])
    dt.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#f1f5f9")),
        ('TEXTCOLOR', (0,0), (-1,0), colors.HexColor("#1e2d45")),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
    ]))
    content.append(dt)
    content.append(Spacer(1, 10))
    
    # 4. Daily Alert Trends
    content.append(Paragraph("4. Daily Alert Trends", heading_style))
    # Aggregate by date
    daily_counts = {}
    for a in data:
        ts = a.get('timestamp', '')
        if ts:
            date = ts.split('T')[0]
            daily_counts[date] = daily_counts.get(date, 0) + 1
            
    sorted_dates = sorted(daily_counts.items())
    trend_data = [["Date", "Incident Count"]]
    # Show last 10 days or all if fewer
    for date, count in sorted_dates[-10:]:
        trend_data.append([date, str(count)])
        
    tt = Table(trend_data, colWidths=[150, 150])
    tt.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#f1f5f9")),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
    ]))
    content.append(tt)
    content.append(Spacer(1, 10))
    
    # 5. Key Observations
    content.append(Paragraph("5. Key Observations", heading_style))
    observations = [
        f"- {most_freq} is the most common threat observed this period.",
        "- Higher severity alerts indicate potential reconnaissance or targeted attempts.",
        "- Alert volume fluctuations correlate with business hours and network activity.",
        "- No major DDoS activity was observed, but baseline monitoring remains critical."
    ]
    for obs in observations:
        content.append(Paragraph(obs, styles["Normal"]))
        content.append(Spacer(1, 5))
    
    # 6. Recommendations
    content.append(Paragraph("6. Recommendations", heading_style))
    recommendations = [
        "- Implement stronger password policies and multi-factor authentication.",
        "- Enhance email filtering to reduce phishing attacks.",
        "- Monitor network traffic for unusual spikes.",
        "- Regularly update SIEM rules and threat intelligence feeds."
    ]
    for rec in recommendations:
        content.append(Paragraph(rec, styles["Normal"]))
        content.append(Spacer(1, 5))
        
    doc.build(content)

# Keeping for backward compatibility
def generate_pdf(alerts):
    generate_structured_report(alerts, "report.pdf", "Security Intelligence")
