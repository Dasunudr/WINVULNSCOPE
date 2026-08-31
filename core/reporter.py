# core/reporter.py

import json
import os
from datetime import datetime
from jinja2 import Template

# ReportLab imports for PDF generation
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch

# Interactive HTML Report Template
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>WinVulnScope Security Assessment Report</title>
    <style>
        :root {
            --bg-color: #0f172a;
            --card-bg: #1e293b;
            --text-main: #f8fafc;
            --text-muted: #94a3b8;
            --primary: #6366f1;
            --critical: #ef4444;
            --high: #f97316;
            --medium: #eab308;
            --low: #3b82f6;
            --mitigated: #10b981;
            --border-color: #334155;
        }

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }

        body {
            font-family: 'Outfit', 'Inter', -apple-system, sans-serif;
            background-color: var(--bg-color);
            color: var(--text-main);
            line-height: 1.6;
            padding: 2rem;
        }

        header {
            max-width: 1200px;
            margin: 0 auto 2rem auto;
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 1.5rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }

        .title-area h1 {
            font-size: 2.2rem;
            font-weight: 700;
            background: linear-gradient(to right, #818cf8, #c084fc);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }

        .title-area p {
            color: var(--text-muted);
            margin-top: 0.25rem;
        }

        .timestamp {
            font-size: 0.9rem;
            color: var(--text-muted);
            text-align: right;
        }

        .container {
            max-width: 1200px;
            margin: 0 auto;
            display: grid;
            grid-template-columns: 1fr;
            gap: 2rem;
        }

        /* Dashboard Overview Grid */
        .dashboard-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 1rem;
        }

        .stat-card {
            background-color: var(--card-bg);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 1.5rem;
            text-align: center;
            box-shadow: 0 4px 6px -1px rgb(0 0 0 / 0.1);
            transition: transform 0.2s;
        }

        .stat-card:hover {
            transform: translateY(-2px);
        }

        .stat-card .value {
            font-size: 2.5rem;
            font-weight: 800;
            margin-bottom: 0.25rem;
        }

        .stat-card .label {
            font-size: 0.85rem;
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }

        .stat-card.critical .value { color: var(--critical); }
        .stat-card.high .value { color: var(--high); }
        .stat-card.medium .value { color: var(--medium); }
        .stat-card.low .value { color: var(--low); }
        .stat-card.mitigated .value { color: var(--mitigated); }

        /* System Info Panel */
        .sys-info-panel {
            background-color: var(--card-bg);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 1.5rem;
        }

        .sys-info-panel h2 {
            font-size: 1.25rem;
            margin-bottom: 1rem;
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 0.5rem;
        }

        .sys-info-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
        }

        .sys-item {
            display: flex;
            flex-direction: column;
        }

        .sys-item .lbl {
            font-size: 0.8rem;
            color: var(--text-muted);
        }

        .sys-item .val {
            font-size: 1rem;
            font-weight: 600;
        }

        /* Filter Controls */
        .controls {
            display: flex;
            gap: 0.5rem;
            flex-wrap: wrap;
            margin-top: 1rem;
        }

        .filter-btn {
            background-color: var(--card-bg);
            border: 1px solid var(--border-color);
            color: var(--text-main);
            padding: 0.5rem 1rem;
            border-radius: 20px;
            cursor: pointer;
            font-size: 0.85rem;
            font-weight: 600;
            transition: all 0.2s;
        }

        .filter-btn.active, .filter-btn:hover {
            background-color: var(--primary);
            border-color: var(--primary);
        }

        /* Vulnerabilities List */
        .vuln-list {
            display: flex;
            flex-direction: column;
            gap: 1rem;
        }

        .vuln-card {
            background-color: var(--card-bg);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            overflow: hidden;
            box-shadow: 0 4px 6px -1px rgb(0 0 0 / 0.1);
        }

        .vuln-header {
            padding: 1.25rem 1.5rem;
            cursor: pointer;
            display: flex;
            justify-content: space-between;
            align-items: center;
            user-select: none;
            background-color: rgba(255, 255, 255, 0.02);
            transition: background-color 0.2s;
        }

        .vuln-header:hover {
            background-color: rgba(255, 255, 255, 0.05);
        }

        .vuln-header-left {
            display: flex;
            align-items: center;
            gap: 1rem;
            flex-grow: 1;
        }

        .severity-badge {
            padding: 0.25rem 0.75rem;
            border-radius: 6px;
            font-size: 0.75rem;
            font-weight: 800;
            text-transform: uppercase;
            min-width: 80px;
            text-align: center;
        }

        .severity-badge.critical { background-color: rgba(239, 68, 68, 0.15); color: var(--critical); border: 1px solid var(--critical); }
        .severity-badge.high { background-color: rgba(249, 115, 22, 0.15); color: var(--high); border: 1px solid var(--high); }
        .severity-badge.medium { background-color: rgba(234, 179, 8, 0.15); color: var(--medium); border: 1px solid var(--medium); }
        .severity-badge.low { background-color: rgba(59, 130, 246, 0.15); color: var(--low); border: 1px solid var(--low); }
        .severity-badge.mitigated { background-color: rgba(16, 185, 129, 0.15); color: var(--mitigated); border: 1px solid var(--mitigated); }

        .vuln-meta h3 {
            font-size: 1.1rem;
            font-weight: 600;
        }

        .vuln-meta p {
            font-size: 0.85rem;
            color: var(--text-muted);
        }

        .vuln-score {
            font-size: 1.2rem;
            font-weight: 800;
            margin-right: 1.5rem;
        }

        .expand-icon {
            font-size: 1.2rem;
            transition: transform 0.2s;
            color: var(--text-muted);
        }

        .vuln-card.expanded .expand-icon {
            transform: rotate(180deg);
        }

        .vuln-details {
            display: none;
            padding: 1.5rem;
            border-top: 1px solid var(--border-color);
            background-color: rgba(0, 0, 0, 0.1);
        }

        .vuln-card.expanded .vuln-details {
            display: block;
        }

        .detail-section {
            margin-bottom: 1.25rem;
        }

        .detail-section h4 {
            font-size: 0.9rem;
            color: var(--text-muted);
            text-transform: uppercase;
            margin-bottom: 0.5rem;
            font-weight: 600;
            letter-spacing: 0.05em;
        }

        .detail-section p {
            font-size: 0.95rem;
        }

        /* Root cause / CWE Explanation box */
        .cwe-box {
            background-color: rgba(99, 102, 241, 0.05);
            border-left: 4px solid var(--primary);
            padding: 1rem;
            border-radius: 0 8px 8px 0;
            margin-top: 0.5rem;
        }

        .cwe-box h5 {
            font-size: 0.95rem;
            font-weight: 700;
            margin-bottom: 0.25rem;
        }

        .cwe-box .notes {
            font-size: 0.85rem;
            color: var(--text-muted);
            margin-top: 0.5rem;
            font-style: italic;
        }

        /* Mitigation instructions */
        .mit-card {
            background-color: rgba(16, 185, 129, 0.03);
            border: 1px solid rgba(16, 185, 129, 0.2);
            border-radius: 8px;
            padding: 1rem;
            margin-top: 0.5rem;
        }

        .mit-card h5 {
            font-weight: 700;
            color: var(--mitigated);
            margin-bottom: 0.25rem;
        }

        .mit-card .source {
            font-size: 0.75rem;
            color: var(--text-muted);
            margin-top: 0.5rem;
        }

        .mit-card .ref-link {
            display: inline-block;
            margin-top: 0.5rem;
            font-size: 0.85rem;
            color: var(--primary);
            text-decoration: none;
        }

        .mit-card .ref-link:hover {
            text-decoration: underline;
        }

        .badge-mitigated-text {
            color: var(--mitigated);
            font-weight: 700;
            font-size: 0.85rem;
            margin-top: 0.25rem;
            display: block;
        }
    </style>
</head>
<body>
    <header>
        <div class="title-area">
            <h1>WinVulnScope Scan Report</h1>
            <p>Explainable Vulnerability Assessment Dashboard</p>
        </div>
        <div class="timestamp">
            <p>Scan Run: {{ timestamp }}</p>
            <p>Vulnerability Engine v1.0</p>
        </div>
    </header>

    <div class="container">
        <!-- Overview Stats -->
        <div class="dashboard-grid">
            <div class="stat-card critical">
                <div class="value">{{ summary.counts.Critical }}</div>
                <div class="label">Critical Active</div>
            </div>
            <div class="stat-card high">
                <div class="value">{{ summary.counts.High }}</div>
                <div class="label">High Active</div>
            </div>
            <div class="stat-card medium">
                <div class="value">{{ summary.counts.Medium }}</div>
                <div class="label">Medium Active</div>
            </div>
            <div class="stat-card low">
                <div class="value">{{ summary.counts.Low }}</div>
                <div class="label">Low Active</div>
            </div>
            <div class="stat-card mitigated">
                <div class="value">{{ summary.counts.Mitigated }}</div>
                <div class="label">Vulnerabilities Mitigated</div>
            </div>
        </div>

        <!-- System Details -->
        <div class="sys-info-panel">
            <h2>Target Machine Profile</h2>
            <div class="sys-info-grid">
                <div class="sys-item">
                    <span class="lbl">Operating System</span>
                    <span class="val">{{ os.os_name }}</span>
                </div>
                <div class="sys-item">
                    <span class="lbl">OS Version / Build</span>
                    <span class="val">{{ os.version }} (Build {{ os.build }})</span>
                </div>
                <div class="sys-item">
                    <span class="lbl">Architecture</span>
                    <span class="val">{{ os.architecture }}</span>
                </div>
                <div class="sys-item">
                    <span class="lbl">Total Software Installed</span>
                    <span class="val">{{ software_count }}</span>
                </div>
            </div>
            
            <div class="controls">
                <button class="filter-btn active" onclick="filterVulns('all')">All ({{ items|length }})</button>
                <button class="filter-btn" onclick="filterVulns('active')">Active ({{ summary.counts.Active }})</button>
                <button class="filter-btn" onclick="filterVulns('mitigated')">Mitigated ({{ summary.counts.Mitigated }})</button>
                <button class="filter-btn" onclick="filterVulns('Critical')">Critical ({{ summary.counts.Critical }})</button>
                <button class="filter-btn" onclick="filterVulns('High')">High ({{ summary.counts.High }})</button>
                <button class="filter-btn" onclick="filterVulns('Medium')">Medium ({{ summary.counts.Medium }})</button>
                <button class="filter-btn" onclick="filterVulns('Low')">Low ({{ summary.counts.Low }})</button>
            </div>
        </div>

        <!-- Vulnerability Findings -->
        <div class="vuln-list">
            {% for item in items %}
            <div class="vuln-card" data-severity="{{ item.cvss_severity }}" data-status="{{ item.status }}">
                <div class="vuln-header" onclick="toggleDetails(this)">
                    <div class="vuln-header-left">
                        {% if item.status == 'Mitigated' %}
                        <span class="severity-badge mitigated">Mitigated</span>
                        {% else %}
                        <span class="severity-badge {{ item.cvss_severity.lower() }}">{{ item.cvss_severity }}</span>
                        {% endif %}
                        <div class="vuln-meta">
                            <h3>{{ item.cve_id }}</h3>
                            <p>Component: <strong>{{ item.component }}</strong> (Installed version: {{ item.installed_version }})</p>
                        </div>
                    </div>
                    <div class="vuln-score">{{ item.cvss_score }}</div>
                    <div class="expand-icon">▼</div>
                </div>
                <div class="vuln-details">
                    <!-- Non-Technical Plain English -->
                    {% if item.plain_english %}
                    <div class="detail-section" style="background: rgba(99, 102, 241, 0.05); border-left: 3px solid #6366f1; padding: 1rem; border-radius: 6px; margin-bottom: 1rem;">
                        <h4 style="color: #818cf8; margin-bottom: 0.5rem;">💡 What Does This Mean in Plain English? (For Non-Technical Users)</h4>
                        <p style="white-space: pre-line; line-height: 1.6; color: #f8fafc;">{{ item.plain_english }}</p>
                        {% if item.business_impact %}
                        <div style="margin-top: 0.6rem; padding: 0.5rem 0.75rem; background: rgba(239, 68, 68, 0.1); border-radius: 4px;">
                            <strong style="color: #fca5a5;">⚠️ Real-World Risk:</strong> <span style="color: #cbd5e1;">{{ item.business_impact }}</span>
                        </div>
                        {% endif %}
                    </div>
                    {% endif %}

                    <!-- Step-by-Step Non-Technical Fix -->
                    {% if item.non_tech_steps %}
                    <div class="detail-section" style="margin-bottom: 1rem;">
                        <h4 style="color: #34d399; margin-bottom: 0.5rem;">🛠️ Step-by-Step Fix Guide (What You Should Do Now)</h4>
                        <div style="display: flex; flex-direction: column; gap: 0.35rem;">
                            {% for step in item.non_tech_steps %}
                            <div style="padding: 0.45rem 0.75rem; background: rgba(30, 41, 59, 0.7); border-radius: 4px; font-size: 0.88rem; color: #f1f5f9;">
                                {{ step }}
                            </div>
                            {% endfor %}
                        </div>
                    </div>
                    {% endif %}

                    <div class="detail-section">
                        <h4>Technical Description</h4>
                        <p>{{ item.description }}</p>
                        {% if item.status == 'Mitigated' %}
                        <span class="badge-mitigated-text">✓ Mitigated on this system by Hotfix {{ item.mitigated_by }}</span>
                        {% endif %}
                    </div>

                    <div class="detail-section">
                        <h4>Root Cause Weakness Mapping (Explainable Security)</h4>
                        <div class="cwe-box">
                            <h5>{{ item.cwe_id }}: {{ item.cwe_name }}</h5>
                            <p>{{ item.cwe_description }}</p>
                            {% if item.cwe_educational_notes %}
                            <p class="notes"><strong>Educational Note:</strong> {{ item.cwe_educational_notes }}</p>
                            {% endif %}
                        </div>
                    </div>

                    <div class="detail-section">
                        <h4>Mitigation & Hardening Guidelines</h4>
                        {% for mit in item.mitigations %}
                        <div class="mit-card">
                            <h5>{{ mit.type }}</h5>
                            <p>{{ mit.guidance }}</p>
                            <p class="source">Source: <strong>{{ mit.source }}</strong></p>
                            {% if mit.reference_url %}
                            <a href="{{ mit.reference_url }}" target="_blank" class="ref-link">View Reference Advisory &rarr;</a>
                            {% endif %}
                        </div>
                        {% endfor %}
                    </div>

                    <!-- Verified External Links -->
                    {% if item.more_links %}
                    <div class="detail-section" style="margin-top: 1rem;">
                        <h4>📚 Verified Learning & Reference Links</h4>
                        <div style="display: flex; flex-direction: column; gap: 0.4rem; margin-top: 0.5rem;">
                            {% for link in item.more_links %}
                            <a href="{{ link.url }}" target="_blank" style="display: block; padding: 0.5rem 0.75rem; background: rgba(99, 102, 241, 0.08); border: 1px solid rgba(99, 102, 241, 0.2); border-radius: 6px; text-decoration: none; color: #a5b4fc; font-size: 0.88rem;">
                                <strong>{{ link.title }} &rarr;</strong>
                                <span style="display: block; font-size: 0.78rem; color: #94a3b8; margin-top: 0.15rem;">{{ link.description }}</span>
                            </a>
                            {% endfor %}
                        </div>
                    </div>
                    {% endif %}
                </div>
            </div>
            {% endfor %}
        </div>
    </div>

    <script>
        function toggleDetails(header) {
            const card = header.parentElement;
            card.classList.toggle('expanded');
        }

        function filterVulns(criteria) {
            const cards = document.querySelectorAll('.vuln-card');
            const buttons = document.querySelectorAll('.filter-btn');
            
            // Set active button
            buttons.forEach(btn => btn.classList.remove('active'));
            event.target.classList.add('active');

            cards.forEach(card => {
                const severity = card.getAttribute('data-severity');
                const status = card.getAttribute('data-status');
                
                if (criteria === 'all') {
                    card.style.display = 'block';
                } else if (criteria === 'active') {
                    card.style.display = (status === 'Active') ? 'block' : 'none';
                } else if (criteria === 'mitigated') {
                    card.style.display = (status === 'Mitigated') ? 'block' : 'none';
                } else {
                    // Match severity and ensure it is active
                    card.style.display = (severity === criteria && status === 'Active') ? 'block' : 'none';
                }
            });
        }
    </script>
</body>
</html>
"""

def generate_json_report(data, file_path):
    """Saves raw findings to a JSON file."""
    with open(file_path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=4)

def generate_html_report(data, file_path):
    """Renders the HTML report template with scan findings."""
    template = Template(HTML_TEMPLATE)
    
    # Enrich input data structure
    rendered_html = template.render(
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        os=data.get("os", {}),
        software_count=len(data.get("software", [])),
        items=data.get("vulnerabilities", []),
        summary=data.get("summary", {})
    )
    
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write(rendered_html)

def generate_pdf_report(data, file_path):
    """Generates a professional multi-page PDF scan report using ReportLab."""
    doc = SimpleDocTemplate(
        file_path,
        pagesize=letter,
        rightMargin=40, leftMargin=40,
        topMargin=40, bottomMargin=40
    )
    
    styles = getSampleStyleSheet()
    
    # Custom Typography Styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=24,
        leading=28,
        textColor=colors.HexColor('#1e293b'),
        spaceAfter=15
    )
    
    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=12,
        leading=16,
        textColor=colors.HexColor('#64748b'),
        spaceAfter=30
    )
    
    h1_style = ParagraphStyle(
        'SectionH1',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=16,
        leading=20,
        textColor=colors.HexColor('#0f172a'),
        spaceBefore=15,
        spaceAfter=10,
        keepWithNext=True
    )
    
    body_style = ParagraphStyle(
        'BodyTextCustom',
        parent=styles['BodyText'],
        fontName='Helvetica',
        fontSize=9.5,
        leading=13,
        textColor=colors.HexColor('#334155'),
        spaceAfter=8
    )

    bold_body_style = ParagraphStyle(
        'BoldBodyCustom',
        parent=body_style,
        fontName='Helvetica-Bold'
    )

    cwe_heading_style = ParagraphStyle(
        'CWEHeading',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=10.5,
        leading=14,
        textColor=colors.HexColor('#4f46e5'),
        spaceAfter=4
    )

    mitigation_heading_style = ParagraphStyle(
        'MitigationHeading',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=10.5,
        leading=14,
        textColor=colors.HexColor('#059669'),
        spaceAfter=4
    )
    
    story = []
    
    # 1. Cover / Title Banner
    story.append(Paragraph("WinVulnScope Vulnerability Scan Report", title_style))
    story.append(Paragraph(f"Generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Local Windows Assessment", subtitle_style))
    story.append(Spacer(1, 10))
    
    # 2. Target Profile Table
    os_info = data.get("os", {})
    sys_data = [
        [Paragraph("<b>Target Operating System:</b>", body_style), Paragraph(os_info.get("os_name", "Windows"), body_style)],
        [Paragraph("<b>OS Version / Build:</b>", body_style), Paragraph(f"{os_info.get('version', '')} (Build {os_info.get('build', '')})", body_style)],
        [Paragraph("<b>Architecture:</b>", body_style), Paragraph(os_info.get("architecture", "64-bit"), body_style)],
        [Paragraph("<b>Total Software Scanned:</b>", body_style), Paragraph(str(len(data.get("software", []))), body_style)]
    ]
    sys_table = Table(sys_data, colWidths=[2.2*inch, 4.8*inch])
    sys_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#f8fafc')),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#e2e8f0')),
        ('PADDING', (0,0), (-1,-1), 8),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('LINEBELOW', (0,0), (-1,-2), 0.5, colors.HexColor('#f1f5f9')),
    ]))
    
    story.append(Paragraph("System Environment Profile", h1_style))
    story.append(sys_table)
    story.append(Spacer(1, 15))
    
    # 3. Summary Statistics Table
    counts = data.get("summary", {}).get("counts", {})
    summary_data = [
        [Paragraph("<b>Critical</b>", bold_body_style), Paragraph("<b>High</b>", bold_body_style), Paragraph("<b>Medium</b>", bold_body_style), Paragraph("<b>Low</b>", bold_body_style), Paragraph("<b>Mitigated</b>", bold_body_style)],
        [
            Paragraph(f"<font color='#ef4444'><b>{counts.get('Critical', 0)}</b></font>", bold_body_style),
            Paragraph(f"<font color='#f97316'><b>{counts.get('High', 0)}</b></font>", bold_body_style),
            Paragraph(f"<font color='#eab308'><b>{counts.get('Medium', 0)}</b></font>", bold_body_style),
            Paragraph(f"<font color='#3b82f6'><b>{counts.get('Low', 0)}</b></font>", bold_body_style),
            Paragraph(f"<font color='#10b981'><b>{counts.get('Mitigated', 0)}</b></font>", bold_body_style)
        ]
    ]
    sum_table = Table(summary_data, colWidths=[1.4*inch]*5)
    sum_table.setStyle(TableStyle([
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#f1f5f9')),
        ('PADDING', (0,0), (-1,-1), 8),
        ('GRID', (0,0), (-1,-1), 1, colors.HexColor('#cbd5e1')),
    ]))
    
    story.append(Paragraph("Vulnerability Severity Breakdown", h1_style))
    story.append(sum_table)
    story.append(Spacer(1, 20))
    
    # 4. Vulnerabilities Inventory List (Summary Grid)
    story.append(Paragraph("Findings Summary Inventory", h1_style))
    
    vuln_items = data.get("vulnerabilities", [])
    if not vuln_items:
        story.append(Paragraph("No vulnerabilities detected on the system.", body_style))
    else:
        inv_data = [[
            Paragraph("<b>CVE Identifier</b>", bold_body_style),
            Paragraph("<b>Component</b>", bold_body_style),
            Paragraph("<b>CVSS Score</b>", bold_body_style),
            Paragraph("<b>Severity</b>", bold_body_style),
            Paragraph("<b>Status</b>", bold_body_style)
        ]]
        
        for item in vuln_items:
            status_text = f"<font color='#10b981'>Mitigated</font>" if item['status'] == 'Mitigated' else "Active"
            severity_color = {
                "Critical": "#ef4444",
                "High": "#f97316",
                "Medium": "#eab308",
                "Low": "#3b82f6"
            }.get(item['cvss_severity'], '#64748b')
            
            sev_text = f"<font color='{severity_color}'><b>{item['cvss_severity']}</b></font>"
            if item['status'] == 'Mitigated':
                sev_text = f"<font color='#10b981'>Mitigated</font>"
                
            inv_data.append([
                Paragraph(item['cve_id'], body_style),
                Paragraph(item['component'], body_style),
                Paragraph(str(item['cvss_score']), body_style),
                Paragraph(sev_text, body_style),
                Paragraph(status_text, body_style)
            ])
            
        inv_table = Table(inv_data, colWidths=[1.5*inch, 2.5*inch, 0.9*inch, 1.1*inch, 1.0*inch])
        inv_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#f8fafc')),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
            ('PADDING', (0,0), (-1,-1), 6),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ]))
        story.append(inv_table)
        
    story.append(PageBreak())
    
    # 5. Detailed Findings & Root Cause Analysis
    story.append(Paragraph("Detailed Findings & Root-Cause Explanations", h1_style))
    story.append(Spacer(1, 10))
    
    for idx, item in enumerate(vuln_items):
        item_story = []
        
        # Header Info
        header_text = f"<b>{idx+1}. {item['cve_id']} ({item['cvss_severity']}) - CVSS Score: {item['cvss_score']}</b>"
        item_story.append(Paragraph(header_text, ParagraphStyle('VulnHeader', parent=h1_style, fontSize=12, leading=15, textColor=colors.HexColor('#1e293b'))))
        
        # Metadata details
        meta_txt = f"<b>Component:</b> {item['component']} (Installed: {item['installed_version']}) | <b>Status:</b> {item['status']}"
        if item['status'] == 'Mitigated':
            meta_txt += f" (via KB {item['mitigated_by']})"
        item_story.append(Paragraph(meta_txt, body_style))
        item_story.append(Spacer(1, 4))
        
        # Description
        item_story.append(Paragraph(f"<b>Vulnerability Description:</b> {item['description']}", body_style))
        item_story.append(Spacer(1, 4))

        # Plain English Summary (Non-Technical)
        if item.get("plain_english"):
            plain_data = [
                [Paragraph("<b>💡 What Does This Mean in Plain English? (For Non-Technical Users)</b>", ParagraphStyle('PlainH', parent=body_style, fontName='Helvetica-Bold', textColor=colors.HexColor('#4338ca')))],
                [Paragraph(item['plain_english'].replace('\n', '<br/>'), body_style)]
            ]
            if item.get("business_impact"):
                plain_data.append([Paragraph(f"<b>⚠️ Real-World Risk:</b> <font color='#b91c1c'>{item['business_impact']}</font>", body_style)])
            plain_table = Table(plain_data, colWidths=[6.8*inch])
            plain_table.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#f5f3ff')),
                ('PADDING', (0,0), (-1,-1), 8),
                ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#ddd6fe')),
                ('LINELEFT', (0,0), (0,-1), 3, colors.HexColor('#6366f1')),
            ]))
            item_story.append(plain_table)
            item_story.append(Spacer(1, 6))

        # Step-by-Step Fix Guide
        if item.get("non_tech_steps"):
            steps_data = [[Paragraph("<b>🛠️ Step-by-Step Fix Guide (What You Should Do Now)</b>", ParagraphStyle('StepH', parent=body_style, fontName='Helvetica-Bold', textColor=colors.HexColor('#047857')))]]
            for step in item["non_tech_steps"]:
                steps_data.append([Paragraph(f"• {step}", body_style)])
            steps_table = Table(steps_data, colWidths=[6.8*inch])
            steps_table.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#f0fdf4')),
                ('PADDING', (0,0), (-1,-1), 7),
                ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#bbf7d0')),
                ('LINELEFT', (0,0), (0,-1), 3, colors.HexColor('#10b981')),
            ]))
            item_story.append(steps_table)
            item_story.append(Spacer(1, 6))
        
        # CWE Root Cause
        cwe_box_data = [
            [Paragraph(f"<b>Root Cause: {item.get('cwe_id', 'Unknown CWE')} - {item.get('cwe_name', 'N/A')}</b>", cwe_heading_style)],
            [Paragraph(item.get('cwe_description', 'No details available.'), body_style)]
        ]
        if item.get('cwe_educational_notes'):
            cwe_box_data.append([Paragraph(f"<i><b>Educational Note:</b> {item['cwe_educational_notes']}</i>", body_style)])
            
        cwe_table = Table(cwe_box_data, colWidths=[6.8*inch])
        cwe_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#eef2ff')),
            ('PADDING', (0,0), (-1,-1), 8),
            ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#e0e7ff')),
            ('LINELEFT', (0,0), (0,-1), 3, colors.HexColor('#4f46e5')),
        ]))
        item_story.append(cwe_table)
        item_story.append(Spacer(1, 6))
        
        # Mitigations
        mit_cells = [[Paragraph("<b>Actionable Mitigations</b>", mitigation_heading_style)]]
        for mit in item.get("mitigations", []):
            mit_txt = f"<b>{mit['type']} (Source: {mit['source']}):</b><br/>{mit['guidance']}"
            if mit.get('reference_url'):
                mit_txt += f"<br/><font color='#4f46e5'>Reference: {mit['reference_url']}</font>"
            mit_cells.append([Paragraph(mit_txt, body_style)])
            
        mit_table = Table(mit_cells, colWidths=[6.8*inch])
        mit_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#ecfdf5')),
            ('PADDING', (0,0), (-1,-1), 8),
            ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#d1fae5')),
            ('LINELEFT', (0,0), (0,-1), 3, colors.HexColor('#10b981')),
        ]))
        item_story.append(mit_table)
        item_story.append(Spacer(1, 6))

        # Verified External Links
        if item.get("more_links"):
            links_cells = [[Paragraph("<b>📚 Verified Educational & Reference Links</b>", ParagraphStyle('LinkH', parent=body_style, fontName='Helvetica-Bold', textColor=colors.HexColor('#1e293b')))]]
            for link in item["more_links"]:
                link_txt = f"• <b>{link['title']}</b><br/>&nbsp;&nbsp;<font color='#4f46e5'>{link['url']}</font><br/>&nbsp;&nbsp;<i>{link.get('description', '')}</i>"
                links_cells.append([Paragraph(link_txt, body_style)])
            links_table = Table(links_cells, colWidths=[6.8*inch])
            links_table.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#f8fafc')),
                ('PADDING', (0,0), (-1,-1), 6),
                ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#e2e8f0')),
            ]))
            item_story.append(links_table)
            item_story.append(Spacer(1, 15))
        
        # Keep each vulnerability finding together so they don't break awkwardly across pages
        story.append(KeepTogether(item_story))
        
    doc.build(story)
