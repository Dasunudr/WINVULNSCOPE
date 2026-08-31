import os
from PIL import Image, ImageDraw, ImageFont

def generate_cli_screenshot(output_path):
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    
    font_path = "C:/Windows/Fonts/consola.ttf"
    font_bold_path = "C:/Windows/Fonts/consolab.ttf"
    
    font_size = 18
    font = ImageFont.truetype(font_path, font_size)
    font_bold = ImageFont.truetype(font_bold_path, font_size)
    
    # Color palette matching dark terminal
    c_banner = (34, 211, 238)     # #22d3ee (Cyan)
    c_white = (241, 245, 249)     # #f1f5f9
    c_gray = (203, 213, 225)      # #cbd5e1
    c_label_gray = (148, 163, 184)# #94a3b8
    c_dark_gray = (100, 116, 139) # #64748b
    c_border = (71, 85, 105)      # #475569
    c_red = (239, 68, 68)         # #ef4444
    c_orange = (249, 115, 22)     # #f97316
    c_yellow = (234, 179, 8)      # #eab308
    c_blue = (56, 189, 248)       # #38bdf8
    c_cwe_cyan = (45, 212, 191)   # #2dd4bf (Teal/Cyan)

    # Render lines: list of (segments) where segment is (text, color, is_bold)
    lines = [
        [("========================================================================", c_banner, False)],
        [("  __      __.__       ____   ____      .__         _________                             ", c_banner, False)],
        [(" /  \\    /  \\__| ____ \\   \\ /   /_ __  |  |   ____/   _____/ ____  ____ ______   ____    ", c_banner, False)],
        [(" \\   \\/\\/   /  |/    \\ \\   Y   /  |  \\ |  |  /  _ \\_____  \\_/ ____/  _ \\\\____ \\_/ __ \\   ", c_banner, False)],
        [("  \\        /|  |   |  \\ \\     /|  |  / |  |_*(  <_> )        \\  \\__(  <_> )  |_> >  ___/   ", c_banner, False)],
        [("   \\__/\\  / |__|___|  /  \\___/ |____/  |____/\\____/_______  /\\___  >____/|   __/ \\___  >  ", c_banner, False)],
        [("        \\/          \\/                                    \\/     \\/      |__|        \\/   ", c_banner, False)],
        [("                      Explainable Vulnerability Assessment", c_banner, False)],
        [("========================================================================", c_banner, False)],
        [],
        [("[*] Simulation Mode: Loading mock system profile from 'tests/mock_system.json'...", c_gray, False)],
        [],
        [("--- Target System Profile ---", c_white, True)],
        [("OS:          ", c_white, False), ("Microsoft Windows 10 Enterprise (64-bit)", c_white, False)],
        [("OS Version:  ", c_white, False), ("10.0.14393 (Build 14393)", c_white, False)],
        [("Software:    ", c_white, False), ("3 installed packages detected", c_white, False)],
        [("Patches:     ", c_white, False), ("1 hotfixes applied", c_white, False)],
        [("Services:    ", c_white, False), ("1 active running services", c_white, False)],
        [("----------------------------", c_border, False)],
        [],
        [("[*] Running vulnerability correlation engine...", c_gray, False)],
        [("--- Scan Summary ---", c_white, True)],
        [("Total Vulnerabilities Identified: 8", c_white, False)],
        [("  - Active:                       8", c_white, False)],
        [("  - Mitigated:                    0", c_white, False)],
        [("Active Severity Distribution:", c_white, False)],
        [("  - Critical:                     ", c_label_gray, False), ("2", c_red, True)],
        [("  - High:                         ", c_label_gray, False), ("6", c_orange, True)],
        [("  - Medium:                       ", c_label_gray, False), ("0", c_yellow, True)],
        [("  - Low:                          ", c_label_gray, False), ("0", c_blue, True)],
        [("--------------------", c_border, False)],
        [],
        [("--- Detailed Findings ---", c_white, True)],
        [],
        [("1. ", c_white, True), ("CVE-2021-44228 ", c_red, True), ("(Critical - Score 10.0) ", c_red, True), ("[Active]", c_red, True)],
        [("   Affected Component: ", c_label_gray, False), ("Apache Log4j (Version: 2.14.1)", c_gray, False)],
        [("   Description: ", c_label_gray, False), ("Apache Log4j2 2.0-beta9 through 2.15.0 JNDI LDAP lookup vulnerability allowing unauthenticated remote code execution", c_gray, False)],
        [("   (Log4Shell).", c_gray, False)],
        [("   Root Cause Weakness: ", c_cwe_cyan, True), ("CWE-502 - Deserialization of Untrusted Data", c_cwe_cyan, True)],
        [("   Category Description: ", c_label_gray, False), ("The application deserializes untrusted data without sufficiently verifying that the resulting data will be", c_gray, False)],
        [("   valid.", c_gray, False)],
        [("   Educational Note: ", c_dark_gray, False), ("Deserializing input from untrusted sources can lead to remote code execution (RCE), replay attacks, or denial of", c_dark_gray, False)],
        [("   service (DoS). Avoid deserializing untrusted streams or use safe serialization libraries.", c_dark_gray, False)]
    ]

    width = 1360
    line_height = 24
    total_estimated_height = len(lines) * line_height + 100
    
    img = Image.new("RGB", (width, total_estimated_height), (0, 0, 0))
    draw = ImageDraw.Draw(img)

    x_start = 28
    y = 24

    for line in lines:
        if not line:
            y += line_height // 2
            continue
        cur_x = x_start
        for segment in line:
            text = segment[0]
            color = segment[1]
            is_bold = segment[2] if len(segment) > 2 else False
            f = font_bold if is_bold else font
            draw.text((cur_x, y), text, font=f, fill=color)
            bbox = draw.textbbox((cur_x, y), text, font=f)
            cur_x = bbox[2]
        y += line_height

    final_height = y + 24
    img_cropped = img.crop((0, 0, width, final_height))
    img_cropped.save(output_path, "PNG", quality=100)
    print(f"[+] Successfully generated CLI screenshot ({width}x{final_height}) at: {output_path}")

if __name__ == "__main__":
    out1 = os.path.join(os.path.dirname(__file__), "reports", "screenshots", "figure_4_1_cli_scan.png")
    generate_cli_screenshot(out1)
    out2 = os.path.join(os.path.dirname(__file__), "docs", "screenshots", "figure_4_1_cli_scan.png")
    generate_cli_screenshot(out2)
