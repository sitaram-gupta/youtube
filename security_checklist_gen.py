#!/usr/bin/env python3
"""
Generate a defensive web-security best-practices checklist for
government / public-sector web properties as a multi-sheet Excel workbook.

This is a *defensive reference document*. It contains no scanning, no
targeting of third-party systems, and no exploit content. It is meant to
be used by a team that owns (or is authorized to harden) a web property.
"""

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter

# ----------------------------------------------------------------------
# Styling helpers
# ----------------------------------------------------------------------
HEADER_FILL = PatternFill("solid", fgColor="1F3864")
HEADER_FONT = Font(bold=True, color="FFFFFF", size=11)
TITLE_FONT = Font(bold=True, size=16, color="1F3864")
SUB_FONT = Font(italic=True, size=10, color="555555")
WRAP = Alignment(wrap_text=True, vertical="top")
CENTER = Alignment(horizontal="center", vertical="top")
THIN = Side(style="thin", color="BBBBBB")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)

PRIORITY_FILL = {
    "Critical": PatternFill("solid", fgColor="C00000"),
    "High": PatternFill("solid", fgColor="ED7D31"),
    "Medium": PatternFill("solid", fgColor="FFC000"),
    "Low": PatternFill("solid", fgColor="A9D08E"),
}
PRIORITY_FONT = {
    "Critical": Font(bold=True, color="FFFFFF"),
    "High": Font(bold=True, color="FFFFFF"),
    "Medium": Font(bold=True, color="000000"),
    "Low": Font(bold=True, color="000000"),
}


def style_header_row(ws, row, ncols):
    for c in range(1, ncols + 1):
        cell = ws.cell(row=row, column=c)
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(wrap_text=True, vertical="center", horizontal="center")
        cell.border = BORDER


def write_table(ws, headers, rows, start_row, widths, priority_col=None,
                center_cols=None):
    center_cols = center_cols or set()
    # header
    for c, h in enumerate(headers, start=1):
        ws.cell(row=start_row, column=c, value=h)
    style_header_row(ws, start_row, len(headers))
    ws.row_dimensions[start_row].height = 28
    # body
    for r, rowdata in enumerate(rows, start=start_row + 1):
        for c, val in enumerate(rowdata, start=1):
            cell = ws.cell(row=r, column=c, value=val)
            cell.border = BORDER
            cell.alignment = CENTER if c in center_cols else WRAP
        if priority_col is not None:
            pcell = ws.cell(row=r, column=priority_col)
            pv = pcell.value
            if pv in PRIORITY_FILL:
                pcell.fill = PRIORITY_FILL[pv]
                pcell.font = PRIORITY_FONT[pv]
                pcell.alignment = CENTER
    # column widths
    for i, w in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(i)].width = w
    return start_row + 1 + len(rows)


wb = Workbook()

# ======================================================================
# Sheet 1: Overview / How to use
# ======================================================================
ws = wb.active
ws.title = "Overview"
ws.sheet_view.showGridLines = False

ws["A1"] = "Government Web Property — Security Best-Practices Checklist"
ws["A1"].font = TITLE_FONT
ws["A3"] = ("A DEFENSIVE reference for teams that own or are authorized to harden "
            "a public-sector web property. Use it to self-assess and track remediation.")
ws["A3"].font = SUB_FONT
ws["A3"].alignment = WRAP
ws.merge_cells("A3:F3")

scope_rows = [
    ["Scope of this document",
     "Defensive hardening guidance only. It does NOT include scanning, "
     "enumeration, or testing of systems you do not own or are not authorized to test."],
    ["Intended user",
     "Site owners, in-house security/IT staff, or contractors operating under a "
     "signed authorization for the specific asset being assessed."],
    ["Before any active testing",
     "Obtain written authorization (rules of engagement) naming the exact systems, "
     "time windows, and permitted techniques. Unauthorized probing of third-party "
     "systems is illegal in most jurisdictions."],
    ["Frameworks referenced",
     "OWASP ASVS 4.x, OWASP Top 10 (2021), OWASP API Top 10 (2023), CIS Benchmarks, "
     "NIST SP 800-53 / Cybersecurity Framework, Mozilla Web Security Guidelines."],
    ["How to use the tabs",
     "Work through each domain tab. Mark Status (Pass / Fail / N/A / In progress), "
     "record evidence, and assign an owner + due date. The Scorecard tab summarizes."],
    ["Responsible disclosure",
     "If you find a flaw in a system you do NOT own, do not exploit it. Report it "
     "through the operator's security contact or your national CERT."],
]
next_row = write_table(
    ws,
    ["Item", "Description"],
    scope_rows,
    start_row=5,
    widths=[26, 95],
)
for r in range(6, 6 + len(scope_rows)):
    ws.cell(row=r, column=1).font = Font(bold=True)
    ws.row_dimensions[r].height = 42

# ======================================================================
# Checklist domains  (id, item, priority, framework ref, how-to-verify)
# ======================================================================
def sheet(title, intro, headers, rows, widths, priority_col, center_cols=None):
    w = wb.create_sheet(title)
    w.sheet_view.showGridLines = False
    w["A1"] = title
    w["A1"].font = TITLE_FONT
    w["A2"] = intro
    w["A2"].font = SUB_FONT
    w["A2"].alignment = WRAP
    w.merge_cells(f"A2:{get_column_letter(len(headers))}2")
    w.row_dimensions[2].height = 30
    end = write_table(w, headers, rows, start_row=4, widths=widths,
                      priority_col=priority_col, center_cols=center_cols)
    # freeze header
    w.freeze_panes = w.cell(row=5, column=1)
    return w


CHECK_HEADERS = ["ID", "Control / Best practice", "Priority",
                 "Reference", "How to verify (own/authorized assets only)",
                 "Status", "Owner", "Evidence / Notes"]
CHECK_WIDTHS = [8, 46, 11, 22, 50, 14, 16, 34]
CHECK_PRIORITY_COL = 3
CHECK_CENTER = {1, 3, 6}


def pad(rows):
    """Append empty Status/Owner/Evidence columns."""
    return [r + ["", "", ""] for r in rows]


# ---- Transport / TLS ----
tls = pad([
    ["TLS-1", "Enforce HTTPS site-wide; redirect all HTTP to HTTPS", "Critical",
     "Mozilla TLS, NIST 800-52",
     "Confirm redirect config in web server; check cert chain validity & expiry monitoring"],
    ["TLS-2", "Disable TLS 1.0/1.1 and weak ciphers (RC4, 3DES, export)", "High",
     "CIS, Mozilla Intermediate",
     "Review server cipher suite config; use an internal TLS config audit"],
    ["TLS-3", "Enable HSTS with a sane max-age (and preload once stable)", "High",
     "OWASP ASVS 9.1",
     "Check Strict-Transport-Security response header in your own deployment"],
    ["TLS-4", "Use certificates from a trusted CA; automate renewal", "High",
     "NIST CSF PR.DS",
     "Inventory all certs; verify auto-renewal (e.g., ACME) and expiry alerting"],
    ["TLS-5", "Enable OCSP stapling; avoid mixed content", "Medium",
     "Mozilla TLS",
     "Review server config and page resource loading in your staging environment"],
])

# ---- HTTP security headers ----
hdr = pad([
    ["HDR-1", "Content-Security-Policy restricting scripts/styles/objects", "High",
     "OWASP CSP, ASVS 14.4",
     "Inspect CSP header on your own responses; test in report-only mode first"],
    ["HDR-2", "X-Content-Type-Options: nosniff", "Medium",
     "OWASP Secure Headers",
     "Check response header in your deployment"],
    ["HDR-3", "X-Frame-Options / frame-ancestors to prevent clickjacking", "Medium",
     "OWASP ASVS 14.4.3",
     "Verify header on sensitive pages you operate"],
    ["HDR-4", "Referrer-Policy and Permissions-Policy configured", "Low",
     "Mozilla Web Security",
     "Review response headers on your own assets"],
    ["HDR-5", "Remove/obfuscate version-revealing headers (Server, X-Powered-By)", "Low",
     "OWASP ASVS 14.3",
     "Inspect your own server's response headers"],
])

# ---- Authentication & session ----
authn = pad([
    ["AUT-1", "Enforce strong password policy + breached-password check", "High",
     "OWASP ASVS 2.1, NIST 800-63B",
     "Review auth code/config; test against your own staging accounts"],
    ["AUT-2", "Multi-factor authentication for admin & privileged users", "Critical",
     "OWASP ASVS 2.8, NIST 800-63B",
     "Confirm MFA enforced for your admin accounts"],
    ["AUT-3", "Secure session cookies: HttpOnly, Secure, SameSite", "High",
     "OWASP ASVS 3.4",
     "Inspect Set-Cookie attributes in your own app responses"],
    ["AUT-4", "Account lockout / rate limiting on login & reset", "High",
     "OWASP ASVS 2.2",
     "Test threshold behavior on your own staging environment"],
    ["AUT-5", "Session invalidation on logout & idle timeout", "Medium",
     "OWASP ASVS 3.3",
     "Verify in your app's session handling"],
    ["AUT-6", "Secure, single-use, expiring password-reset tokens", "High",
     "OWASP ASVS 2.5",
     "Review reset flow in your codebase"],
])

# ---- Authorization & access control ----
authz = pad([
    ["AUZ-1", "Enforce server-side authorization on every request", "Critical",
     "OWASP A01:2021, ASVS 4.1",
     "Code review of access-control checks in your app"],
    ["AUZ-2", "Prevent IDOR / object-level access bypass", "Critical",
     "OWASP API1:2023",
     "Review object ownership checks in your own code & test as low-priv user"],
    ["AUZ-3", "Principle of least privilege for roles & service accounts", "High",
     "NIST 800-53 AC-6",
     "Audit role definitions and grants you control"],
    ["AUZ-4", "Protect admin panels (network ACLs / VPN / allow-list)", "High",
     "CIS, NIST AC-3",
     "Confirm admin endpoints are not publicly exposed in your infra"],
])

# ---- Input handling / injection ----
inj = pad([
    ["INJ-1", "Parameterized queries / ORM to prevent SQL injection", "Critical",
     "OWASP A03:2021, ASVS 5.3",
     "Grep your codebase for raw query concatenation; fix with parameters"],
    ["INJ-2", "Output encoding / templating to prevent XSS", "High",
     "OWASP A03:2021, ASVS 5.3",
     "Review how user data is rendered in your templates"],
    ["INJ-3", "Validate & sanitize file uploads (type, size, storage)", "High",
     "OWASP ASVS 12.1",
     "Review upload handler in your app; store outside web root"],
    ["INJ-4", "Avoid OS command construction from user input", "Critical",
     "OWASP ASVS 5.2",
     "Code review for shell calls built from request data"],
    ["INJ-5", "Protect against SSRF on server-side fetches", "High",
     "OWASP A10:2021",
     "Review outbound-request code; allow-list destinations you control"],
    ["INJ-6", "CSRF protection on state-changing requests", "High",
     "OWASP ASVS 4.2",
     "Verify anti-CSRF tokens / SameSite in your forms"],
])

# ---- Data protection & privacy ----
data = pad([
    ["DAT-1", "Encrypt sensitive data at rest (DB, backups, citizen PII)", "Critical",
     "NIST 800-53 SC-28",
     "Confirm encryption settings on your databases & backups"],
    ["DAT-2", "Minimize and classify personal data collected", "High",
     "Privacy-by-design",
     "Review data inventory for systems you operate"],
    ["DAT-3", "Mask/redact sensitive data in logs & error messages", "High",
     "OWASP ASVS 8.3",
     "Review your logging config and error handlers"],
    ["DAT-4", "Secure key management (no hardcoded secrets)", "Critical",
     "OWASP ASVS 6.4",
     "Scan your repo for secrets; move to a vault / secret manager"],
    ["DAT-5", "Defined data retention & secure deletion policy", "Medium",
     "NIST 800-53 SI-12",
     "Confirm retention jobs in systems you control"],
])

# ---- Infrastructure & config ----
infra = pad([
    ["INF-1", "Patch OS, web server, frameworks & libraries promptly", "Critical",
     "OWASP A06:2021",
     "Maintain a patch SLA; track via your asset/patch inventory"],
    ["INF-2", "Track and remediate vulnerable dependencies (SCA)", "High",
     "OWASP A06:2021",
     "Run SCA (e.g., dependency audit) in your own CI pipeline"],
    ["INF-3", "Disable directory listing & default/sample pages", "Medium",
     "CIS web server benchmark",
     "Review your web server config"],
    ["INF-4", "Harden server config to CIS Benchmark baseline", "High",
     "CIS Benchmarks",
     "Run CIS-CAT or equivalent against your own hosts"],
    ["INF-5", "WAF / reverse proxy in front of public apps", "Medium",
     "NIST 800-53 SC-7",
     "Confirm WAF policy active on your edge"],
    ["INF-6", "Segment networks; restrict DB to app tier only", "High",
     "NIST 800-53 SC-7",
     "Review security-group / firewall rules you manage"],
    ["INF-7", "Secure DNS (DNSSEC) and registrar lock", "Medium",
     "NIST SP 800-81",
     "Confirm DNSSEC & lock with your registrar"],
])

# ---- Logging, monitoring, response ----
mon = pad([
    ["MON-1", "Centralized, tamper-resistant audit logging", "High",
     "OWASP A09:2021, ASVS 7",
     "Confirm log shipping & retention in your SIEM"],
    ["MON-2", "Alerting on auth failures, privilege changes, anomalies", "High",
     "NIST 800-53 AU-6",
     "Review alert rules in your monitoring stack"],
    ["MON-3", "Documented & tested incident response plan", "High",
     "NIST 800-61",
     "Run a tabletop exercise for your team"],
    ["MON-4", "Regular, tested, offline backups (ransomware-resilient)", "Critical",
     "NIST CSF PR.IP-4",
     "Verify restore drills for systems you operate"],
    ["MON-5", "Time-synced (NTP) logs for forensics", "Low",
     "NIST 800-53 AU-8",
     "Confirm NTP across your hosts"],
])

# ---- Governance & process ----
gov = pad([
    ["GOV-1", "Published vulnerability disclosure policy & security contact", "High",
     "ISO 29147, security.txt",
     "Publish /.well-known/security.txt on your domain"],
    ["GOV-2", "Periodic authorized pentest / security review", "High",
     "NIST 800-53 CA-8",
     "Schedule with signed rules of engagement for your assets"],
    ["GOV-3", "Secure SDLC: security review in CI & code review", "Medium",
     "OWASP SAMM",
     "Embed SAST/SCA gates in your pipeline"],
    ["GOV-4", "Third-party / vendor security assessment", "Medium",
     "NIST 800-53 SA-9",
     "Review contracts & assessments for your vendors"],
    ["GOV-5", "Security awareness training for staff", "Medium",
     "NIST 800-53 AT-2",
     "Track completion for your team"],
    ["GOV-6", "Asset inventory of all internet-facing services", "High",
     "CIS Control 1",
     "Maintain an inventory of assets you own"],
])

domains = [
    ("Transport & TLS", "Encryption in transit for all citizen-facing traffic.", tls),
    ("HTTP Security Headers", "Browser-enforced hardening via response headers.", hdr),
    ("Authentication & Session", "Verifying identity and protecting sessions.", authn),
    ("Access Control", "Ensuring users only reach what they are permitted to.", authz),
    ("Input & Injection", "Treating all input as untrusted.", inj),
    ("Data Protection", "Safeguarding citizen data and secrets.", data),
    ("Infrastructure & Config", "Hardening the platform the app runs on.", infra),
    ("Logging & Response", "Detecting and responding to incidents.", mon),
    ("Governance & Process", "Sustaining security over time.", gov),
]

for title, intro, rows in domains:
    sheet(title, intro, CHECK_HEADERS, rows, CHECK_WIDTHS,
          CHECK_PRIORITY_COL, CHECK_CENTER)

# ======================================================================
# Scorecard sheet (summary with formulas)
# ======================================================================
sc = wb.create_sheet("Scorecard")
sc.sheet_view.showGridLines = False
sc["A1"] = "Remediation Scorecard"
sc["A1"].font = TITLE_FONT
sc["A2"] = ("Auto-counts controls per domain. Fill the Status column on each tab "
            "(Pass / Fail / N/A / In progress) to populate the Pass count.")
sc["A2"].font = SUB_FONT
sc["A2"].alignment = WRAP
sc.merge_cells("A2:E2")

sc_headers = ["Domain", "Total controls", "Marked 'Pass'", "% Complete"]
sc_rows = []
for title, _intro, rows in domains:
    total = len(rows)
    # Status is column F (6) on each domain sheet, body starts row 5
    last = 4 + total
    pass_formula = f"=COUNTIF('{title}'!F5:F{last},\"Pass\")"
    pct_formula = None  # set after, needs row ref
    sc_rows.append([title, total, pass_formula, None])

start = 4
write_table(sc, sc_headers, sc_rows, start_row=start,
            widths=[28, 16, 16, 14], priority_col=None, center_cols={2, 3, 4})
# add percentage formulas referencing each row
for i, _ in enumerate(sc_rows):
    r = start + 1 + i
    sc.cell(row=r, column=4, value=f"=IF(B{r}=0,0,C{r}/B{r})")
    sc.cell(row=r, column=4).number_format = "0%"
# totals row
tot_r = start + 1 + len(sc_rows)
sc.cell(row=tot_r, column=1, value="TOTAL").font = Font(bold=True)
sc.cell(row=tot_r, column=2, value=f"=SUM(B{start+1}:B{tot_r-1})").font = Font(bold=True)
sc.cell(row=tot_r, column=3, value=f"=SUM(C{start+1}:C{tot_r-1})").font = Font(bold=True)
sc.cell(row=tot_r, column=4, value=f"=IF(B{tot_r}=0,0,C{tot_r}/B{tot_r})")
sc.cell(row=tot_r, column=4).number_format = "0%"
sc.cell(row=tot_r, column=4).font = Font(bold=True)
for c in range(1, 5):
    cell = sc.cell(row=tot_r, column=c)
    cell.fill = PatternFill("solid", fgColor="D9E1F2")
    cell.border = BORDER
    if c in (2, 3, 4):
        cell.alignment = CENTER

out = "/home/user/youtube/Nepal_Gov_Web_Security_Checklist.xlsx"
wb.save(out)
print("Saved:", out)
print("Sheets:", wb.sheetnames)
total_controls = sum(len(r) for _, _, r in domains)
print("Total controls:", total_controls)
