#!/usr/bin/env python3
"""
Seed script to populate the database with built-in prompts.
Run this after setup_postgres.sh to add the default prompt library.
"""

import os
import uuid
from datetime import datetime

# Set environment variables if not already set
os.environ.setdefault('POSTGRES_HOST', 'localhost')
os.environ.setdefault('POSTGRES_PORT', '5432')
os.environ.setdefault('POSTGRES_DB', 'kali_mcp')
os.environ.setdefault('POSTGRES_USER', 'kali')
os.environ.setdefault('POSTGRES_PASSWORD', 'kali')

from database import init_db, PromptDB, get_cursor

# ==================== BUILT-IN PROMPTS ====================

BUILTIN_PROMPTS = [
    {
        "prompt_id": "recon_comprehensive",
        "name": "Comprehensive Reconnaissance",
        "category": "reconnaissance",
        "description": "Full reconnaissance workflow including passive OSINT, active scanning, and deep enumeration. Best for initial target assessment.",
        "difficulty": "intermediate",
        "estimated_time": "45-90 minutes",
        "variables": ["target", "constraints"],
        "tags": ["osint", "scanning", "enumeration", "passive", "active"],
        "prompt_template": """You are conducting a comprehensive reconnaissance assessment against {target}.

Follow this 3-phase approach:

## Phase 1: Passive Reconnaissance (No direct target contact)
1. WHOIS lookup and domain registration info
2. DNS enumeration (subdomains, mail servers, name servers)
3. Search engine reconnaissance (Google dorks)
4. Certificate transparency logs
5. Wayback Machine historical analysis
6. Social media and public exposure

## Phase 2: Active Scanning
1. Host discovery and ping sweeps
2. Port scanning (TCP SYN scan of top 1000 ports first)
3. Service version detection on open ports
4. OS fingerprinting
5. Script scanning for common vulnerabilities

## Phase 3: Deep Enumeration
1. Web technology fingerprinting
2. Directory and file enumeration
3. Virtual host discovery
4. API endpoint discovery
5. SSL/TLS configuration analysis

Constraints: {constraints}

For each phase, explain what you're doing before executing commands. Document all findings systematically."""
    },
    {
        "prompt_id": "recon_stealth",
        "name": "Stealth Reconnaissance",
        "category": "reconnaissance",
        "description": "Low-noise reconnaissance using passive techniques and rate-limited scans to avoid detection.",
        "difficulty": "advanced",
        "estimated_time": "2-4 hours",
        "variables": ["target"],
        "tags": ["stealth", "evasion", "passive", "slow"],
        "prompt_template": """You are conducting a STEALTH reconnaissance assessment against {target}.

CRITICAL: Minimize detection risk. Use these techniques:

## Allowed Techniques:
- Passive DNS lookups (no direct queries to target DNS)
- Certificate transparency log searches
- Search engine reconnaissance
- Rate-limited port scans (--scan-delay 1000ms minimum)
- Randomized scan order
- Decoy scans where applicable

## Forbidden Techniques:
- Aggressive scanning (-T4, -T5)
- Vulnerability scanners (nikto, nuclei in aggressive mode)
- Brute-forcing
- Large wordlist directory enumeration
- Rapid sequential requests

## Approach:
1. Start with completely passive OSINT (30+ minutes)
2. Validate findings before active scanning
3. Use minimal, targeted active scans
4. Space out all requests
5. Monitor for signs of detection

Document everything including timing and request counts."""
    },
    {
        "prompt_id": "recon_quick",
        "name": "Quick Port Scan",
        "category": "reconnaissance",
        "description": "Fast triage scan of top 1000 ports with service detection. Good for quick assessment.",
        "difficulty": "beginner",
        "estimated_time": "5-10 minutes",
        "variables": ["target"],
        "tags": ["quick", "ports", "triage"],
        "prompt_template": """Perform a quick reconnaissance scan of {target}.

Steps:
1. Scan top 1000 TCP ports with service detection
2. Identify the operating system if possible
3. Note any interesting or unusual services
4. Summarize findings

Keep this scan fast - we just need a quick overview of what's exposed."""
    },
    {
        "prompt_id": "web_owasp",
        "name": "OWASP Top 10 Assessment",
        "category": "web",
        "description": "Systematic testing for OWASP Top 10 2021 vulnerabilities including injection, authentication, and access control issues.",
        "difficulty": "intermediate",
        "estimated_time": "2-4 hours",
        "variables": ["target"],
        "tags": ["owasp", "web", "injection", "xss", "sqli"],
        "prompt_template": """You are conducting an OWASP Top 10 (2021) assessment against {target}.

Test each category systematically:

## A01:2021 – Broken Access Control
- Test for IDOR vulnerabilities
- Check horizontal/vertical privilege escalation
- Test forced browsing to restricted pages
- Verify JWT/session token handling

## A02:2021 – Cryptographic Failures
- Check for sensitive data in URLs
- Verify HTTPS configuration
- Test for weak ciphers
- Check password storage indicators

## A03:2021 – Injection
- SQL injection testing (error-based, blind, time-based)
- Command injection where applicable
- LDAP injection if relevant
- XPath injection

## A04:2021 – Insecure Design
- Test business logic flaws
- Check rate limiting
- Verify input validation

## A05:2021 – Security Misconfiguration
- Default credentials check
- Directory listing
- Error message information disclosure
- Unnecessary features enabled

## A06:2021 – Vulnerable Components
- Identify frameworks and versions
- Check for known CVEs
- Test outdated libraries

## A07:2021 – Authentication Failures
- Password policy testing
- Session management
- Brute force protection
- Multi-factor bypass attempts

## A08:2021 – Software and Data Integrity
- Check for unsigned updates
- CI/CD security
- Deserialization issues

## A09:2021 – Security Logging Failures
- Test if actions are logged
- Check for log injection

## A10:2021 – SSRF
- Test URL parameters for SSRF
- Check webhook functionality

Document all findings with severity ratings and proof-of-concept evidence."""
    },
    {
        "prompt_id": "web_quick",
        "name": "Quick Web Check",
        "category": "web",
        "description": "Fast web security check covering headers, exposed files, and obvious vulnerabilities.",
        "difficulty": "beginner",
        "estimated_time": "10-15 minutes",
        "variables": ["target"],
        "tags": ["quick", "web", "headers"],
        "prompt_template": """Perform a quick web security check on {target}.

Check these items:
1. Security headers (CSP, X-Frame-Options, HSTS, etc.)
2. Exposed sensitive files (robots.txt, .git, .env, backup files)
3. Default/test pages
4. Basic injection points in obvious parameters
5. Cookie security flags

This is a quick check - focus on low-hanging fruit only."""
    },
    {
        "prompt_id": "web_validation",
        "name": "Vulnerability Validation",
        "category": "web",
        "description": "Validate and document a reported vulnerability with proof-of-concept.",
        "difficulty": "intermediate",
        "estimated_time": "30-60 minutes",
        "variables": ["target", "vulnerability_type", "location", "source"],
        "tags": ["validation", "poc", "verification"],
        "prompt_template": """Validate the following reported vulnerability:

Target: {target}
Vulnerability Type: {vulnerability_type}
Reported Location: {location}
Source: {source}

## Validation Steps:
1. Confirm the vulnerability exists
2. Determine the exact conditions required to trigger it
3. Create a clean proof-of-concept
4. Assess actual impact and exploitability
5. Identify any mitigating factors
6. Determine CVSS score

## Deliverables:
- Confirmed/Not Confirmed status
- Step-by-step reproduction instructions
- Screenshot or evidence
- Impact assessment
- Recommended remediation"""
    },
    {
        "prompt_id": "api_security",
        "name": "API Security Assessment",
        "category": "api",
        "description": "Comprehensive API security testing following OWASP API Security Top 10 2023.",
        "difficulty": "advanced",
        "estimated_time": "3-6 hours",
        "variables": ["target"],
        "tags": ["api", "rest", "graphql", "owasp"],
        "prompt_template": """Conduct an API security assessment against {target}.

## Discovery Phase
1. Identify all API endpoints
2. Document authentication mechanisms
3. Map API versioning
4. Identify API documentation (Swagger/OpenAPI)

## OWASP API Security Top 10 (2023) Testing

### API1:2023 - Broken Object Level Authorization
- Test IDOR in all object references
- Check authorization for each endpoint

### API2:2023 - Broken Authentication
- Test authentication bypass
- Check token handling
- Session management issues

### API3:2023 - Broken Object Property Level Authorization
- Mass assignment testing
- Excessive data exposure

### API4:2023 - Unrestricted Resource Consumption
- Rate limiting tests
- Pagination abuse
- Resource exhaustion

### API5:2023 - Broken Function Level Authorization
- Admin function access
- Privilege escalation

### API6:2023 - Unrestricted Access to Sensitive Business Flows
- Business logic abuse
- Automation abuse

### API7:2023 - Server Side Request Forgery
- SSRF in URL parameters
- Webhook abuse

### API8:2023 - Security Misconfiguration
- CORS misconfigurations
- Verbose errors
- Default settings

### API9:2023 - Improper Inventory Management
- Deprecated endpoints
- Debug endpoints
- Shadow APIs

### API10:2023 - Unsafe Consumption of APIs
- Third-party API trust
- Data validation

Document all endpoints tested and findings."""
    },
    {
        "prompt_id": "network_internal",
        "name": "Internal Network Assessment",
        "category": "network",
        "description": "Internal network penetration test covering discovery, enumeration, and lateral movement.",
        "difficulty": "advanced",
        "estimated_time": "4-8 hours",
        "variables": ["target", "username", "domain"],
        "tags": ["internal", "network", "ad", "lateral-movement"],
        "prompt_template": """Conduct an internal network penetration test.

Network Range: {target}
Domain User (if available): {username}
Domain: {domain}

## Phase 1: Network Discovery
- Host discovery across subnets
- Service enumeration
- Network topology mapping

## Phase 2: Service Enumeration
- SMB enumeration
- LDAP queries
- DNS zone transfers
- SNMP community strings

## Phase 3: Vulnerability Assessment
- Missing patches
- Default credentials
- Misconfigurations

## Phase 4: Active Directory Assessment
- Domain enumeration
- Trust relationships
- GPO analysis
- Kerberos attacks (AS-REP roasting, Kerberoasting)
- ACL abuse paths

## Phase 5: Lateral Movement (if permitted)
- Pass-the-hash opportunities
- Token impersonation
- Credential harvesting

Document the attack path and all findings with remediation priorities."""
    },
    {
        "prompt_id": "network_external",
        "name": "External Perimeter Assessment",
        "category": "network",
        "description": "External perimeter security assessment of internet-facing assets.",
        "difficulty": "intermediate",
        "estimated_time": "2-4 hours",
        "variables": ["target", "scope"],
        "tags": ["external", "perimeter", "internet-facing"],
        "prompt_template": """Conduct an external perimeter assessment.

Target: {target}
Scope: {scope}

## Asset Discovery
1. DNS enumeration (subdomains, mail servers)
2. IP range identification
3. Cloud asset discovery
4. Certificate transparency search

## Port Scanning
1. Full TCP port scan of discovered assets
2. Top UDP ports
3. Service version detection

## Service Analysis
1. Web application fingerprinting
2. Email security (SPF, DKIM, DMARC)
3. VPN endpoint identification
4. Remote access services

## Vulnerability Assessment
1. Known CVE identification
2. Default credentials
3. SSL/TLS issues
4. Exposed management interfaces

Prioritize findings by exploitability and impact."""
    },
    {
        "prompt_id": "wireless_assessment",
        "name": "Wireless Network Assessment",
        "category": "wireless",
        "description": "Wireless security assessment covering discovery, encryption analysis, and attack testing.",
        "difficulty": "advanced",
        "estimated_time": "2-4 hours",
        "variables": ["target"],
        "tags": ["wireless", "wifi", "wpa2", "wpa3"],
        "prompt_template": """Conduct a wireless network security assessment.

Target SSID/Network: {target}

## Phase 1: Wireless Discovery
- Identify all wireless networks in range
- Document encryption types
- Identify hidden networks
- Map access point locations

## Phase 2: Network Analysis
- WPA2/WPA3 configuration review
- WPS status check
- Client enumeration
- Signal strength analysis

## Phase 3: Security Testing
- Handshake capture (WPA2)
- PMKID attack attempts
- Evil twin feasibility
- Deauthentication resilience
- WPS PIN testing (if enabled)

## Phase 4: Enterprise-Specific (if WPA-Enterprise)
- EAP type identification
- Certificate validation testing
- Identity harvesting
- Rogue AP attacks

IMPORTANT: Only test networks you have explicit authorization for.

Document all findings with risk ratings."""
    },
    {
        "prompt_id": "social_recon",
        "name": "Social Engineering Reconnaissance",
        "category": "social",
        "description": "OSINT gathering for social engineering assessment including organizational and personnel research.",
        "difficulty": "intermediate",
        "estimated_time": "2-4 hours",
        "variables": ["target"],
        "tags": ["osint", "social-engineering", "phishing", "recon"],
        "prompt_template": """Conduct social engineering reconnaissance for {target}.

## Phase 1: Organizational OSINT
- Company structure and hierarchy
- Recent news and press releases
- Job postings (technology stack hints)
- Business relationships and vendors
- Physical locations

## Phase 2: Personnel Research
- Key personnel identification
- Email format discovery
- Professional social media (LinkedIn)
- Conference presentations
- Published documents

## Phase 3: Technical OSINT
- Email addresses and formats
- Username patterns
- Leaked credentials (check breach databases)
- Document metadata
- Technology stack indicators

## Phase 4: Physical Security Indicators
- Office locations and layout hints
- Badge/access systems mentioned
- Visitor policies
- Social media location data

## Deliverables
- Target list with contact info
- Email format confirmed
- Potential pretexts identified
- Technology/vendor relationships mapped

ETHICS NOTE: This is for authorized testing only. Do not contact targets without explicit scope approval."""
    },
    {
        "prompt_id": "custom_template",
        "name": "Custom Assessment Template",
        "category": "custom",
        "description": "A blank template for creating custom assessment prompts.",
        "difficulty": "intermediate",
        "estimated_time": "Variable",
        "variables": ["target", "scope", "constraints"],
        "tags": ["custom", "template"],
        "prompt_template": """Custom penetration test against {target}.

Scope: {scope}

Constraints: {constraints}

## Objectives
[Define your objectives here]

## Methodology
[Define your testing methodology]

## Out of Scope
[List any exclusions]

## Deliverables
[What outputs are expected]"""
    }
]


def seed_prompts():
    """Seed the database with built-in prompts."""
    print("Seeding built-in prompts...")
    
    created = 0
    skipped = 0
    
    for prompt_data in BUILTIN_PROMPTS:
        # Check if prompt already exists
        existing = PromptDB.get(prompt_data['prompt_id'])
        
        if existing:
            print(f"  ⏭️  Skipping '{prompt_data['name']}' (already exists)")
            skipped += 1
            continue
        
        try:
            PromptDB.create(
                prompt_id=prompt_data['prompt_id'],
                name=prompt_data['name'],
                category=prompt_data['category'],
                description=prompt_data['description'],
                prompt_template=prompt_data['prompt_template'],
                variables=prompt_data['variables'],
                tags=prompt_data['tags'],
                difficulty=prompt_data['difficulty'],
                estimated_time=prompt_data['estimated_time'],
                is_builtin=True
            )
            print(f"  ✅ Created '{prompt_data['name']}'")
            created += 1
        except Exception as e:
            print(f"  ❌ Error creating '{prompt_data['name']}': {e}")
    
    print(f"\nSummary: {created} created, {skipped} skipped")
    return created, skipped


if __name__ == '__main__':
    print("=" * 50)
    print("  MCP-Kali-Server Database Seeder")
    print("=" * 50)
    print()
    
    # Initialize database
    if not init_db():
        print("❌ Failed to connect to database")
        print("   Make sure PostgreSQL is running and credentials are correct")
        exit(1)
    
    print("✅ Database connected\n")
    
    # Seed prompts
    created, skipped = seed_prompts()
    
    print("\n" + "=" * 50)
    print("  Seeding Complete!")
    print("=" * 50)
