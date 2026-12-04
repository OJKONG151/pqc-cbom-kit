# Client PQC & CBOM Discovery Intake Form (10 Questions)

*Completed during Days 1–3 before the 3-week assessment clock begins.*

1. **Primary Compliance Driver:** Which framework matters most for this engagement? *(PCI DSS v4.0.1 Req. 12.3.3, NSA CNSA 2.0, EU DORA, NY DFS, or customer enterprise RFPs)*
2. **Data Confidentiality Shelf-Life:** How long must intercepted/stored sensitive data remain confidential? *(Ephemeral <1 yr / Medium 1–5 yrs / Long 5–10+ yrs)*
3. **In-Scope Repositories (Up to Cap):** List the exact Git repositories and primary languages (e.g., TS/Node, Java, Python, Go, Ruby).
4. **Public TLS Endpoints:** List all external domains/ports handling API, web, VPN, or partner traffic.
5. **CDN / WAF Origin IPs (Critical):** For any domain fronted by Cloudflare, CloudFront, Fastly, or Akamai, provide direct origin IPs or arrange internal VPC execution of `tls_pqc_probe.py` to test for CDN-to-origin PQC fallback gaps.
6. **Certificate Lifecycle Automation:** Are public TLS certificates renewed via ACME/automated CLM or manually ahead of the March 15, 2027 100-day cap?
7. **Cloud Accounts & Regions:** Which AWS/GCP/Azure accounts and regions host production KMS keys, ACM/Key Vault certs, or API Gateways?
8. **Hardware Security Modules (HSMs) & On-Prem PKI:** Are any signing/encryption keys stored in dedicated HSMs (Thales, Entrust, CloudHSM) or internal Microsoft ADCS / EJBCA CAs?
9. **Path Redaction Preference:** Should our local scan kit hash internal file paths (`REDACT_PATHS=true`) before exporting `cbom-sanitized.json`?
10. **Critical Third-Party Vendors:** List the top 5–10 external SaaS/API/payment providers handling sensitive payloads so we can populate the Vendor Exposure Log.
