package grc.dpdp

import rego.v1

# India Digital Personal Data Protection (DPDP) Act, 2023 Policy-as-Code Rules

default compliant := false

compliant if {
	count(findings) == 0
}

restricted_countries := {"KP", "IR", "SY"}

# DPDP Section 6: Explicit Consent for Personal Data Processing
findings contains finding if {
	input.contains_personal_data == true
	not input.consent_recorded
	finding := {
		"rule_id": "DPDP-SEC-06-CONSENT",
		"framework": "DPDP Act 2023",
		"control": "Section 6 - Free, Specific, Informed Consent",
		"severity": "CRITICAL",
		"message": "Dataset contains personal data without a verifiable consent record.",
		"remediation": "Capture and link an auditable, purpose-specific Consent Artifact before processing.",
	}
}

# DPDP Section 4 & 5: Purpose Limitation & Notice
findings contains finding if {
	input.contains_personal_data == true
	not input.purpose_limitation_documented
	finding := {
		"rule_id": "DPDP-SEC-05-NOTICE",
		"framework": "DPDP Act 2023",
		"control": "Section 5 - Privacy Notice & Purpose Limitation",
		"severity": "HIGH",
		"message": "Processing purpose and itemized privacy notice are not documented.",
		"remediation": "Document the lawful purpose and link an itemized privacy notice in metadata.",
	}
}

# DPDP Section 8(5): Reasonable Security Safeguards (Encryption at Rest)
findings contains finding if {
	input.contains_personal_data == true
	not input.encryption_at_rest
	finding := {
		"rule_id": "DPDP-SEC-08-5-REST",
		"framework": "DPDP Act 2023",
		"control": "Section 8(5) - Reasonable Security Safeguards",
		"severity": "CRITICAL",
		"message": "Personal data store lacks encryption at rest.",
		"remediation": "Enable AES-256 encryption at rest with managed KMS keys.",
	}
}

# DPDP Section 8(5): Encryption in Transit
findings contains finding if {
	input.contains_personal_data == true
	not input.encryption_in_transit
	finding := {
		"rule_id": "DPDP-SEC-08-5-TRANSIT",
		"framework": "DPDP Act 2023",
		"control": "Section 8(5) - Transmission Safeguards",
		"severity": "HIGH",
		"message": "Data pipelines or APIs lack TLS encryption in transit.",
		"remediation": "Enforce TLS 1.2+ / mTLS on all ingestion and query endpoints.",
	}
}

# DPDP Section 8(7): Storage Limitation & Erasure
findings contains finding if {
	input.contains_personal_data == true
	not has_valid_retention
	finding := {
		"rule_id": "DPDP-SEC-08-7-RETENTION",
		"framework": "DPDP Act 2023",
		"control": "Section 8(7) - Data Retention & Erasure",
		"severity": "HIGH",
		"message": sprintf("Retention policy invalid or excessive (retention_days=%v). Must be 1-365 days unless legally exempted.", [object.get(input, "retention_days", "unset")]),
		"remediation": "Configure automated TTL/purge schedules <= 365 days or document statutory legal hold.",
	}
}

has_valid_retention if {
	is_number(input.retention_days)
	input.retention_days > 0
	input.retention_days <= 365
}

has_valid_retention if {
	is_number(input.retention_days)
	input.retention_days > 365
	input.legal_hold_exemption == true
}

# DPDP Section 8(6): Breach Notification SLA Readiness
findings contains finding if {
	input.contains_personal_data == true
	not has_valid_breach_sla
	finding := {
		"rule_id": "DPDP-SEC-08-6-BREACH",
		"framework": "DPDP Act 2023",
		"control": "Section 8(6) - Data Breach Intimation",
		"severity": "HIGH",
		"message": sprintf("Breach notification SLA (%v hrs) is missing or exceeds 72 hours.", [object.get(input, "breach_notification_sla_hours", "unset")]),
		"remediation": "Define an incident SLA <= 72 hours (6 hours for CERT-In reportable cyber incidents).",
	}
}

has_valid_breach_sla if {
	is_number(input.breach_notification_sla_hours)
	input.breach_notification_sla_hours > 0
	input.breach_notification_sla_hours <= 72
}

# DPDP Section 9: Processing of Children's Personal Data
findings contains finding if {
	input.processes_childrens_data == true
	not input.verifiable_parental_consent
	finding := {
		"rule_id": "DPDP-SEC-09-CHILDREN",
		"framework": "DPDP Act 2023",
		"control": "Section 9 - Verifiable Parental Consent",
		"severity": "CRITICAL",
		"message": "Children's personal data is processed without verifiable parental consent.",
		"remediation": "Implement age-gating and verifiable guardian consent before ingestion.",
	}
}

findings contains finding if {
	input.processes_childrens_data == true
	not input.behavioral_tracking_disabled
	finding := {
		"rule_id": "DPDP-SEC-09-TRACKING",
		"framework": "DPDP Act 2023",
		"control": "Section 9(3) - Prohibition on Behavioral Monitoring of Children",
		"severity": "CRITICAL",
		"message": "Behavioral tracking or targeted advertising is not disabled for children's data.",
		"remediation": "Disable profiling, behavioral tracking, and targeted ads for minor accounts.",
	}
}

# DPDP Section 16: Cross-Border Data Transfers
findings contains finding if {
	input.contains_personal_data == true
	residency := object.get(input, "data_residency", "")
	residency != "IN"
	residency in restricted_countries
	finding := {
		"rule_id": "DPDP-SEC-16-RESTRICTED",
		"framework": "DPDP Act 2023",
		"control": "Section 16 - Cross-Border Transfer Restriction",
		"severity": "CRITICAL",
		"message": sprintf("Data residency '%s' is in a restricted transfer jurisdiction.", [residency]),
		"remediation": "Migrate personal data storage to an approved region (e.g., India - IN).",
	}
}

findings contains finding if {
	input.contains_personal_data == true
	residency := object.get(input, "data_residency", "")
	residency != "IN"
	not residency in restricted_countries
	not input.cross_border_approved
	finding := {
		"rule_id": "DPDP-SEC-16-XBORDER",
		"framework": "DPDP Act 2023",
		"control": "Section 16 - Cross-Border Transfer Approval",
		"severity": "MEDIUM",
		"message": sprintf("Data hosted outside India ('%s') lacks documented cross-border transfer approval.", [residency]),
		"remediation": "Complete cross-border transfer assessment or localize storage to India (IN).",
	}
}

# DPDP Section 10: Significant Data Fiduciary (SDF) Obligations
findings contains finding if {
	object.get(input, "data_fiduciary_tier", "") == "Significant"
	not input.dpo_appointed
	finding := {
		"rule_id": "DPDP-SEC-10-DPO",
		"framework": "DPDP Act 2023",
		"control": "Section 10 - Significant Data Fiduciary DPO",
		"severity": "HIGH",
		"message": "Significant Data Fiduciary lacks an India-based Data Protection Officer (DPO).",
		"remediation": "Appoint and register an India-resident DPO in system ownership metadata.",
	}
}

violations contains msg if {
	some f in findings
	msg := sprintf("[%s] %s", [f.rule_id, f.message])
}

summary := {
	"framework": "DPDP Act 2023",
	"compliant": compliant,
	"violation_count": count(findings),
	"findings": findings,
	"violations": violations,
}
