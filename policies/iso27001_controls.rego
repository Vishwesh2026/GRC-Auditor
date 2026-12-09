package grc.iso27001

import rego.v1

# ISO/IEC 27001:2022 Annex A Technical & Governance Controls

default compliant := false

compliant if {
	count(findings) == 0
}

valid_classifications := {"Public", "Internal", "Confidential", "Restricted"}
weak_ciphers := {"DES", "3DES", "RC4", "MD5", "SHA1", "NONE"}
non_prod_envs := {"dev", "development", "staging", "test", "qa", "uat"}

# Annex A.5.12 & A.5.13: Information Classification & Labelling
findings contains finding if {
	cls := object.get(input, "data_classification", "")
	not cls in valid_classifications
	finding := {
		"rule_id": "ISO-A.5.12-CLASS",
		"framework": "ISO/IEC 27001:2022",
		"control": "A.5.12 - Classification of Information",
		"severity": "MEDIUM",
		"message": sprintf("Missing or invalid data classification '%s'.", [cls]),
		"remediation": "Classify dataset as Public, Internal, Confidential, or Restricted.",
	}
}

findings contains finding if {
	is_sensitive_data
	cls := object.get(input, "data_classification", "")
	cls in {"Public", "Internal"}
	finding := {
		"rule_id": "ISO-A.5.12-MISMATCH",
		"framework": "ISO/IEC 27001:2022",
		"control": "A.5.12 - Sensitive Data Misclassification",
		"severity": "HIGH",
		"message": sprintf("Personal/PII dataset is misclassified as '%s'.", [cls]),
		"remediation": "Reclassify dataset to Confidential or Restricted and restrict access.",
	}
}

is_sensitive_data if {
	input.contains_personal_data == true
}

is_sensitive_data if {
	input.pii_detected == true
}

# Annex A.8.24: Use of Cryptography
findings contains finding if {
	not input.encryption_at_rest
	finding := {
		"rule_id": "ISO-A.8.24-AT-REST",
		"framework": "ISO/IEC 27001:2022",
		"control": "A.8.24 - Use of Cryptography (At Rest)",
		"severity": "CRITICAL",
		"message": "Storage asset does not have encryption at rest enabled.",
		"remediation": "Enable strong disk/object encryption (AES-256-GCM or ChaCha20-Poly1305).",
	}
}

findings contains finding if {
	alg := upper(object.get(input, "encryption_algorithm", ""))
	alg != ""
	alg in weak_ciphers
	finding := {
		"rule_id": "ISO-A.8.24-WEAK-CIPHER",
		"framework": "ISO/IEC 27001:2022",
		"control": "A.8.24 - Cryptographic Strength",
		"severity": "HIGH",
		"message": sprintf("Deprecated or weak cryptographic algorithm '%s' configured.", [alg]),
		"remediation": "Upgrade cryptographic cipher to AES-256 or TLS 1.3.",
	}
}

# Annex A.5.15 & A.8.5: Access Control & Secure Authentication
findings contains finding if {
	input.public_access_enabled == true
	is_sensitive_data
	finding := {
		"rule_id": "ISO-A.5.15-PUBLIC",
		"framework": "ISO/IEC 27001:2022",
		"control": "A.5.15 - Access Control",
		"severity": "CRITICAL",
		"message": "Public network access is enabled on a sensitive/PII data store.",
		"remediation": "Disable public ingress immediately and place behind private VPC/Zero-Trust proxy.",
	}
}

findings contains finding if {
	not input.rbac_enabled
	finding := {
		"rule_id": "ISO-A.5.15-RBAC",
		"framework": "ISO/IEC 27001:2022",
		"control": "A.5.15 - Least Privilege RBAC",
		"severity": "HIGH",
		"message": "Role-Based Access Control (RBAC) is not enforced on this asset.",
		"remediation": "Enforce least-privilege RBAC policies mapped to identity groups.",
	}
}

findings contains finding if {
	not input.mfa_enforced
	finding := {
		"rule_id": "ISO-A.8.5-MFA",
		"framework": "ISO/IEC 27001:2022",
		"control": "A.8.5 - Secure Authentication (MFA)",
		"severity": "HIGH",
		"message": "Multi-Factor Authentication (MFA) is not enforced for administrative/data access.",
		"remediation": "Require phishing-resistant MFA for all human and privileged access.",
	}
}

# Annex A.8.15: Logging
findings contains finding if {
	not input.audit_logging_enabled
	finding := {
		"rule_id": "ISO-A.8.15-LOGGING",
		"framework": "ISO/IEC 27001:2022",
		"control": "A.8.15 - Event Logging",
		"severity": "HIGH",
		"message": "Immutable audit logging is disabled for data access events.",
		"remediation": "Enable tamper-evident access logging and ship logs to central SIEM.",
	}
}

findings contains finding if {
	input.audit_logging_enabled == true
	log_days := object.get(input, "log_retention_days", 0)
	log_days < 180
	finding := {
		"rule_id": "ISO-A.8.15-LOG-RETENTION",
		"framework": "ISO/IEC 27001:2022",
		"control": "A.8.15 - Audit Log Retention",
		"severity": "MEDIUM",
		"message": sprintf("Audit log retention (%v days) is below the 180-day minimum baseline.", [log_days]),
		"remediation": "Increase immutable audit log retention to at least 180 days.",
	}
}

# Annex A.8.13: Information Backup
findings contains finding if {
	object.get(input, "criticality", "") in {"High", "Critical"}
	not input.backup_enabled
	finding := {
		"rule_id": "ISO-A.8.13-BACKUP",
		"framework": "ISO/IEC 27001:2022",
		"control": "A.8.13 - Information Backup",
		"severity": "HIGH",
		"message": "High/Critical asset lacks automated backup configuration.",
		"remediation": "Enable automated, encrypted backups with periodic restore testing.",
	}
}

# Annex A.8.11: Data Masking in Non-Production
findings contains finding if {
	is_sensitive_data
	lower(object.get(input, "environment", "")) in non_prod_envs
	not input.pii_masking_enabled
	finding := {
		"rule_id": "ISO-A.8.11-MASKING",
		"framework": "ISO/IEC 27001:2022",
		"control": "A.8.11 - Data Masking",
		"severity": "CRITICAL",
		"message": "Unmasked PII/personal data detected in a non-production environment.",
		"remediation": "Apply Presidio anonymization/pseudonymization before seeding non-prod datasets.",
	}
}

# Annex A.5.19: Information Security in Supplier Relationships
findings contains finding if {
	input.third_party_shared == true
	not input.vendor_dpa_signed
	finding := {
		"rule_id": "ISO-A.5.19-SUPPLIER",
		"framework": "ISO/IEC 27001:2022",
		"control": "A.5.19 - Supplier Security & DPA",
		"severity": "HIGH",
		"message": "Data is shared with a third-party vendor without a signed Data Processing Agreement (DPA).",
		"remediation": "Execute a binding DPA with security SLAs before sharing data externally.",
	}
}

violations contains msg if {
	some f in findings
	msg := sprintf("[%s] %s", [f.rule_id, f.message])
}

summary := {
	"framework": "ISO/IEC 27001:2022",
	"compliant": compliant,
	"violation_count": count(findings),
	"findings": findings,
	"violations": violations,
}
