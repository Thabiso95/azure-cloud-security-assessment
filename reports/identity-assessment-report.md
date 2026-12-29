# Azure Identity Security Assessment Report

**Project:** Azure Cloud Security Assessment  
**Assessment ID:** AZ-IDENTITY-001  
**Assessment Type:** Identity and Access Security Review  
**Assessment Date:** 29 December 2026  
**Assessment Status:** Completed  
**Environment:** Synthetic Entra ID dataset

---

## 1. Executive Summary

An identity security assessment was conducted against a dataset containing 12 simulated Microsoft Entra ID user accounts.

The assessment identified 10 security findings across 6 accounts.

The findings relate to:

- Missing MFA registration.
- Privileged accounts without MFA.
- Inactive privileged accounts.
- Inactive guest accounts.

The results indicate potential weaknesses in identity protection, privileged account security and external account lifecycle management.

These findings require further investigation and remediation recommendations. They do not establish that any account has been compromised.

## 2. Assessment Scope

The assessment examined the following identity attributes:

- Account status (enabled or disabled).
- MFA registration status.
- Assigned directory role.
- Account type (Member or Guest).
- Days since last sign-in.

The assessment used synthetic CSV data and a Python-based detection script.

No live Microsoft Entra ID tenant was accessed.

## 3. Findings Summary

| Metric | Result |
|---|---:|
| Accounts assessed | 12 |
| Accounts with findings | 6 |
| Total findings | 10 |
| Accounts without findings | 6 |

### 3.1 Finding Distribution

| Finding | Count |
|---|---:|
| MFA_NOT_REGISTERED | 5 |
| PRIVILEGED_ACCOUNT_WITHOUT_MFA | 3 |
| INACTIVE_GUEST_ACCOUNT | 1 |
| INACTIVE_PRIVILEGED_ACCOUNT | 1 |
| **Total** | **10** |

Privileged accounts without MFA registration are a subset of accounts with missing MFA registration; these findings overlap and must not be added together as unique affected accounts

Note: Some accounts generate multiple findings because more than one detection rule applies.

## 4. Detailed Findings

### Finding AZ-001: Missing MFA Registration

**Affected accounts:** U002, U004, U006, U007, U012

**Observation:**

Five enabled accounts did not have MFA registration recorded in the supplied dataset.

**Security Risk:**

Accounts without registered MFA may have weaker protection against credential-based attacks.

**Recommendation:**

Investigate MFA registration and enforcement status. Prioritise privileged accounts and verify that appropriate authentication methods and policies are in place.

### Finding AZ-002: Privileged Accounts Without MFA

**Affected accounts:** U004, U007, U012

**Observation:**

Three enabled accounts assigned privileged directory roles did not have MFA registration recorded.

**Security Risk:**

Compromise of privileged accounts could expose sensitive directory operations and administrative functions.

**Recommendation:**

Prioritise these accounts for investigation. Verify their ownership, business justification, authentication configuration and MFA enforcement.

### Finding AZ-003: Inactive Privileged Account

**Affected account:** U009

**Observation:**

A Global Administrator account had no recorded sign-in activity for at least 90 days.

**Security Risk:**

Unused privileged accounts may increase the organisation's attack surface, particularly when ownership and business necessity are unclear.

**Recommendation:**

Confirm account ownership and business requirements. If access is no longer necessary, follow the approved process to disable the account and remove unnecessary privileges.

### Finding AZ-004: Inactive Guest Account

**Affected account:** U006

**Observation:**

A guest account had no recorded sign-in activity for at least 90 days and did not have MFA registration recorded.

**Security Risk:**

Inactive external accounts may retain access beyond the period in which it is required.

**Recommendation:**

Confirm whether the external relationship remains active. Review access permissions and disable or remove the account if access is no longer justified.

## 5. Assessment Methodology

The Python assessment script processed each account record and evaluated it against predefined detection rules.

The detection logic included:

1. Validation of account status.
2. Validation of MFA registration data.
3. Validation of directory role information.
4. Validation of account type.
5. Validation of last sign-in age.
6. Detection of enabled accounts without MFA registration.
7. Detection of privileged accounts without MFA registration.
8. Detection of privileged accounts inactive for 90 days or longer.
9. Detection of guest accounts inactive for 90 days or longer.

Invalid or missing data was handled separately from security findings.

## 6. Limitations

The following limitations apply:

- The assessment used synthetic data rather than a live Entra ID tenant.
- MFA registration does not establish whether MFA is enforced through Conditional Access.
- Last sign-in age does not provide a complete sign-in history.
- The 90-day inactivity threshold is a project-defined assessment rule, not a universal Microsoft requirement.
- Only selected privileged directory roles were included.
- The assessment did not inspect application permissions, service principals, Conditional Access policies or authentication logs.
- Findings were not automatically remediated.

## 7. Recommendations

Recommended follow-up actions:

1. Investigate privileged accounts without MFA.
2. Verify ownership and business justification for inactive privileged accounts.
3. Review inactive guest accounts and external access requirements.
4. Verify MFA enforcement using actual tenant configuration.
5. Expand privileged-role coverage.
6. Integrate sign-in logs and additional identity security data sources in future assessment iterations.

## 8. Conclusion

The assessment successfully identified identity security weaknesses within the supplied synthetic dataset.

The Python detection script processed all 12 records and generated 10 findings across 6 accounts.

The project demonstrates a structured approach to identity security assessment, data validation, detection logic development and automated testing.

Further development should focus on broader privileged-role coverage, integration with additional identity security data and validation against a controlled test environment.

---

**Assessment classification:** Training / Portfolio Project  
**Data classification:** Synthetic data  
**Remediation status:** Recommendations only; no changes were made to any live identity environment.