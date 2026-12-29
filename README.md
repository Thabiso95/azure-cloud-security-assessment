# Azure Cloud Security Assessment

A Python-based identity security assessment project that analyses Microsoft Entra ID user records to identify selected identity and access management risks.

The project demonstrates identity security assessment, security finding identification, input validation, automated testing and security reporting.

> **Project status:** Completed portfolio project. Uses synthetic data and does not connect to a live Microsoft Entra ID tenant.

## Project Objectives

- Identify enabled accounts without MFA registration.
- Identify privileged accounts without MFA registration.
- Detect inactive privileged accounts.
- Detect inactive guest accounts.
- Validate identity data before applying detection rules.
- Produce structured security findings.
- Verify detection logic through automated tests.

## Project Structure

```text
azure-cloud-security-assessment/
│
├── data/
│   └── entra_users.csv
│
├── scripts/
│   └── assess_identity.py
│
├── tests/
│   └── test_assess_identity.py
│
├── reports/
│   └── identity-assessment-report.md
│
└── README.md
```

## Detection Rules

| Detection | Description |
|---|---|
| MFA_NOT_REGISTERED | Enabled account without MFA registration |
| PRIVILEGED_ACCOUNT_WITHOUT_MFA | Selected privileged role without MFA registration |
| INACTIVE_PRIVILEGED_ACCOUNT | Privileged account inactive for 90 days or longer |
| INACTIVE_GUEST_ACCOUNT | Guest account inactive for 90 days or longer |

The selected privileged roles are:

- Global Administrator
- Privileged Role Administrator
- User Administrator

The 90-day inactivity threshold is a project-defined assessment rule, not a universal Microsoft security requirement.

## Data Validation

The assessment validates:

- Account status
- MFA registration status
- Directory role
- Account type
- Last sign-in age

Missing, empty and invalid values are handled separately from security findings.

## Technologies Used

- Python
- CSV data processing
- Pytest
- Microsoft Entra ID identity and access management concepts
- Git and GitHub

## Running the Project

Clone the repository:

```powershell
git clone https://github.com/Thabiso95/azure-cloud-security-assessment.git
```

Navigate into the project:

```powershell
cd azure-cloud-security-assessment
```

Run the assessment:

```powershell
python .\scripts\assess_identity.py
```

Run automated tests:

```powershell
python -m pytest -v
```

Pytest must be installed before running the tests:

```powershell
python -m pip install pytest
```

## Assessment Results

The assessment was run against 12 synthetic identity records.

| Metric | Result |
|---|---:|
| Accounts assessed | 12 |
| Accounts with findings | 6 |
| Total findings | 10 |
| Automated tests passing | 27 |

See [`reports/identity-assessment-report.md`](reports/identity-assessment-report.md) for the detailed assessment report.

## Limitations

- Uses synthetic identity records.
- Does not connect to a live Microsoft Entra ID tenant.
- Does not retrieve actual sign-in logs.
- Does not evaluate Conditional Access policies.
- Does not inspect service principal permissions or application registrations.
- Covers selected privileged roles rather than every Entra ID privileged role.
- Does not perform automated remediation.

## Future Improvements

- Expand privileged-role coverage.
- Integrate Microsoft Graph for controlled identity data collection.
- Analyse Entra ID sign-in logs.
- Assess Conditional Access configurations.
- Extend assessment to application identities and service principals.
- Generate machine-readable assessment results.

## Disclaimer

This project is intended for cybersecurity learning and portfolio demonstration. All identity records are synthetic. No live tenant data or production security changes were involved.