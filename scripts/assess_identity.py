
import csv
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_FILE = BASE_DIR / "data" / "entra_users.csv"


def assess_identity(user):
    findings = []

    enabled_value = (user.get("enabled") or "").strip().lower()
    if enabled_value not in ("true", "false"):
        findings.append("INVALID_ACCOUNT_STATUS")
        return findings

    enabled = enabled_value == "true"
    if not enabled:
        return findings
    mfa_value = (user.get("mfa_registered") or "").strip().lower()
    if mfa_value not in ("true", "false"):
        findings.append("INVALID_MFA_DATA")
        return findings

    mfa = mfa_value == "true"
    role = (user.get("role") or "").strip()
    if not role:
        findings.append("INVALID_ROLE_DATA")
        return findings
    account_type = (user.get("account_type") or "").strip().lower()
    if account_type not in ("member", "guest"):
        findings.append("INVALID_ACCOUNT_TYPE")
        return findings

    try:
        inactive_days = int(user.get("last_signin_days") or "")
    except (ValueError, TypeError):
        findings.append("INVALID_LAST_SIGNIN_DAYS")
        return findings
    if inactive_days < 0:
        findings.append("INVALID_LAST_SIGNIN_DAYS")
        return findings

    privileged_roles = {
        "Global Administrator",
        "Privileged Role Administrator",
        "User Administrator",
    }

    if not mfa:
        findings.append("MFA_NOT_REGISTERED")

    if role in privileged_roles and not mfa:
        findings.append("PRIVILEGED_ACCOUNT_WITHOUT_MFA")

    if role in privileged_roles and inactive_days >= 90:
        findings.append("INACTIVE_PRIVILEGED_ACCOUNT")

    if account_type == "guest" and inactive_days >= 90:
        findings.append("INACTIVE_GUEST_ACCOUNT")

    return findings


def main():
    with DATA_FILE.open("r", newline="", encoding="utf-8") as file:
        users = csv.DictReader(file)

        print("=" * 55)
        print("AZURE IDENTITY SECURITY ASSESSMENT")
        print("=" * 55)

        finding_count = 0

        for user in users:
            findings = assess_identity(user)

            if findings:
                finding_count += len(findings)

                print(f"\nUser: {user['display_name']}")
                print(f"User ID: {user['user_id']}")
                print(f"Role: {user['role']}")

                for finding in findings:
                    print(f"[ALERT] {finding}")

        print("\n" + "=" * 55)
        print(f"Total findings: {finding_count}")
        print("=" * 55)


if __name__ == "__main__":
    main()
