import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from assess_identity import assess_identity


def test_disabled_account_generates_no_findings():
    user = {
        "enabled": "false",
        "mfa_registered": "false",
        "role": "Global Administrator",
        "account_type": "member",
        "last_signin_days": "120",
    }

    findings = assess_identity(user)

    assert findings == []

def test_enabled_account_without_mfa_generates_alert():
    user = {
        "enabled": "true",
        "mfa_registered": "false",
        "role": "User",
        "account_type": "member",
        "last_signin_days": "10",
    }

    findings = assess_identity(user)

    assert findings == ["MFA_NOT_REGISTERED"]

def test_privileged_account_without_mfa_generates_two_alerts():
    user = {
        "enabled": "true",
        "mfa_registered": "false",
        "role": "Global Administrator",
        "account_type": "member",
        "last_signin_days": "10",
    }

    findings = assess_identity(user)

    assert findings == [
        "MFA_NOT_REGISTERED",
        "PRIVILEGED_ACCOUNT_WITHOUT_MFA",
    ]

def test_inactive_privileged_account_generates_alert():
    user = {
        "enabled": "true",
        "mfa_registered": "true",
        "role": "Global Administrator",
        "account_type": "member",
        "last_signin_days": "120",
    }

    findings = assess_identity(user)

    assert findings == ["INACTIVE_PRIVILEGED_ACCOUNT"]

def test_inactive_guest_account_generates_alert():
    user = {
        "enabled": "true",
        "mfa_registered": "true",
        "role": "User",
        "account_type": "guest",
        "last_signin_days": "120",
    }

    findings = assess_identity(user)

    assert findings == ["INACTIVE_GUEST_ACCOUNT"]    

def test_privileged_account_inactive_for_exactly_90_days():
    user = {
        "enabled": "true",
        "mfa_registered": "true",
        "role": "Global Administrator",
        "account_type": "member",
        "last_signin_days": "90",
    }

    findings = assess_identity(user)

    assert findings == ["INACTIVE_PRIVILEGED_ACCOUNT"] 

def test_privileged_account_inactive_for_89_days_generates_no_alert():
    user = {
        "enabled": "true",
        "mfa_registered": "true",
        "role": "Global Administrator",
        "account_type": "member",
        "last_signin_days": "89",
    }

    findings = assess_identity(user)

    assert findings == [] 

def test_guest_account_inactive_for_exactly_90_days():
    user = {
        "enabled": "true",
        "mfa_registered": "true",
        "role": "User",
        "account_type": "guest",
        "last_signin_days": "90",
    }

    findings = assess_identity(user)

    assert findings == ["INACTIVE_GUEST_ACCOUNT"]   

def test_guest_account_inactive_for_89_days_generates_no_alert():
    user = {
        "enabled": "true",
        "mfa_registered": "true",
        "role": "User",
        "account_type": "guest",
        "last_signin_days": "89",
    }

    findings = assess_identity(user)

    assert findings == []  

def test_privileged_role_variants_are_recognised():
    roles = [
        "Global Administrator",
        "Privileged Role Administrator",
        "User Administrator",
    ]

    for role in roles:
        user = {
            "enabled": "true",
            "mfa_registered": "false",
            "role": role,
            "account_type": "member",
            "last_signin_days": "10",
        }

        findings = assess_identity(user)

        assert "PRIVILEGED_ACCOUNT_WITHOUT_MFA" in findings

import pytest


def test_invalid_last_signin_days_is_handled():
    user = {
        "enabled": "true",
        "mfa_registered": "true",
        "role": "User",
        "account_type": "member",
        "last_signin_days": "unknown",
    }

    findings = assess_identity(user)

    assert findings == ["INVALID_LAST_SIGNIN_DAYS"]

def test_empty_last_signin_days_is_handled():
    user = {
        "enabled": "true",
        "mfa_registered": "true",
        "role": "User",
        "account_type": "member",
        "last_signin_days": "",
    }

    findings = assess_identity(user)

    assert findings == ["INVALID_LAST_SIGNIN_DAYS"]

def test_disabled_account_with_invalid_signin_data_generates_no_findings():
    user = {
        "enabled": "false",
        "mfa_registered": "false",
        "role": "Global Administrator",
        "account_type": "member",
        "last_signin_days": "unknown",
    }

    findings = assess_identity(user)

    assert findings == []

def test_negative_last_signin_days_is_handled():
    user = {
        "enabled": "true",
        "mfa_registered": "true",
        "role": "User",
        "account_type": "member",
        "last_signin_days": "-10",
    }

    findings = assess_identity(user)

    assert findings == ["INVALID_LAST_SIGNIN_DAYS"]

def test_empty_mfa_value_is_handled():
    user = {
        "enabled": "true",
        "mfa_registered": "",
        "role": "User",
        "account_type": "member",
        "last_signin_days": "10",
    }

    findings = assess_identity(user)

    assert findings == ["INVALID_MFA_DATA"]

def test_unrecognised_mfa_value_is_handled():
    user = {
        "enabled": "true",
        "mfa_registered": "yes",
        "role": "User",
        "account_type": "member",
        "last_signin_days": "10",
    }

    findings = assess_identity(user)

    assert findings == ["INVALID_MFA_DATA"]

def test_empty_account_status_is_handled():
    user = {
        "enabled": "",
        "mfa_registered": "true",
        "role": "User",
        "account_type": "Member",
        "last_signin_days": "10",
    }

    assert assess_identity(user) == ["INVALID_ACCOUNT_STATUS"]

def test_unrecognised_account_status_is_handled():
    user = {
        "enabled": "unknown",
        "mfa_registered": "true",
        "role": "User",
        "account_type": "Member",
        "last_signin_days": "10",
    }

    assert assess_identity(user) == ["INVALID_ACCOUNT_STATUS"]

def test_disabled_account_with_invalid_mfa_generates_no_findings():
    user = {
        "enabled": "false",
        "mfa_registered": "unknown",
        "role": "Global Administrator",
        "account_type": "Member",
        "last_signin_days": "unknown",
    }

    assert assess_identity(user) == []

def test_empty_role_is_handled():
    user = {
        "enabled": "true",
        "mfa_registered": "true",
        "role": "",
        "account_type": "Member",
        "last_signin_days": "10",
    }

    assert assess_identity(user) == ["INVALID_ROLE_DATA"]

def test_invalid_account_type_is_handled():
    user = {
        "enabled": "true",
        "mfa_registered": "true",
        "role": "User",
        "account_type": "unknown",
        "last_signin_days": "10",
    }

    assert assess_identity(user) == ["INVALID_ACCOUNT_TYPE"]

def test_empty_account_type_is_handled():
    user = {
        "enabled": "true",
        "mfa_registered": "true",
        "role": "User",
        "account_type": "",
        "last_signin_days": "10",
    }

    assert assess_identity(user) == ["INVALID_ACCOUNT_TYPE"]

def test_missing_account_status_is_handled():
    user = {
        "mfa_registered": "true",
        "role": "User",
        "account_type": "Member",
        "last_signin_days": "10",
    }

    assert assess_identity(user) == ["INVALID_ACCOUNT_STATUS"]

def test_missing_mfa_field_is_handled():
    user = {
        "enabled": "true",
        "role": "User",
        "account_type": "Member",
        "last_signin_days": "10",
    }

    assert assess_identity(user) == ["INVALID_MFA_DATA"]

def test_missing_role_field_is_handled():
    user = {
        "enabled": "true",
        "mfa_registered": "true",
        "account_type": "Member",
        "last_signin_days": "10",
    }

    assert assess_identity(user) == ["INVALID_ROLE_DATA"]

def test_missing_account_type_field_is_handled():
    user = {
        "enabled": "true",
        "mfa_registered": "true",
        "role": "User",
        "last_signin_days": "10",
    }

    assert assess_identity(user) == ["INVALID_ACCOUNT_TYPE"]

def test_missing_last_signin_days_field_is_handled():
    user = {
        "enabled": "true",
        "mfa_registered": "true",
        "role": "User",
        "account_type": "Member",
    }

    assert assess_identity(user) == ["INVALID_LAST_SIGNIN_DAYS"]