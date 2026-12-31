# SPDX-License-Identifier: Apache-2.0
"""Single-record, offline HEALTH_PRIVATE directory projection (FBB-17).

The trusted verifier provides scoped, dated assertions. No patient input,
external register, medical decision or prescription operation is supported.
Never send the private projection to the public service matcher.
"""

from dataclasses import dataclass
from datetime import datetime
import re

from .booking import _instant

CLAIMS = {"PROFESSION", "QUALIFICATION", "FACILITY", "PRESCRIBING"}
SOURCES = {"PROFESSIONAL_REGISTER", "FACILITY_REGISTER", "CREDENTIAL_ISSUER"}
MODES = {"ONLINE", "OFFICE", "HOME"}


def _code(value: str) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{1,39}", value):
        raise ValueError("use an opaque identifier or controlled code")


@dataclass(frozen=True)
class Evidence:
    """One verifier assertion bound to a subject, claim and exact code."""

    subject: str
    claim: str
    code: str
    source: str
    status: str
    checked_at: datetime
    expires_at: datetime

    def __post_init__(self):
        _code(self.subject)
        _code(self.code)
        if self.claim not in CLAIMS or self.source not in SOURCES:
            raise ValueError("unsupported evidence")
        if self.status not in {"VERIFIED", "DENIED", "UNCERTAIN", "REVOKED"}:
            raise ValueError("unknown verification status")
        if _instant(self.checked_at) >= _instant(self.expires_at):
            raise ValueError("empty verification interval")

    def snapshot(self, at: datetime) -> dict:
        moment = _instant(at)
        status = self.status
        if status != "REVOKED" and not _instant(self.checked_at) <= moment < _instant(
            self.expires_at
        ):
            status = "STALE"
        return dict(
            status=status,
            source=self.source,
            checked_at=_instant(self.checked_at).isoformat(),
            expires_at=_instant(self.expires_at).isoformat(),
        )


@dataclass(frozen=True)
class Specialist:
    """One specialist, facility and consultation type. Codes come from the directory."""

    specialist_id: str
    facility_id: str
    profession: str
    qualification: str
    modes: frozenset[str]
    languages: frozenset[str]
    age_groups: frozenset[str]
    minutes: int
    price_minor: int | None
    evidence: tuple[Evidence, ...]
    listing_consent: bool = False

    def __post_init__(self):
        for value in (self.specialist_id, self.facility_id, self.profession, self.qualification):
            _code(value)
        if self.specialist_id == self.facility_id:
            raise ValueError("distinct subject identifiers required")
        for group, allowed in ((self.modes, MODES), (self.age_groups, {"CHILD", "ADULT"})):
            if not isinstance(group, frozenset) or not group or not group <= allowed:
                raise ValueError("invalid consultation scope")
        if (
            not isinstance(self.languages, frozenset)
            or not self.languages
            or not all(isinstance(s, str) and re.fullmatch("[a-z]{2,3}", s) for s in self.languages)
        ):
            raise ValueError("invalid languages")
        if type(self.minutes) is not int or not 1 <= self.minutes <= 1440:
            raise ValueError("invalid duration")
        if self.price_minor is not None and (
            type(self.price_minor) is not int or self.price_minor < 0
        ):
            raise ValueError("invalid price")
        if type(self.listing_consent) is not bool or not isinstance(self.evidence, tuple):
            raise ValueError("explicit listing status and immutable evidence required")
        expected = {
            "FACILITY": (self.facility_id, "facility", {"FACILITY_REGISTER"}),
            "PROFESSION": (
                self.specialist_id,
                self.profession,
                {"PROFESSIONAL_REGISTER", "CREDENTIAL_ISSUER"},
            ),
            "QUALIFICATION": (
                self.specialist_id,
                self.qualification,
                {"PROFESSIONAL_REGISTER", "CREDENTIAL_ISSUER"},
            ),
            "PRESCRIBING": (self.specialist_id, "prescribing", {"PROFESSIONAL_REGISTER"}),
        }
        seen = set()
        for item in self.evidence:
            if not isinstance(item, Evidence) or item.claim in seen:
                raise ValueError("ambiguous evidence")
            subject, code, sources = expected[item.claim]
            if (item.subject, item.code) != (subject, code) or item.source not in sources:
                raise ValueError("evidence outside claim scope")
            seen.add(item.claim)

    def private_snapshot(self, at: datetime, *, prescription_review: bool = False) -> dict:
        """Show internal evidence and eligible service fields, with no external authority."""
        now = _instant(at)
        if type(prescription_review) is not bool:
            raise ValueError("explicit purpose required")
        result = dict(
            schema="wellmanifest.registry/specialist/v1-draft",
            profile="HEALTH_PRIVATE",
            production_gate="HOLD",
            execution_authority=False,
            prescription_issue_authority=False,
            availability="UNKNOWN",
            provider_verified=False,
            review_eligible=False,
            service=None,
            checks={},
        )
        if not self.listing_consent:
            return result
        checks = {name: {"status": "UNKNOWN"} for name in sorted(CLAIMS)}
        checks.update({item.claim: item.snapshot(now) for item in self.evidence})
        result["checks"] = checks
        verified = all(
            checks[c]["status"] == "VERIFIED" for c in ("FACILITY", "PROFESSION", "QUALIFICATION")
        )
        result["provider_verified"] = verified
        review = verified and checks["PRESCRIBING"]["status"] == "VERIFIED"
        result["review_eligible"] = review
        if verified and (not prescription_review or review):
            result["service"] = dict(
                specialist_id=self.specialist_id,
                facility_id=self.facility_id,
                profession=self.profession,
                qualification=self.qualification,
                modes=sorted(self.modes),
                languages=sorted(self.languages),
                age_groups=sorted(self.age_groups),
                duration_minutes=self.minutes,
                currency="PLN",
                total_minor=self.price_minor,
                price_status="UNKNOWN" if self.price_minor is None else "LISTED",
            )
        return result
