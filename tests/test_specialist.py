# SPDX-License-Identifier: Apache-2.0
from dataclasses import replace
from datetime import datetime, timedelta
import json
import unittest

from wellmanifest_registry.specialist import Evidence, Specialist

NOW = datetime.fromisoformat("2026-12-31T14:00:00+01:00")
END = NOW + timedelta(days=1)
ROLE = Evidence("pro_a", "PROFESSION", "psychologist", "CREDENTIAL_ISSUER", "VERIFIED", NOW, END)
FIELD = replace(ROLE, claim="QUALIFICATION", code="sexology")
SITE = replace(
    ROLE, claim="FACILITY", subject="site_b", code="facility", source="FACILITY_REGISTER"
)
RX = replace(ROLE, claim="PRESCRIBING", code="prescribing", source="PROFESSIONAL_REGISTER")
BASE = Specialist(
    "pro_a",
    "site_b",
    "psychologist",
    "sexology",
    frozenset({"OFFICE", "ONLINE"}),
    frozenset({"pl"}),
    frozenset({"ADULT"}),
    45,
    None,
    (ROLE, FIELD, SITE),
    True,
)
DOCTOR = replace(ROLE, code="physician", source="PROFESSIONAL_REGISTER")
FULL = replace(BASE, profession="physician", evidence=(DOCTOR, FIELD, SITE, RX))


class TestSpecialist(unittest.TestCase):
    def test_independent_credentials(self):
        for item in (BASE, replace(FULL, evidence=(DOCTOR, FIELD, SITE))):
            view = item.private_snapshot(NOW)
            self.assertTrue(view["provider_verified"])
            self.assertEqual(view["service"]["profession"], item.profession)
            self.assertEqual(view["service"]["qualification"], "sexology")
            self.assertEqual(view["checks"]["PRESCRIBING"]["status"], "UNKNOWN")
            self.assertFalse(view["review_eligible"])
            self.assertIsNone(item.private_snapshot(NOW, prescription_review=True)["service"])

    def test_internal_review_only(self):
        view = FULL.private_snapshot(NOW, prescription_review=True)
        self.assertTrue(view["review_eligible"])
        self.assertEqual(view["profile"], "HEALTH_PRIVATE")
        self.assertEqual(view["production_gate"], "HOLD")
        self.assertFalse(view["execution_authority"] or view["prescription_issue_authority"])
        self.assertEqual(view["availability"], "UNKNOWN")
        self.assertEqual(
            view["checks"]["PRESCRIBING"],
            {
                "status": "VERIFIED",
                "source": "PROFESSIONAL_REGISTER",
                "checked_at": "2026-12-31T13:00:00+00:00",
                "expires_at": "2027-01-01T13:00:00+00:00",
            },
        )

    def test_scope_and_cost(self):
        service = BASE.private_snapshot(NOW)["service"]
        self.assertEqual(service["price_status"], "UNKNOWN")
        self.assertIsNone(service["total_minor"])
        self.assertEqual(service["modes"], ["OFFICE", "ONLINE"])
        self.assertEqual(service["age_groups"], ["ADULT"])
        self.assertEqual(
            replace(BASE, price_minor=0).private_snapshot(NOW)["service"]["total_minor"], 0
        )

    def test_prescribing_does_not_replace_other_evidence(self):
        for claim in (DOCTOR, FIELD, SITE):
            evidence = tuple(x for x in FULL.evidence if x != claim)
            for status in ("REVOKED", "DENIED", "UNCERTAIN", None):
                record = evidence + ((replace(claim, status=status),) if status else ())
                view = replace(FULL, evidence=record).private_snapshot(NOW)
                self.assertFalse(view["provider_verified"] or view["review_eligible"])
                self.assertIsNone(view["service"])

    def test_prescribing_withdrawn_or_stale(self):
        for item in (
            replace(RX, status="REVOKED"),
            replace(RX, status="UNCERTAIN"),
            replace(RX, status="DENIED"),
            replace(RX, checked_at=NOW - timedelta(days=1), expires_at=NOW),
        ):
            profile = replace(FULL, evidence=(DOCTOR, FIELD, SITE, item))
            self.assertIsNone(profile.private_snapshot(NOW, prescription_review=True)["service"])
            self.assertFalse(profile.private_snapshot(NOW)["review_eligible"])

    def test_before_and_after(self):
        for when in (NOW - timedelta(seconds=1), END):
            view = FULL.private_snapshot(when)
            self.assertIsNone(view["service"])
            self.assertEqual(view["checks"]["FACILITY"]["status"], "STALE")

    def test_withdrawal_redacts_directory(self):
        result = replace(FULL, listing_consent=False).private_snapshot(NOW)
        self.assertEqual(result["checks"], {})
        self.assertIsNone(result["service"])
        for value in ("pro_a", "site_b", "physician", "sexology"):
            self.assertNotIn(value, json.dumps(result))

    def test_cross_subject_source_and_duplicates(self):
        for item in (
            replace(RX, subject="pro_x"),
            replace(RX, source="CREDENTIAL_ISSUER"),
            replace(RX, code="other"),
            ROLE,
        ):
            with self.assertRaises(ValueError):
                replace(BASE, evidence=BASE.evidence + (item,))

    def test_reject_invalid_profile(self):
        for change in (
            dict(minutes=True),
            dict(price_minor=-1),
            dict(modes=frozenset({"SMS"})),
            dict(languages=frozenset({"private data"})),
            dict(listing_consent="yes"),
            dict(profession="example text"),
            dict(age_groups=frozenset()),
        ):
            with self.assertRaises(ValueError):
                replace(BASE, **change)

    def test_timestamps_and_explicit_purpose(self):
        with self.assertRaises(ValueError):
            BASE.private_snapshot(NOW.replace(tzinfo=None))
        with self.assertRaises(ValueError):
            BASE.private_snapshot(NOW, prescription_review="false")
        with self.assertRaises(ValueError):
            replace(ROLE, expires_at=NOW)
