# SPDX-License-Identifier: Apache-2.0
"""Offline conformance for the read-only booking service projection."""

from dataclasses import replace
from datetime import datetime, timedelta
import json
import unittest

from wellmanifest_registry.booking import Service, project_services

NOW = datetime.fromisoformat("2026-12-31T08:00:00+01:00")
END = NOW + timedelta(days=5)
SERVICE = Service(
    provider_id="shop_1", category="hairdressing", service="haircut",
    city="Gdańsk", district="Wrzeszcz", location_mode="HOME",
    minutes=45, travel_minutes=15, price_minor=5000, travel_minor=1000,
    source_status="VERIFIED", verified_at=NOW, expires_at=END,
    channels=frozenset({"SMS", "VOICE"}), consented_channels=frozenset({"SMS"}),
)


def window(start="2027-01-01T15:00:00+01:00", end="2027-01-01T16:00:00+01:00"):
    return {"slots": [{"start": start, "end": end, "semantics": "half_open"}]}


def request(**changes):
    return {
        "schema": "fabless.booking.request/v0-draft",
        "status": "REQUEST_CONFIRMED", "consent": {"search_confirmed": True},
        "category": "hairdressing", "service": "Haircut", "location_mode": "HOME",
        "area": {"city": "GDAŃSK", "district": "wrzeszcz"},
        "preferred_windows": [window()], "execution_authority": False,
    } | changes


def project(*rows, at=NOW, channel="SMS", **changes):
    return project_services(rows, request(**changes), at=at, provider_channel=channel)


class CatalogTest(unittest.TestCase):
    def test_travel_applies_once_and_does_not_confirm_booking(self):
        result = project(SERVICE, phone="private-marker", address="private-marker")
        self.assertNotIn("private-marker", json.dumps(result))
        self.assertIs(result["execution_authority"], False)
        self.assertEqual(result["production_gate"], "HOLD")
        [offer] = result["candidates"]
        self.assertEqual((offer["duration_minutes"], offer["total_minor"]), (60, 6000))
        self.assertEqual(offer["allowed_channels"], ["SMS"])
        self.assertEqual(offer["availability"], "UNKNOWN")
        self.assertIs(offer["execution_authority"], False)

    def test_unknown_price_is_not_zero(self):
        for changes in ({"travel_minor": None}, {"price_minor": None}):
            [offer] = project(replace(SERVICE, **changes))["candidates"]
            self.assertEqual(offer["price_status"], "UNKNOWN")
            self.assertIsNone(offer["total_minor"])
        [free] = project(replace(SERVICE, price_minor=0, travel_minor=0))["candidates"]
        self.assertEqual((free["price_status"], free["total_minor"]), ("LISTED", 0))

    def test_on_site_without_travel_cost(self):
        shop = replace(SERVICE, location_mode="PROVIDER", travel_minutes=0, travel_minor=None)
        [item] = project(shop, location_mode="PROVIDER", area={"city": "Gdańsk"})["candidates"]
        self.assertEqual(item["total_minor"], 5000)

    def test_unverified_or_withdrawn_evidence(self):
        for status in ("DECLARED", "UNKNOWN", "REVOKED"):
            record = replace(SERVICE, source_status=status)
            self.assertEqual(record.snapshot(NOW)["source_status"], status)
            self.assertIsNone(record.snapshot(NOW)["total_minor"])
            self.assertFalse(project(record)["candidates"])
        for moment in (NOW - timedelta(seconds=1), END):
            self.assertEqual(SERVICE.snapshot(moment)["source_status"], "STALE")
            self.assertFalse(project(SERVICE, at=moment)["candidates"])

    def test_channel_support_is_insufficient_without_consent(self):
        self.assertFalse(project(SERVICE, channel="VOICE")["candidates"])
        revoked = replace(SERVICE, consented_channels=frozenset())
        self.assertFalse(project(revoked)["candidates"])

    def test_reject_unconfirmed_and_private_requests(self):
        for fields in ({"consent": {"search_confirmed": 1}}, {"status": "REQUEST_DRAFT"},
                       {"execution_authority": True}, {"category": "health"},
                       {"area": {"city": "Gdańsk"}}, {"schema": "other"}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                project(SERVICE, **fields)

    def test_exclude_wrong_district_or_service(self):
        for changes in ({"district": "Oliwa"}, {"city": "Sopot"}, {"service": "color"}):
            self.assertFalse(project(replace(SERVICE, **changes))["candidates"])

    def test_time_is_contiguous_and_accounts_for_travel(self):
        short = window(end="2027-01-01T15:59:59+01:00")
        self.assertFalse(project(SERVICE, preferred_windows=[short, short])["candidates"])
        self.assertTrue(project(SERVICE, preferred_windows=[short, window()])["candidates"])
        later = datetime.fromisoformat("2027-01-01T14:01:00Z")
        self.assertFalse(project(SERVICE, at=later)["candidates"])

    def test_daylight_saving_gap_counts_elapsed_time(self):
        gap = window("2027-03-28T01:45:00+01:00", "2027-03-28T03:15:00+02:00")
        self.assertFalse(project(SERVICE, preferred_windows=[gap])["candidates"])

    def test_invalid_times_and_ambiguous_provider(self):
        for windows in ([], [window()] * 3, [{}], [window(start="2027-01-01T15:00:00")],
                        [window(end="2027-01-01T14:00:00Z")]):
            with self.assertRaises(ValueError):
                project(SERVICE, preferred_windows=windows)
        with self.assertRaises(ValueError):
            project(SERVICE, replace(SERVICE, price_minor=1))

    def test_invalid_catalog_records(self):
        for fields in ({"price_minor": False}, {"travel_minor": -1}, {"minutes": 0},
                       {"consented_channels": frozenset({"RCS"})}, {"expires_at": NOW},
                       {"district": None}, {"provider_id": "test@example.invalid"}):
            with self.assertRaises(ValueError):
                replace(SERVICE, **fields)

    def test_deterministic_first_wave(self):
        records = [replace(SERVICE, provider_id=f"shop_{n}") for n in (3, 5, 1, 2)]
        result = project(*records)
        self.assertEqual(result, project(*reversed(records)))
        self.assertEqual([x["provider_id"] for x in result["candidates"]],
                         ["shop_1", "shop_2", "shop_3"])
