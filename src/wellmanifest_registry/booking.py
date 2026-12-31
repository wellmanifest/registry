# SPDX-License-Identifier: Apache-2.0
"""Read-only Booking Bridge service catalog projection for FBB-01 requests.

Input slots are the dated, offset-aware ranges emitted by the intake contract.
The provider owns prices and channel permissions. A match describes a service
that could fit a request, without asserting availability or initiating contact.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import re

SCHEMA = "wellmanifest.registry/booking-catalog/v1-draft"
CHANNELS = frozenset({"SMS", "MMS", "RCS", "VOICE", "WEB"})
SOURCES = frozenset({"VERIFIED", "DECLARED", "UNKNOWN", "REVOKED"})


def _instant(value: str | datetime) -> datetime:
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError("an offset-aware instant is required")
    return value.astimezone(timezone.utc)


def _text(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("non-empty catalog field required")
    return " ".join(value.casefold().split())


@dataclass(frozen=True)
class Service:
    """One provider, service, area and visit mode. Prices are PLN minor units.

    Use a separate record per district for travel. The travel time covers
    all buffers required by the provider. A null price means unknown.
    """

    provider_id: str
    category: str
    service: str
    city: str
    district: str | None
    location_mode: str
    minutes: int
    price_minor: int | None
    source_status: str
    verified_at: datetime | None
    expires_at: datetime | None
    channels: frozenset[str]
    consented_channels: frozenset[str]
    travel_minutes: int = 0
    travel_minor: int | None = None

    def __post_init__(self):
        if not isinstance(self.provider_id, str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{1,64}", self.provider_id
        ):
            raise ValueError("expected an opaque provider identifier")
        for field in (self.category, self.service, self.city):
            _text(field)
        if self.district is not None:
            _text(self.district)
        if self.location_mode not in ("HOME", "PROVIDER"):
            raise ValueError("invalid visit mode")
        if self.location_mode == "HOME" and self.district is None:
            raise ValueError("home visits require a district")
        if self.location_mode == "PROVIDER" and (self.travel_minutes or self.travel_minor is not None):
            raise ValueError("travel applies only to home visits")
        if any(type(n) is not int or n < 0 for n in (self.minutes, self.travel_minutes)):
            raise ValueError("invalid service or travel duration")
        if self.minutes == 0 or self.minutes + self.travel_minutes > 1440:
            raise ValueError("duration must fit a day")
        for cost in (self.price_minor, self.travel_minor):
            if cost is not None and (type(cost) is not int or cost < 0):
                raise ValueError("invalid price")
        if self.source_status not in SOURCES:
            raise ValueError("invalid source status")
        if self.source_status == "VERIFIED":
            if _instant(self.verified_at) >= _instant(self.expires_at):
                raise ValueError("invalid verification interval")
        for group in (self.channels, self.consented_channels):
            if not isinstance(group, frozenset) or not group <= CHANNELS:
                raise ValueError("invalid channel set")
        if not self.consented_channels <= self.channels:
            raise ValueError("consent on an unsupported channel")

    def snapshot(self, at: datetime) -> dict:
        """Return a safe price summary and the provider's current channel set."""
        now = _instant(at)
        status = self.source_status
        if status == "VERIFIED" and not _instant(self.verified_at) <= now < _instant(self.expires_at):
            status = "STALE"
        travel = self.travel_minor if self.location_mode == "HOME" else 0
        total = None
        if status == "VERIFIED" and self.price_minor is not None and travel is not None:
            total = self.price_minor + travel
        return {
            "provider_id": self.provider_id,
            "source_status": status,
            "duration_minutes": self.minutes + self.travel_minutes,
            "travel_minutes": self.travel_minutes,
            "service_minor": self.price_minor if status == "VERIFIED" else None,
            "travel_minor": travel if status == "VERIFIED" else None,
            "total_minor": total,
            "currency": "PLN",
            "price_status": "UNKNOWN" if total is None else "LISTED",
            "allowed_channels": sorted(self.consented_channels) if status == "VERIFIED" else [],
            "availability": "UNKNOWN",
            "execution_authority": False,
        }


def _windows(request: Mapping, now: datetime) -> timedelta:
    windows = request.get("preferred_windows")
    if not isinstance(windows, (list, tuple)) or not 1 <= len(windows) <= 2:
        raise ValueError("expected one or two resolved preferences")
    longest = timedelta()
    for window in windows:
        slots = window.get("slots") if isinstance(window, Mapping) else None
        if not isinstance(slots, (list, tuple)) or not slots:
            raise ValueError("missing resolved slots")
        for slot in slots:
            if not isinstance(slot, Mapping):
                raise ValueError("invalid slot")
            start, end = _instant(slot.get("start")), _instant(slot.get("end"))
            if start >= end:
                raise ValueError("non-positive slot duration")
            longest = max(longest, end - max(now, start))
    return longest


def project_services(records: Iterable[Service], request: Mapping, *, at: datetime,
                     provider_channel: str) -> dict:
    """Select up to three providers for one channel, in stable identifier order.

    Only match confirmed non-clinical requests. Never echo the original request,
    contact details, exact address, message or media into the projection.
    """
    now = _instant(at)
    if provider_channel not in CHANNELS:
        raise ValueError("unsupported provider channel")
    consent = request.get("consent")
    if (request.get("schema") != "fabless.booking.request/v0-draft"
            or request.get("status") != "REQUEST_CONFIRMED"
            or not isinstance(consent, Mapping) or consent.get("search_confirmed") is not True
            or request.get("category") not in ("hairdressing", "crafts")
            or request.get("location_mode") not in ("HOME", "PROVIDER")
            or request.get("execution_authority") is not False):
        raise ValueError("confirmed non-clinical intake required")
    area = request.get("area")
    if not isinstance(area, Mapping):
        raise ValueError("missing service area")
    city = _text(area.get("city"))
    district = area.get("district")
    if district is not None or request["location_mode"] == "HOME":
        district = _text(district)
    service = _text(request.get("service"))
    available = _windows(request, now)
    seen = set()
    matches = []
    for row in records:
        if (row.category != request["category"] or _text(row.service) != service
                or row.location_mode != request["location_mode"] or _text(row.city) != city
                or (district is not None and (not row.district or _text(row.district) != district))):
            continue
        if row.provider_id in seen:
            raise ValueError("ambiguous service record for provider")
        seen.add(row.provider_id)
        item = row.snapshot(now)
        if (provider_channel in item["allowed_channels"]
                and available >= timedelta(minutes=item["duration_minutes"])):
            matches.append(item)
    return {
        "schema": SCHEMA,
        "candidates": sorted(matches, key=lambda x: x["provider_id"])[:3],
        "execution_authority": False,
        "production_gate": "HOLD",
    }
