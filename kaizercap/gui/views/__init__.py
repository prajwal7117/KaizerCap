"""The eight KaizerCap views."""

from __future__ import annotations

from .advanced_view import AdvancedView
from .base import View
from .capture_view import CaptureView
from .dns_view import DnsView
from .events_view import EventsView
from .lan_view import LanView
from .loot_view import LootView
from .recon_view import ReconView
from .web_view import WebView

VIEWS = [
    EventsView, LanView, WebView, CaptureView,
    LootView, DnsView, ReconView, AdvancedView,
]

__all__ = [
    "View", "VIEWS", "EventsView", "LanView", "WebView", "CaptureView",
    "LootView", "DnsView", "ReconView", "AdvancedView",
]
