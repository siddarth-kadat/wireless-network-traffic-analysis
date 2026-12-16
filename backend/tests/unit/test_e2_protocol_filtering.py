"""Regression tests for E2 protocol filtering and A05 missing-field safety."""

import json
import uuid

from backend.src.engines.e1_log_processing.log_processor import ProcessedRecord
from backend.src.engines.e2_suspicious_pattern_detection import (
    DetectionAlgorithm,
    DetectionRuleDefinition,
    SuspiciousPatternDetectionEngine,
)
from backend.src.engines.e2_suspicious_pattern_detection.rule_loader import RuleLoader


def _make_record(
    protocol: str,
    timestamp: str = "2026-12-16T12:00:00+00:00",
    src_addr: str = "192.168.1.50",
    dst_addr: str = "192.168.1.1",
    frame_subtype=None,
) -> ProcessedRecord:
    wireless = {}
    if frame_subtype is not None:
        wireless["frame_subtype"] = frame_subtype
    return ProcessedRecord(
        log_id=str(uuid.uuid4()),
        batch_id=str(uuid.uuid4()),
        timestamp=timestamp,
        source_address=src_addr,
        destination_address=dst_addr,
        source_mac="02:11:22:33:44:55",
        destination_mac="ff:ff:ff:ff:ff:ff",
        protocol=protocol,
        log_details={"packet_length": 64, "wireless": wireless},
    )


def _rwlan12_rule() -> DetectionRuleDefinition:
    raw = {
        "rule_id": 6,
        "rule_name": "R-WLAN-12 (Weak Initialization Vector)",
        "suspicious_activity": "Weak IV / WEP Frame Injection",
        "protocol": "802.11",
        "detection_condition": json.dumps(
            {
                "target_field": "protocol",
                "match_value": "802.11",
                "threshold": 1.0,
                "window_seconds": 10,
            }
        ),
        "threshold_value": 1.0,
        "time_window_seconds": 10,
        "severity": "LOW",
        "is_enabled": True,
    }
    return RuleLoader().validate_and_parse_rule(raw)


def test_rwlan12_does_not_match_tcp_udp_or_dns_records():
    """Non-wireless TCP, UDP, and DNS records must NOT match 802.11 rule R-WLAN-12."""
    engine = SuspiciousPatternDetectionEngine()
    rule = _rwlan12_rule()

    for proto in ("TCP", "UDP", "DNS"):
        rec = _make_record(protocol=proto)
        outcome = engine.evaluate_record_against_rule(rec, rule)
        assert outcome.rule_match_status is False
        assert outcome.detection_evidence.get("protocol_matched") is False
        assert outcome.observed_value is None


def test_rwlan12_matches_valid_80211_and_80211_mgmt_records():
    """Valid 802.11 and 802.11_MGMT frames still trigger R-WLAN-12."""
    engine = SuspiciousPatternDetectionEngine()
    rule = _rwlan12_rule()

    for proto in ("802.11", "802.11_MGMT"):
        rec = _make_record(protocol=proto, src_addr=None, dst_addr=None)
        outcome = engine.evaluate_record_against_rule(rec, rule)
        assert outcome.rule_match_status is True
        assert outcome.observed_value >= 1.0


def test_missing_wireless_field_does_not_match_a05_rule():
    """802.11 record missing required target_field ('frame_subtype') must not match."""
    engine = SuspiciousPatternDetectionEngine()
    rule = RuleLoader().validate_and_parse_rule(
        {
            "rule_id": 1,
            "rule_name": "R-WLAN-01-Threshold1",
            "suspicious_activity": "Deauth Broadcast Flood",
            "protocol": "802.11",
            "detection_condition": json.dumps(
                {
                    "target_field": "frame_subtype",
                    "match_value": 12,
                    "threshold": 1.0,
                    "window_seconds": 5,
                }
            ),
            "threshold_value": 1.0,
            "time_window_seconds": 5,
            "severity": "CRITICAL",
            "is_enabled": True,
        }
    )

    rec_missing = _make_record(protocol="802.11", frame_subtype=None)
    out_missing = engine.evaluate_record_against_rule(rec_missing, rule)
    assert out_missing.rule_match_status is False
    assert out_missing.detection_evidence.get("field_found") is False

    rec_present = _make_record(protocol="802.11_MGMT", frame_subtype="Deauthentication")
    out_present = engine.evaluate_record_against_rule(rec_present, rule)
    assert out_present.rule_match_status is True


def test_a05_sliding_window_preserved_and_unpolluted_by_other_protocols():
    """A05 threshold window triggers strictly when compatible-protocol records meet threshold."""
    engine = SuspiciousPatternDetectionEngine()
    rule = RuleLoader().validate_and_parse_rule(
        {
            "rule_id": 99,
            "rule_name": "WLAN_Threshold_3",
            "suspicious_activity": "Burst",
            "protocol": "802.11",
            "detection_condition": json.dumps({"target_field": "protocol", "match_value": "802.11"}),
            "threshold_value": 3.0,
            "time_window_seconds": 10,
            "severity": "HIGH",
            "is_enabled": True,
        }
    )

    # Incompatible TCP records must NOT increment the 802.11 window counter
    for i in range(5):
        tcp_rec = _make_record(protocol="TCP", timestamp=f"2026-12-16T12:00:0{i}+00:00")
        out = engine.evaluate_record_against_rule(tcp_rec, rule)
        assert out.rule_match_status is False

    # First 2 compatible 802.11 records remain below threshold=3.0; 3rd matches
    results = []
    for i in range(3):
        wlan_rec = _make_record(
            protocol="802.11_MGMT",
            src_addr="192.168.1.99",
            timestamp=f"2026-12-16T12:00:0{i}+00:00",
        )
        results.append(engine.evaluate_record_against_rule(wlan_rec, rule))

    assert [r.rule_match_status for r in results] == [False, False, True]
    assert results[2].observed_value == 3.0
