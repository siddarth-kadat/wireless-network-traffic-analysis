"""E1: CSV Log Parser and Normalizer Module.

Streams, validates, maps, and normalizes CSV network traffic logs into
ProcessedRecord and ProcessingErrorRecord instances matching the approved
E1/E2/E3/E4 data contract.

Supports:
- Standard NetWatch/SOC CSV headers
- Wireshark / Tshark dotted CSV exports (e.g. frame.number, frame.time_relative, ip.src, tcp.srcport)
- Zeek network log headers (e.g. ts, id.orig_h, id.resp_h, id.orig_p, id.resp_p, proto)
- Explicit user-provided manual column mapping overrides
- Deterministic protocol inference with ambiguity rejection
- Relative timestamp preservation without fabricating absolute dates
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import ipaddress
import math
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union
import uuid

from ...common.constants import ProtocolType, ValidationStatus
from ...common.logger import get_logger
from .log_processor import MAC_REGEX, ProcessedRecord, ProcessingCounters, ProcessingErrorRecord

logger = get_logger(__name__)

# Canonical fields exposed to automatic & manual mapping
ALLOWED_MANUAL_CANONICAL_FIELDS: Set[str] = {
    "timestamp",
    "relative_timestamp",
    "source_address",
    "destination_address",
    "source_mac",
    "destination_mac",
    "protocol",
    "packet_length",
    "source_port",
    "destination_port",
    "ssid",
    "bssid",
    "packet_index",
    "captured_length",
    "frame_type",
    "frame_subtype",
    "channel",
    "signal_strength",
    "ip_ttl",
    "payload_size",
    "tcp_flags",
    "tcp_window_size",
    "tcp_ack_rtt",
    "link_layer_type",
    "network_protocol",
}

# Canonical fields where multiple protocol-scoped source columns may legitimately
# coexist in a single export (e.g. ip.src + ipv6.src, or tcp.srcport + udp.srcport).
MULTI_LAYER_CANONICAL_FIELDS: Set[str] = {
    "source_address",
    "destination_address",
    "source_port",
    "destination_port",
}

# Protocol-specific normalized header keys that remain distinct even when merged
# into multi-layer canonical fields so we know which protocol layer populated a value.
LAYER_SCOPED_HEADER_TAGS: Dict[str, Tuple[str, str]] = {
    "ip_src": ("source_address", "ipv4"),
    "ipv4_src": ("source_address", "ipv4"),
    "ipv6_src": ("source_address", "ipv6"),
    "arp_src_proto_ipv4": ("source_address", "arp"),
    "ip_dst": ("destination_address", "ipv4"),
    "ipv4_dst": ("destination_address", "ipv4"),
    "ipv6_dst": ("destination_address", "ipv6"),
    "arp_dst_proto_ipv4": ("destination_address", "arp"),
    "tcp_srcport": ("source_port", "tcp"),
    "udp_srcport": ("source_port", "udp"),
    "tcp_dstport": ("destination_port", "tcp"),
    "udp_dstport": ("destination_port", "udp"),
}

# Unambiguous documented CSV header aliases -> canonical internal field names.
# Keys are matched after normalize_header_key() (lowercase, whitespace/dots/hyphens -> '_').
CSV_HEADER_ALIASES: Dict[str, str] = {
    # Packet index / frame number
    "frame_number": "packet_index",
    "packet_index": "packet_index",
    "packet_number": "packet_index",
    "pkt_num": "packet_index",
    "no": "packet_index",
    # Absolute timestamp
    "timestamp": "timestamp",
    "time": "timestamp",
    "datetime": "timestamp",
    "capture_time": "timestamp",
    "ts": "timestamp",
    "frame_time": "timestamp",
    "frame_time_epoch": "timestamp",
    "epoch_time": "timestamp",
    "event_time": "timestamp",
    "date_time": "timestamp",
    # Relative timestamp
    "frame_time_relative": "relative_timestamp",
    "relative_timestamp": "relative_timestamp",
    "relative_time": "relative_timestamp",
    "time_relative": "relative_timestamp",
    "rel_time": "relative_timestamp",
    "delta_time": "relative_timestamp",
    # Source IP / address
    "source_address": "source_address",
    "source_ip": "source_address",
    "src_ip": "source_address",
    "src": "source_address",
    "ip_src": "source_address",
    "ipv4_src": "source_address",
    "ipv6_src": "source_address",
    "ip_source": "source_address",
    "srcip": "source_address",
    "srcaddr": "source_address",
    "id_orig_h": "source_address",
    "orig_ip": "source_address",
    "sender_ip": "source_address",
    "arp_src_proto_ipv4": "source_address",
    # Destination IP / address
    "destination_address": "destination_address",
    "destination_ip": "destination_address",
    "dst_ip": "destination_address",
    "dest": "destination_address",
    "dest_ip": "destination_address",
    "ip_dst": "destination_address",
    "ipv4_dst": "destination_address",
    "ipv6_dst": "destination_address",
    "ip_dest": "destination_address",
    "dstip": "destination_address",
    "dstaddr": "destination_address",
    "id_resp_h": "destination_address",
    "resp_ip": "destination_address",
    "target_ip": "destination_address",
    "arp_dst_proto_ipv4": "destination_address",
    # Source MAC
    "source_mac": "source_mac",
    "src_mac": "source_mac",
    "eth_src": "source_mac",
    "mac_src": "source_mac",
    "wlan_sa": "source_mac",
    "wlan_ta": "source_mac",
    "srcmac": "source_mac",
    "orig_l2_addr": "source_mac",
    # Destination MAC
    "destination_mac": "destination_mac",
    "dst_mac": "destination_mac",
    "dest_mac": "destination_mac",
    "eth_dst": "destination_mac",
    "mac_dst": "destination_mac",
    "wlan_da": "destination_mac",
    "wlan_ra": "destination_mac",
    "dstmac": "destination_mac",
    "resp_l2_addr": "destination_mac",
    # Protocol
    "protocol": "protocol",
    "proto": "protocol",
    "transport_protocol": "protocol",
    "_ws_col_protocol": "protocol",
    "ws_col_protocol": "protocol",
    "ip_proto": "ip_proto",
    "service": "protocol",
    # Wireless SSID / BSSID
    "ssid": "ssid",
    "wireless_ssid": "ssid",
    "network_name": "ssid",
    "wlan_ssid": "ssid",
    "essid": "ssid",
    "bssid": "bssid",
    "ap_mac": "bssid",
    "wlan_bssid": "bssid",
    # Packet length
    "packet_length": "packet_length",
    "length": "packet_length",
    "frame_length": "packet_length",
    "frame_len": "packet_length",
    "ip_len": "packet_length",
    "pkt_len": "packet_length",
    "orig_bytes": "packet_length",
    "len": "packet_length",
    "captured_length": "captured_length",
    "cap_len": "captured_length",
    "frame_cap_len": "captured_length",
    # Ports
    "source_port": "source_port",
    "src_port": "source_port",
    "tcp_srcport": "source_port",
    "udp_srcport": "source_port",
    "id_orig_p": "source_port",
    "sport": "source_port",
    "srcport": "source_port",
    "destination_port": "destination_port",
    "dst_port": "destination_port",
    "dest_port": "destination_port",
    "tcp_dstport": "destination_port",
    "udp_dstport": "destination_port",
    "id_resp_p": "destination_port",
    "dport": "destination_port",
    "dstport": "destination_port",
    # TCP / ICMP / Wireless extra attributes
    "tcp_flags": "tcp_flags",
    "tcp_flags_str": "tcp_flags",
    "tcp_window_size": "tcp_window_size",
    "tcp_window_size_value": "tcp_window_size",
    "window_size": "tcp_window_size",
    "tcp_analysis_ack_rtt": "tcp_ack_rtt",
    "tcp_ack_rtt": "tcp_ack_rtt",
    "ack_rtt": "tcp_ack_rtt",
    "icmp_type": "icmp_type",
    "icmp_code": "icmp_code",
    "frame_type": "frame_type",
    "wlan_fc_type": "frame_type",
    "frame_subtype": "frame_subtype",
    "wlan_fc_subtype": "frame_subtype",
    "channel": "channel",
    "wlan_radio_channel": "channel",
    "radiotap_channel_freq": "channel",
    "signal_strength": "signal_strength",
    "rssi": "signal_strength",
    "radiotap_dbm_antsignal": "signal_strength",
    "wlan_radio_signal_dbm": "signal_strength",
    "ip_ttl": "ip_ttl",
    "ttl": "ip_ttl",
    "payload_size": "payload_size",
    "tcp_len": "payload_size",
    "udp_length": "payload_size",
    "link_layer_type": "link_layer_type",
    "network_protocol": "network_protocol",
    "eth_type": "network_protocol",
}

# Canonical normalized protocol names compatible with E2 detection rules
PROTOCOL_NORMALIZATION: Dict[str, str] = {
    "ethernet": ProtocolType.ETHERNET.value,
    "eth": ProtocolType.ETHERNET.value,
    "ipv4": ProtocolType.IPV4.value,
    "ip": ProtocolType.IPV4.value,
    "ipv6": ProtocolType.IPV6.value,
    "arp": ProtocolType.ARP.value,
    "tcp": ProtocolType.TCP.value,
    "udp": ProtocolType.UDP.value,
    "icmp": ProtocolType.ICMP.value,
    "icmpv6": ProtocolType.ICMPV6.value,
    "icmp6": ProtocolType.ICMPV6.value,
    "802.11": ProtocolType.DOT11.value,
    "dot11": ProtocolType.DOT11.value,
    "wlan": ProtocolType.DOT11.value,
    "wifi": ProtocolType.DOT11.value,
    "802.11_mgmt": ProtocolType.DOT11_MGMT.value,
    "802.11 mgmt": ProtocolType.DOT11_MGMT.value,
    "dot11_mgmt": ProtocolType.DOT11_MGMT.value,
    "wlan_mgmt": ProtocolType.DOT11_MGMT.value,
    "802.11_ctrl": ProtocolType.DOT11_CTRL.value,
    "802.11 ctrl": ProtocolType.DOT11_CTRL.value,
    "dot11_ctrl": ProtocolType.DOT11_CTRL.value,
    "wlan_ctrl": ProtocolType.DOT11_CTRL.value,
    "802.11_data": ProtocolType.DOT11_DATA.value,
    "802.11 data": ProtocolType.DOT11_DATA.value,
    "dot11_data": ProtocolType.DOT11_DATA.value,
    "wlan_data": ProtocolType.DOT11_DATA.value,
    "dns": ProtocolType.DNS.value,
    "dhcp": ProtocolType.DHCP.value,
    "radiotap": ProtocolType.RADIOTAP.value,
    "eapol": "EAPOL",
    "http": "HTTP",
    "https": "HTTPS",
    "tls": "TLS",
    "ssh": "SSH",
}

IP_PROTO_NUMBER_MAP: Dict[str, str] = {
    "1": ProtocolType.ICMP.value,
    "6": ProtocolType.TCP.value,
    "17": ProtocolType.UDP.value,
    "58": ProtocolType.ICMPV6.value,
}

# Protocol indicator keys checked for unambiguous protocol inference
TCP_INDICATOR_KEYS = {
    "tcp_srcport",
    "tcp_dstport",
    "tcp_flags",
    "tcp_flags_str",
    "tcp_window_size",
    "tcp_window_size_value",
    "tcp_analysis_ack_rtt",
    "tcp_ack_rtt",
}
UDP_INDICATOR_KEYS = {"udp_srcport", "udp_dstport"}
WLAN_INDICATOR_KEYS = {
    "wlan_fc_type",
    "wlan_fc_subtype",
    "wlan_ssid",
    "wlan_bssid",
    "wlan_sa",
    "wlan_ta",
    "wlan_da",
    "wlan_ra",
    "radiotap_dbm_antsignal",
    "frame_type",
    "frame_subtype",
    "ssid",
    "bssid",
}
ICMP_INDICATOR_KEYS = {"icmp_type", "icmp_code"}
ARP_INDICATOR_KEYS = {"arp_src_proto_ipv4", "arp_dst_proto_ipv4"}

MIN_EPOCH_TIMESTAMP_SECONDS = 946684800.0  # 2000-01-01T00:00:00Z (prevents confusing relative seconds with Unix epoch)
MAX_DEDUP_CACHE_SIZE = 200_000


@dataclass
class CsvHeaderValidationResult:
    """Result of validating and mapping CSV headers."""

    is_valid: bool
    validation_status: ValidationStatus
    column_map: Dict[int, str] = field(default_factory=dict)  # col_idx -> canonical_field
    column_norm_keys: Dict[int, str] = field(default_factory=dict)  # col_idx -> normalized key
    extra_columns: Dict[int, str] = field(default_factory=dict)  # col_idx -> trimmed header name
    detected_mapping: Dict[str, str] = field(default_factory=dict)  # canonical_field -> header
    raw_headers: List[str] = field(default_factory=list)
    missing_requirements: List[str] = field(default_factory=list)
    inferred_protocol_capable: bool = False
    auto_mapping_confident: bool = False
    errors: List[str] = field(default_factory=list)


@dataclass
class CsvInspectionResult:
    """Header & preview inspection payload for manual mapping fallback."""

    file_name: str
    auto_mapping_confident: bool
    headers: List[str] = field(default_factory=list)
    detected_mapping: Dict[str, str] = field(default_factory=dict)
    missing_requirements: List[str] = field(default_factory=list)
    ambiguous_columns: List[str] = field(default_factory=list)
    inferred_protocol_capable: bool = False
    preview_rows: List[Dict[str, str]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


@dataclass
class CsvParseOutcome:
    """Complete outcome of parsing and normalizing a CSV traffic file."""

    is_valid_file: bool
    validation_status: ValidationStatus
    records: List[ProcessedRecord] = field(default_factory=list)
    errors: List[ProcessingErrorRecord] = field(default_factory=list)
    file_errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    counters: ProcessingCounters = field(default_factory=ProcessingCounters)
    mapped_columns: Dict[str, str] = field(default_factory=dict)
    protocol_sources: Dict[str, int] = field(default_factory=lambda: {"explicit": 0, "inferred": 0})
    timestamp_modes: Dict[str, int] = field(
        default_factory=lambda: {"absolute": 0, "derived_from_capture_start": 0, "relative_only": 0}
    )


@dataclass
class CsvBenchmarkInput:
    """Preloaded CSV header metadata and raw rows shared between sequential and concurrent runs."""

    file_name: str
    is_valid_file: bool
    validation_status: ValidationStatus
    raw_rows: List[Tuple[int, int, List[str]]] = field(default_factory=list)
    header_result: Optional[CsvHeaderValidationResult] = None
    expected_col_count: int = 0
    capture_start_dt: Optional[datetime] = None
    mapped_columns: Dict[str, str] = field(default_factory=dict)
    file_errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


class CsvParser:
    """Streaming validator, mapper, and normalizer for wireless/network CSV logs."""

    def __init__(self, max_rows: Optional[int] = None) -> None:
        self.max_rows = max_rows

    @staticmethod
    def normalize_header_key(raw_header: str) -> str:
        """Normalizes a CSV header string (trim, lowercase, dotted/hyphenated/spaced -> underscore)."""
        cleaned = raw_header.strip().lower()
        return re.sub(r"[\s\-\.]+", "_", cleaned).strip("_")

    def validate_headers(
        self,
        raw_headers: List[str],
        manual_mapping: Optional[Dict[str, str]] = None,
    ) -> CsvHeaderValidationResult:
        """Validates CSV column headers, applies optional manual overrides, and checks required fields."""
        result = CsvHeaderValidationResult(
            is_valid=False,
            validation_status=ValidationStatus.INVALID,
            raw_headers=raw_headers,
        )

        if not raw_headers:
            result.errors.append("CSV file contains no header row.")
            return result

        # Index trimmed headers & check duplicates first
        seen_raw: Dict[str, int] = {}
        trimmed_headers: List[str] = []
        norm_keys: List[str] = []
        for idx, raw_col in enumerate(raw_headers):
            trimmed = raw_col.strip()
            if not trimmed:
                result.errors.append(f"Empty column header found at column #{idx + 1}.")
                return result
            norm_key = self.normalize_header_key(trimmed)
            if norm_key in seen_raw:
                result.errors.append(
                    f"Duplicate CSV column header '{trimmed}' (matches column #{seen_raw[norm_key] + 1})."
                )
                return result
            seen_raw[norm_key] = idx
            trimmed_headers.append(trimmed)
            norm_keys.append(norm_key)
            result.column_norm_keys[idx] = norm_key

        # Validate explicit manual mapping overrides (canonical_field -> raw csv header)
        manual_col_to_canonical: Dict[int, str] = {}
        manual_canonical_fields: Set[str] = set()
        if manual_mapping:
            header_lookup = {h: i for i, h in enumerate(trimmed_headers)}
            header_lookup_ci = {h.lower(): i for i, h in enumerate(trimmed_headers)}
            for canon_field, csv_header in manual_mapping.items():
                if not csv_header or not str(csv_header).strip():
                    continue
                clean_canon = str(canon_field).strip()
                clean_csv_hdr = str(csv_header).strip()
                if clean_canon not in ALLOWED_MANUAL_CANONICAL_FIELDS:
                    result.errors.append(f"Unsupported manual target field '{clean_canon}'.")
                    return result
                col_idx = header_lookup.get(clean_csv_hdr)
                if col_idx is None:
                    col_idx = header_lookup_ci.get(clean_csv_hdr.lower())
                if col_idx is None:
                    result.errors.append(
                        f"Manual mapping references unknown CSV header '{clean_csv_hdr}'."
                    )
                    return result
                if col_idx in manual_col_to_canonical:
                    result.errors.append(
                        f"CSV column '{clean_csv_hdr}' cannot be mapped to multiple fields."
                    )
                    return result
                if clean_canon in manual_canonical_fields:
                    result.errors.append(
                        f"Multiple CSV columns mapped to canonical field '{clean_canon}'."
                    )
                    return result
                manual_col_to_canonical[col_idx] = clean_canon
                manual_canonical_fields.add(clean_canon)

        canonical_sources: Dict[str, List[str]] = {}
        canonical_norm_sources: Dict[str, List[str]] = {}

        for idx, (trimmed, norm_key) in enumerate(zip(trimmed_headers, norm_keys)):
            canonical: Optional[str] = None

            if idx in manual_col_to_canonical:
                canonical = manual_col_to_canonical[idx]
            elif norm_key in CSV_HEADER_ALIASES:
                candidate = CSV_HEADER_ALIASES[norm_key]
                # Skip automatic binding for a column if user explicitly took this canonical slot manually
                if candidate not in manual_canonical_fields:
                    canonical = candidate

            if canonical:
                existing = canonical_sources.get(canonical, [])
                if existing:
                    # Only permit multiple source columns when they represent distinct protocol layers
                    # (e.g. ip.src + ipv6.src, or tcp.srcport + udp.srcport).
                    prev_norms = canonical_norm_sources.get(canonical, [])
                    both_layer_distinct = (
                        canonical in MULTI_LAYER_CANONICAL_FIELDS
                        and norm_key in LAYER_SCOPED_HEADER_TAGS
                        and all(pn in LAYER_SCOPED_HEADER_TAGS and pn != norm_key for pn in prev_norms)
                    )
                    if not both_layer_distinct:
                        result.errors.append(
                            f"Ambiguous CSV headers: both '{existing[0]}' and '{trimmed}' map to '{canonical}'."
                        )
                        return result
                canonical_sources.setdefault(canonical, []).append(trimmed)
                canonical_norm_sources.setdefault(canonical, []).append(norm_key)
                result.column_map[idx] = canonical
                result.detected_mapping.setdefault(canonical, trimmed)
            else:
                result.extra_columns[idx] = trimmed

        # Required columns evaluation
        mapped_fields = set(canonical_sources.keys())
        present_norm_keys = set(norm_keys)

        inferred_proto_ready = bool(
            present_norm_keys & (TCP_INDICATOR_KEYS | UDP_INDICATOR_KEYS | WLAN_INDICATOR_KEYS | ICMP_INDICATOR_KEYS | ARP_INDICATOR_KEYS)
        )
        result.inferred_protocol_capable = inferred_proto_ready

        missing_required: List[str] = []
        missing_short: List[str] = []

        if "timestamp" not in mapped_fields and "relative_timestamp" not in mapped_fields:
            missing_required.append(
                "timestamp or relative_timestamp (e.g. timestamp, frame.time, frame.time_epoch, frame.time_relative, ts)"
            )
            missing_short.append("timestamp")

        if "protocol" not in mapped_fields and "ip_proto" not in mapped_fields and not inferred_proto_ready:
            missing_required.append(
                "protocol (or unambiguous protocol-specific fields like tcp.srcport, udp.srcport, wlan.fc.subtype, icmp.type, arp.src.proto_ipv4)"
            )
            missing_short.append("protocol")

        has_endpoint_col = bool(
            mapped_fields
            & {
                "source_address",
                "destination_address",
                "source_mac",
                "destination_mac",
                "source_port",
                "destination_port",
            }
        )
        if not has_endpoint_col:
            missing_required.append(
                "network address/MAC or transport port columns (e.g. ip.src/ip.dst, eth.src/eth.dst, tcp.srcport/tcp.dstport)"
            )
            missing_short.append("endpoints")

        result.missing_requirements = missing_short

        if missing_required:
            result.errors.append(
                "Missing required CSV column(s): " + "; ".join(missing_required)
            )
            return result

        result.is_valid = True
        result.auto_mapping_confident = True
        result.validation_status = ValidationStatus.VALID
        return result

    def inspect_csv_headers(
        self,
        file_path: Union[str, Path],
        preview_limit: int = 5,
    ) -> CsvInspectionResult:
        """Reads only CSV header row and first N rows to assess auto-mapping confidence."""
        path_obj = Path(file_path).resolve()
        insp = CsvInspectionResult(
            file_name=path_obj.name,
            auto_mapping_confident=False,
        )

        if not path_obj.exists() or not path_obj.is_file() or path_obj.stat().st_size == 0:
            insp.errors.append("CSV file is empty or missing.")
            return insp

        try:
            with open(path_obj, "rb") as raw_f:
                if b"\x00" in raw_f.read(8192):
                    insp.errors.append("Malformed CSV: binary NUL bytes detected in file.")
                    return insp

            with open(path_obj, "r", encoding="utf-8-sig", newline="") as f:
                reader = csv.reader(f)
                try:
                    raw_headers = next(reader)
                except StopIteration:
                    insp.errors.append("CSV file contains no header row.")
                    return insp

                insp.headers = [h.strip() for h in raw_headers]
                hdr_res = self.validate_headers(raw_headers)
                insp.detected_mapping = dict(hdr_res.detected_mapping)
                insp.missing_requirements = list(hdr_res.missing_requirements)
                insp.inferred_protocol_capable = hdr_res.inferred_protocol_capable
                insp.auto_mapping_confident = hdr_res.is_valid
                if not hdr_res.is_valid:
                    insp.errors.extend(hdr_res.errors)
                    insp.ambiguous_columns = [e for e in hdr_res.errors if "Ambiguous" in e or "Duplicate" in e]

                for row in reader:
                    if not row:
                        continue
                    if len(insp.preview_rows) >= preview_limit:
                        break
                    row_dict = {
                        insp.headers[idx]: (row[idx].strip() if idx < len(row) else "")
                        for idx in range(len(insp.headers))
                    }
                    insp.preview_rows.append(row_dict)

        except UnicodeDecodeError as exc:
            insp.errors.append(f"Unsupported CSV encoding (expected UTF-8): {exc}")
        except csv.Error as exc:
            insp.errors.append(f"Malformed CSV syntax: {exc}")
        except Exception as exc:
            insp.errors.append(f"CSV header inspection failed: {exc}")

        return insp

    @staticmethod
    def _parse_absolute_timestamp(raw_val: str) -> Optional[str]:
        """Parses an absolute ISO 8601 or Unix epoch timestamp string into ISO 8601 UTC."""
        val = raw_val.strip()
        if not val:
            return None

        # Check numeric Unix epoch seconds (must be >= 2000-01-01 to avoid relative timestamps!)
        try:
            num_val = float(val)
            if not math.isfinite(num_val) or num_val < MIN_EPOCH_TIMESTAMP_SECONDS:
                return None
            dt = datetime.fromtimestamp(num_val, tz=timezone.utc)
            return dt.isoformat()
        except (ValueError, OverflowError, OSError):
            pass

        if len(val) < 10:
            return None

        normalized = val.replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(normalized)
        except ValueError:
            return None

        if "T" not in val and " " not in val and ":" not in val:
            return None

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.isoformat()

    @staticmethod
    def _parse_relative_timestamp(raw_val: str) -> float:
        """Parses a numeric relative timestamp (seconds from capture start)."""
        val = raw_val.strip()
        if not val:
            raise ValueError("Relative timestamp value is empty")
        try:
            sec = float(val)
        except ValueError as exc:
            raise ValueError(f"Invalid numeric relative timestamp '{raw_val}'") from exc
        if not math.isfinite(sec) or sec < 0:
            raise ValueError(f"Relative timestamp must be finite and >= 0, got '{raw_val}'")
        return sec

    @staticmethod
    def _parse_capture_start_time(raw_val: Optional[str]) -> Optional[datetime]:
        """Parses an optional capture_start_time ISO string into timezone-aware UTC datetime."""
        if not raw_val or not str(raw_val).strip():
            return None
        iso = CsvParser._parse_absolute_timestamp(str(raw_val))
        if iso is None:
            raise ValueError(f"Invalid capture_start_time ISO timestamp '{raw_val}'")
        return datetime.fromisoformat(iso)

    @staticmethod
    def _validate_ip(raw_val: str) -> Optional[str]:
        """Validates an IPv4/IPv6 string via ipaddress module."""
        clean = raw_val.strip()
        if not clean:
            return None
        addr = ipaddress.ip_address(clean)
        return str(addr)

    @staticmethod
    def _validate_mac(raw_val: str) -> Optional[str]:
        """Validates and normalizes MAC address to lowercase colon-separated hex."""
        clean = raw_val.strip().lower().replace("-", ":")
        if not clean:
            return None
        if not MAC_REGEX.match(clean):
            raise ValueError(f"Invalid MAC address '{raw_val}'")
        return clean

    @staticmethod
    def _normalize_protocol(raw_val: str) -> str:
        """Validates and normalizes explicit protocol strings consistently with E2."""
        clean = raw_val.strip()
        if not clean:
            raise ValueError("Protocol value is empty")
        key = clean.lower()
        if key in IP_PROTO_NUMBER_MAP:
            return IP_PROTO_NUMBER_MAP[key]
        if key not in PROTOCOL_NORMALIZATION:
            raise ValueError(f"Unsupported or invalid protocol '{raw_val}'")
        return PROTOCOL_NORMALIZATION[key]

    @staticmethod
    def _infer_protocol(populated_norm_keys: Set[str], mapped: Dict[str, Any]) -> Tuple[str, str]:
        """Deterministically infers protocol from non-empty protocol-specific row fields.

        Raises:
            ValueError: If zero protocol clues exist or multiple mutually exclusive protocols conflict.
        """
        candidates: Set[str] = set()
        evidence_fields: List[str] = []

        if populated_norm_keys & TCP_INDICATOR_KEYS:
            candidates.add(ProtocolType.TCP.value)
            evidence_fields.extend(sorted(populated_norm_keys & TCP_INDICATOR_KEYS))

        if populated_norm_keys & UDP_INDICATOR_KEYS:
            candidates.add(ProtocolType.UDP.value)
            evidence_fields.extend(sorted(populated_norm_keys & UDP_INDICATOR_KEYS))

        if populated_norm_keys & ICMP_INDICATOR_KEYS:
            candidates.add(ProtocolType.ICMP.value)
            evidence_fields.extend(sorted(populated_norm_keys & ICMP_INDICATOR_KEYS))

        if populated_norm_keys & ARP_INDICATOR_KEYS:
            candidates.add(ProtocolType.ARP.value)
            evidence_fields.extend(sorted(populated_norm_keys & ARP_INDICATOR_KEYS))

        if populated_norm_keys & WLAN_INDICATOR_KEYS:
            ftype = str(mapped.get("frame_type") or "").strip().lower()
            if ftype in ("0", "management", "mgmt"):
                candidates.add(ProtocolType.DOT11_MGMT.value)
            elif ftype in ("1", "control", "ctrl"):
                candidates.add(ProtocolType.DOT11_CTRL.value)
            elif ftype in ("2", "data"):
                candidates.add(ProtocolType.DOT11_DATA.value)
            else:
                candidates.add(ProtocolType.DOT11.value)
            evidence_fields.extend(sorted(populated_norm_keys & WLAN_INDICATOR_KEYS))

        # IP proto number if mapped explicitly
        raw_ip_proto = str(mapped.get("ip_proto") or "").strip()
        if raw_ip_proto:
            if raw_ip_proto in IP_PROTO_NUMBER_MAP:
                candidates.add(IP_PROTO_NUMBER_MAP[raw_ip_proto])
                evidence_fields.append(f"ip_proto={raw_ip_proto}")
            else:
                raise ValueError(f"Unsupported ip_proto value '{raw_ip_proto}'")

        if not candidates:
            raise ValueError(
                "Unable to determine protocol: missing protocol value and no unambiguous protocol fields populated"
            )

        if len(candidates) > 1:
            raise ValueError(
                f"Ambiguous protocol inference: conflicting clues for {sorted(candidates)} "
                f"from fields {evidence_fields}"
            )

        chosen = next(iter(candidates))
        return chosen, f"Inferred from fields: {', '.join(evidence_fields)}"

    @staticmethod
    def _parse_optional_int(raw_val: Optional[str], field_name: str, min_val: Optional[int] = None) -> Optional[int]:
        """Validates optional integer field without inventing defaults."""
        if raw_val is None:
            return None
        clean = raw_val.strip()
        if not clean:
            return None
        try:
            val = int(clean)
        except ValueError as exc:
            raise ValueError(f"Invalid integer for '{field_name}': '{raw_val}'") from exc
        if min_val is not None and val < min_val:
            raise ValueError(f"'{field_name}' must be >= {min_val}, got {val}")
        return val

    @staticmethod
    def _parse_optional_float(raw_val: Optional[str], field_name: str, min_val: Optional[float] = None) -> Optional[float]:
        """Validates optional finite float field without inventing defaults."""
        if raw_val is None:
            return None
        clean = raw_val.strip()
        if not clean:
            return None
        try:
            val = float(clean)
        except ValueError as exc:
            raise ValueError(f"Invalid float for '{field_name}': '{raw_val}'") from exc
        if not math.isfinite(val):
            raise ValueError(f"Non-finite float for '{field_name}': '{raw_val}'")
        if min_val is not None and val < min_val:
            raise ValueError(f"'{field_name}' must be >= {min_val}, got {val}")
        return val

    def load_csv_rows(
        self,
        file_path: Union[str, Path],
        column_mapping: Optional[Dict[str, str]] = None,
        capture_start_time: Optional[str] = None,
    ) -> CsvBenchmarkInput:
        """Streams a CSV file once, validates headers, and preloads raw rows for E1 processing."""
        path_obj = Path(file_path).resolve()
        loaded = CsvBenchmarkInput(
            file_name=path_obj.name,
            is_valid_file=False,
            validation_status=ValidationStatus.INVALID,
        )

        if not path_obj.exists() or not path_obj.is_file():
            loaded.file_errors.append(f"CSV file not found: {path_obj}")
            return loaded

        if path_obj.stat().st_size == 0:
            loaded.file_errors.append("CSV file is empty (0 bytes).")
            return loaded

        try:
            capture_start_dt = self._parse_capture_start_time(capture_start_time)
        except ValueError as exc:
            loaded.file_errors.append(str(exc))
            return loaded

        # Guard against NUL bytes / binary content disguised as CSV
        try:
            with open(path_obj, "rb") as raw_f:
                sample = raw_f.read(8192)
                if b"\x00" in sample:
                    loaded.file_errors.append("Malformed CSV: binary NUL bytes detected in file.")
                    return loaded
        except OSError as exc:
            loaded.file_errors.append(f"Unable to read CSV file: {exc}")
            return loaded

        try:
            with open(path_obj, "r", encoding="utf-8-sig", newline="") as f:
                reader = csv.reader(f)

                try:
                    raw_headers = next(reader)
                except StopIteration:
                    loaded.file_errors.append("CSV file is empty and contains no headers.")
                    return loaded

                hdr_res = self.validate_headers(raw_headers, manual_mapping=column_mapping)
                if not hdr_res.is_valid:
                    loaded.file_errors.extend(hdr_res.errors)
                    loaded.validation_status = hdr_res.validation_status
                    return loaded

                loaded.header_result = hdr_res
                loaded.expected_col_count = len(raw_headers)
                loaded.capture_start_dt = capture_start_dt
                loaded.mapped_columns = {
                    raw_headers[idx].strip(): canon for idx, canon in hdr_res.column_map.items()
                }

                data_row_count = 0
                for csv_line_num, raw_row in enumerate(reader, start=2):
                    if len(raw_row) == 0:
                        continue
                    data_row_count += 1
                    loaded.raw_rows.append((csv_line_num, data_row_count, raw_row))
                    if self.max_rows and data_row_count >= self.max_rows:
                        loaded.warnings.append(
                            f"CSV processing stopped after reaching max_rows={self.max_rows}."
                        )
                        break

                if data_row_count == 0:
                    loaded.file_errors.append(
                        "CSV file contains headers only and no traffic data rows."
                    )
                    return loaded

                loaded.is_valid_file = True
                loaded.validation_status = ValidationStatus.VALID
                return loaded

        except UnicodeDecodeError as exc:
            loaded.file_errors.append(
                f"Unsupported or invalid CSV text encoding (expected UTF-8 / UTF-8 BOM): {exc}"
            )
            return loaded
        except csv.Error as exc:
            loaded.file_errors.append(f"Malformed CSV syntax: {exc}")
            return loaded
        except Exception as exc:
            loaded.file_errors.append(f"Unexpected CSV parsing failure: {exc}")
            logger.error("Unexpected CSV parsing failure for '%s': %s", path_obj.name, exc)
            return loaded

    def normalize_csv_row(
        self,
        csv_line_num: int,
        data_row_idx: int,
        raw_row: List[str],
        hdr_res: CsvHeaderValidationResult,
        batch_id: str,
        expected_col_count: int,
        capture_start_dt: Optional[datetime],
    ) -> Tuple[
        int,
        Optional[Tuple[Any, ...]],
        Optional[ProcessedRecord],
        Optional[ProcessingErrorRecord],
        Optional[str],
        Optional[str],
    ]:
        """Thread-safe validation and normalization for a single CSV data row."""
        # Empty row containing delimiters (e.g. ",,,,")
        if all(not cell.strip() for cell in raw_row):
            return (
                csv_line_num,
                None,
                None,
                ProcessingErrorRecord(
                    error_id=str(uuid.uuid4()),
                    batch_id=batch_id,
                    log_id=None,
                    error_type="EmptyCsvRow",
                    error_message=f"Row {csv_line_num}: Row contains only empty values.",
                    error_timestamp=datetime.now(timezone.utc).isoformat(),
                ),
                None,
                None,
            )

        if len(raw_row) != expected_col_count:
            return (
                csv_line_num,
                None,
                None,
                ProcessingErrorRecord(
                    error_id=str(uuid.uuid4()),
                    batch_id=batch_id,
                    log_id=None,
                    error_type="MalformedCsvRow",
                    error_message=(
                        f"Row {csv_line_num}: Expected {expected_col_count} columns, "
                        f"found {len(raw_row)}."
                    ),
                    error_timestamp=datetime.now(timezone.utc).isoformat(),
                ),
                None,
                None,
            )

        mapped: Dict[str, str] = {}
        extra_vals: Dict[str, Any] = {}
        populated_norm_keys: Set[str] = set()
        row_conflict_error: Optional[str] = None

        for col_idx, cell_val in enumerate(raw_row):
            cleaned = cell_val.strip()
            norm_k = hdr_res.column_norm_keys[col_idx]
            if cleaned != "":
                populated_norm_keys.add(norm_k)

            if col_idx in hdr_res.column_map:
                canon = hdr_res.column_map[col_idx]
                if cleaned != "":
                    if canon in mapped and mapped[canon] != cleaned:
                        row_conflict_error = (
                            f"Conflicting non-empty values for '{canon}': "
                            f"'{mapped[canon]}' vs '{cleaned}'"
                        )
                        break
                    mapped[canon] = cleaned
            elif col_idx in hdr_res.extra_columns and cleaned != "":
                extra_vals[hdr_res.extra_columns[col_idx]] = cleaned

        try:
            if row_conflict_error:
                raise ValueError(row_conflict_error)

            # 1. Timestamp handling (absolute vs capture_start_time+relative vs relative_only)
            raw_abs_ts = mapped.get("timestamp", "")
            raw_rel_ts = mapped.get("relative_timestamp", "")
            rel_ts_sec: Optional[float] = None
            ts_iso: Optional[str] = None

            if raw_abs_ts:
                ts_iso = self._parse_absolute_timestamp(raw_abs_ts)
                if ts_iso is None:
                    raise ValueError(
                        f"Invalid or relative timestamp value '{raw_abs_ts}' in absolute timestamp column"
                    )
                timestamp_type = "absolute"
                abs_available = True
                if raw_rel_ts:
                    rel_ts_sec = self._parse_relative_timestamp(raw_rel_ts)
            elif raw_rel_ts:
                rel_ts_sec = self._parse_relative_timestamp(raw_rel_ts)
                if capture_start_dt is not None:
                    ts_iso = (capture_start_dt + timedelta(seconds=rel_ts_sec)).isoformat()
                    timestamp_type = "derived_from_capture_start"
                    abs_available = True
                else:
                    ts_iso = None
                    timestamp_type = "relative_only"
                    abs_available = False
            else:
                raise ValueError("Missing timestamp and relative_timestamp value")

            # 2. Protocol handling (explicit vs deterministic inference)
            raw_proto = mapped.get("protocol", "")
            protocol_inference_reason: Optional[str] = None
            if raw_proto:
                protocol = self._normalize_protocol(raw_proto)
                protocol_source = "explicit"
            else:
                protocol, protocol_inference_reason = self._infer_protocol(
                    populated_norm_keys, mapped
                )
                protocol_source = "inferred"

            # 3. IP & MAC addresses (optional individually, validated when present)
            src_ip = self._validate_ip(mapped.get("source_address", ""))
            dst_ip = self._validate_ip(mapped.get("destination_address", ""))
            src_mac = self._validate_mac(mapped.get("source_mac", ""))
            dst_mac = self._validate_mac(mapped.get("destination_mac", ""))

            # 4. Optional numeric, TCP/ICMP, & wireless attributes
            pkt_index = self._parse_optional_int(
                mapped.get("packet_index"), "packet_index", min_val=1
            )
            pkt_len = self._parse_optional_int(
                mapped.get("packet_length"), "packet_length", min_val=0
            )
            cap_len = self._parse_optional_int(
                mapped.get("captured_length"), "captured_length", min_val=0
            )
            if cap_len is None and pkt_len is not None:
                cap_len = pkt_len

            src_port = self._parse_optional_int(
                mapped.get("source_port"), "source_port", min_val=0
            )
            if src_port is not None and src_port > 65535:
                raise ValueError(f"source_port out of range (0-65535): {src_port}")

            dst_port = self._parse_optional_int(
                mapped.get("destination_port"), "destination_port", min_val=0
            )
            if dst_port is not None and dst_port > 65535:
                raise ValueError(f"destination_port out of range (0-65535): {dst_port}")

            has_l23_src_dst = bool((src_ip or src_mac) and (dst_ip or dst_mac))
            has_transport_ports = bool(src_port is not None and dst_port is not None)
            if not has_l23_src_dst and not has_transport_ports:
                raise ValueError(
                    "Row lacks sufficient source/destination IP, MAC, or transport port information"
                )

            channel = self._parse_optional_int(mapped.get("channel"), "channel", min_val=0)
            signal_strength = self._parse_optional_int(
                mapped.get("signal_strength"), "signal_strength"
            )
            ip_ttl = self._parse_optional_int(mapped.get("ip_ttl"), "ip_ttl", min_val=0)
            payload_size = self._parse_optional_int(
                mapped.get("payload_size"), "payload_size", min_val=0
            )
            tcp_window_size = self._parse_optional_int(
                mapped.get("tcp_window_size"), "tcp_window_size", min_val=0
            )
            tcp_ack_rtt = self._parse_optional_float(
                mapped.get("tcp_ack_rtt"), "tcp_ack_rtt", min_val=0.0
            )
            icmp_type = self._parse_optional_int(
                mapped.get("icmp_type"), "icmp_type", min_val=0
            )
            icmp_code = self._parse_optional_int(
                mapped.get("icmp_code"), "icmp_code", min_val=0
            )

            bssid = self._validate_mac(mapped.get("bssid", "")) if mapped.get("bssid") else None
            ssid = mapped.get("ssid") or None
            frame_type = mapped.get("frame_type") or None
            frame_subtype = mapped.get("frame_subtype") or None

            fingerprint = (
                ts_iso,
                rel_ts_sec,
                pkt_index,
                src_ip,
                dst_ip,
                src_mac,
                dst_mac,
                protocol,
                pkt_len,
                ssid,
                frame_type,
                frame_subtype,
                src_port,
                dst_port,
                mapped.get("tcp_flags") or None,
            )

            wireless_dict: Dict[str, Any] = {
                "bssid": bssid,
                "ssid": ssid,
                "frame_type": frame_type,
                "frame_subtype": frame_subtype,
                "channel": channel,
                "signal_strength": signal_strength,
            }

            link_layer = mapped.get("link_layer_type") or (
                "IEEE 802.11"
                if (
                    protocol.startswith("802.11")
                    or ssid is not None
                    or bssid is not None
                    or frame_type is not None
                    or frame_subtype is not None
                )
                else ("Ethernet" if (src_mac or dst_mac) else None)
            )

            net_proto = mapped.get("network_protocol")
            ip_ver = None
            if src_ip or dst_ip:
                sample_ip = src_ip or dst_ip
                ip_ver = 6 if ":" in sample_ip else 4
                if not net_proto:
                    net_proto = "IPv6" if ip_ver == 6 else "IPv4"

            transport_proto = (
                protocol if protocol in ("TCP", "UDP", "ICMP", "ICMPv6") else None
            )

            raw_details: Dict[str, Any] = {
                "source_format": "csv",
                "csv_row_number": csv_line_num,
                "protocol_source": protocol_source,
                "timestamp_type": timestamp_type,
                "absolute_timestamp_available": abs_available,
            }
            if protocol_inference_reason:
                raw_details["protocol_inference_reason"] = protocol_inference_reason
            if rel_ts_sec is not None:
                raw_details["relative_timestamp"] = rel_ts_sec
            if capture_start_dt is not None:
                raw_details["capture_start_time"] = capture_start_dt.isoformat()
            if tcp_window_size is not None:
                raw_details["tcp_window_size"] = tcp_window_size
            if tcp_ack_rtt is not None:
                raw_details["tcp_ack_rtt"] = tcp_ack_rtt
            if icmp_type is not None:
                raw_details["icmp_type"] = icmp_type
            if icmp_code is not None:
                raw_details["icmp_code"] = icmp_code
            if extra_vals:
                raw_details["csv_extra"] = extra_vals

            log_details: Dict[str, Any] = {
                "packet_index": pkt_index if pkt_index is not None else data_row_idx,
                "packet_length": pkt_len,
                "captured_length": cap_len,
                "link_layer_type": link_layer,
                "network_protocol": net_proto,
                "ip_version": ip_ver,
                "ip_ttl": ip_ttl,
                "transport_protocol": transport_proto,
                "source_port": src_port,
                "destination_port": dst_port,
                "tcp_flags": mapped.get("tcp_flags") or None,
                "wireless": wireless_dict,
                "payload_size": payload_size,
                "raw_details": raw_details,
            }

            record = ProcessedRecord(
                log_id=str(uuid.uuid4()),
                batch_id=batch_id,
                timestamp=ts_iso,
                source_address=src_ip,
                destination_address=dst_ip,
                source_mac=src_mac,
                destination_mac=dst_mac,
                protocol=protocol,
                log_details=log_details,
            )
            return csv_line_num, fingerprint, record, None, protocol_source, timestamp_type

        except ValueError as row_exc:
            return (
                csv_line_num,
                None,
                None,
                ProcessingErrorRecord(
                    error_id=str(uuid.uuid4()),
                    batch_id=batch_id,
                    log_id=None,
                    error_type="CsvRowValidationError",
                    error_message=f"Row {csv_line_num}: {row_exc}",
                    error_timestamp=datetime.now(timezone.utc).isoformat(),
                ),
                None,
                None,
            )

    def aggregate_row_results(
        self,
        csv_input: CsvBenchmarkInput,
        batch_id: str,
        row_results: Sequence[
            Tuple[
                int,
                Optional[Tuple[Any, ...]],
                Optional[ProcessedRecord],
                Optional[ProcessingErrorRecord],
                Optional[str],
                Optional[str],
            ]
        ],
    ) -> CsvParseOutcome:
        """Applies ordered duplicate-row rejection and summarizes row normalization outputs."""
        outcome = CsvParseOutcome(
            is_valid_file=False,
            validation_status=ValidationStatus.INVALID,
            mapped_columns=dict(csv_input.mapped_columns),
            warnings=list(csv_input.warnings),
        )
        seen_row_fingerprints: Set[Tuple[Any, ...]] = set()

        for csv_line_num, fingerprint, record, err_rec, proto_source, ts_mode in row_results:
            outcome.counters.total_packets += 1
            if err_rec is not None or record is None:
                outcome.counters.failed_packets += 1
                if err_rec is not None:
                    outcome.errors.append(err_rec)
                continue

            if fingerprint is not None and fingerprint in seen_row_fingerprints:
                outcome.counters.failed_packets += 1
                outcome.errors.append(
                    ProcessingErrorRecord(
                        error_id=str(uuid.uuid4()),
                        batch_id=batch_id,
                        log_id=None,
                        error_type="CsvRowValidationError",
                        error_message=f"Row {csv_line_num}: Duplicate traffic row within CSV batch",
                        error_timestamp=datetime.now(timezone.utc).isoformat(),
                    )
                )
                continue

            if fingerprint is not None and len(seen_row_fingerprints) < MAX_DEDUP_CACHE_SIZE:
                seen_row_fingerprints.add(fingerprint)

            if proto_source in outcome.protocol_sources:
                outcome.protocol_sources[proto_source] += 1
            if ts_mode in outcome.timestamp_modes:
                outcome.timestamp_modes[ts_mode] += 1

            outcome.records.append(record)
            outcome.counters.processed_packets += 1

        if outcome.counters.total_packets == 0:
            outcome.file_errors.append("CSV file contains headers only and no traffic data rows.")
            return outcome

        outcome.is_valid_file = True
        if outcome.counters.processed_packets > 0 and outcome.counters.failed_packets == 0:
            outcome.validation_status = ValidationStatus.VALID
        elif outcome.counters.processed_packets > 0:
            outcome.validation_status = ValidationStatus.PARTIALLY_READABLE
            outcome.warnings.append(
                f"CSV partially valid: {outcome.counters.processed_packets} accepted, "
                f"{outcome.counters.failed_packets} rejected."
            )
        else:
            outcome.validation_status = ValidationStatus.INVALID
            outcome.file_errors.append(
                f"All {outcome.counters.failed_packets} CSV data row(s) failed validation."
            )
        return outcome

    def process_file(
        self,
        file_path: Union[str, Path],
        batch_id: str,
        column_mapping: Optional[Dict[str, str]] = None,
        capture_start_time: Optional[str] = None,
    ) -> CsvParseOutcome:
        """Streams, validates, maps, and normalizes all rows in a CSV file."""
        csv_input = self.load_csv_rows(
            file_path=file_path,
            column_mapping=column_mapping,
            capture_start_time=capture_start_time,
        )
        if not csv_input.is_valid_file or csv_input.header_result is None:
            return CsvParseOutcome(
                is_valid_file=False,
                validation_status=csv_input.validation_status,
                file_errors=list(csv_input.file_errors),
                warnings=list(csv_input.warnings),
            )

        row_results = [
            self.normalize_csv_row(
                csv_line_num=csv_line_num,
                data_row_idx=data_row_idx,
                raw_row=raw_row,
                hdr_res=csv_input.header_result,
                batch_id=batch_id,
                expected_col_count=csv_input.expected_col_count,
                capture_start_dt=csv_input.capture_start_dt,
            )
            for csv_line_num, data_row_idx, raw_row in csv_input.raw_rows
        ]
        return self.aggregate_row_results(csv_input, batch_id=batch_id, row_results=row_results)
