"""E1: CSV Log Parser and Normalizer Module.

Streams, validates, maps, and normalizes CSV network traffic logs into
ProcessedRecord and ProcessingErrorRecord instances matching the approved
E1/E2/E3/E4 data contract.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set, Tuple, Union
import uuid

from ...common.constants import ProtocolType, ValidationStatus
from ...common.logger import get_logger
from .log_processor import MAC_REGEX, ProcessedRecord, ProcessingCounters, ProcessingErrorRecord

logger = get_logger(__name__)

# Unambiguous documented CSV header aliases -> canonical internal field names
CSV_HEADER_ALIASES: Dict[str, str] = {
    # Timestamp
    "timestamp": "timestamp",
    "time": "timestamp",
    "datetime": "timestamp",
    "capture_time": "timestamp",
    # Source IP
    "source_address": "source_address",
    "source_ip": "source_address",
    "src_ip": "source_address",
    "src": "source_address",
    # Destination IP
    "destination_address": "destination_address",
    "destination_ip": "destination_address",
    "dst_ip": "destination_address",
    "dest": "destination_address",
    # Source MAC
    "source_mac": "source_mac",
    "src_mac": "source_mac",
    # Destination MAC
    "destination_mac": "destination_mac",
    "dst_mac": "destination_mac",
    # Protocol
    "protocol": "protocol",
    "proto": "protocol",
    "transport_protocol": "protocol",
    # Wireless SSID
    "ssid": "ssid",
    "wireless_ssid": "ssid",
    "network_name": "ssid",
    # Packet length
    "packet_length": "packet_length",
    "length": "packet_length",
    "frame_length": "packet_length",
    # Optional packet & wireless metadata fields
    "captured_length": "captured_length",
    "cap_len": "captured_length",
    "bssid": "bssid",
    "ap_mac": "bssid",
    "frame_type": "frame_type",
    "frame_subtype": "frame_subtype",
    "channel": "channel",
    "signal_strength": "signal_strength",
    "rssi": "signal_strength",
    "source_port": "source_port",
    "src_port": "source_port",
    "destination_port": "destination_port",
    "dst_port": "destination_port",
    "ip_ttl": "ip_ttl",
    "ttl": "ip_ttl",
    "payload_size": "payload_size",
    "tcp_flags": "tcp_flags",
    "link_layer_type": "link_layer_type",
    "network_protocol": "network_protocol",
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

MAX_DEDUP_CACHE_SIZE = 200_000


@dataclass
class CsvHeaderValidationResult:
    """Result of validating and mapping CSV headers."""

    is_valid: bool
    validation_status: ValidationStatus
    column_map: Dict[int, str] = field(default_factory=dict)  # col_idx -> canonical_field
    extra_columns: Dict[int, str] = field(default_factory=dict)  # col_idx -> trimmed header name
    raw_headers: List[str] = field(default_factory=list)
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


class CsvParser:
    """Streaming validator, mapper, and normalizer for wireless/network CSV logs."""

    def __init__(self, max_rows: Optional[int] = None) -> None:
        self.max_rows = max_rows

    @staticmethod
    def normalize_header_key(raw_header: str) -> str:
        """Normalizes a CSV header string for alias lookup."""
        return re.sub(r"[\s\-]+", "_", raw_header.strip().lower())

    def validate_headers(self, raw_headers: List[str]) -> CsvHeaderValidationResult:
        """Validates CSV column headers, resolves aliases, and detects duplicates/missing required fields."""
        result = CsvHeaderValidationResult(
            is_valid=False,
            validation_status=ValidationStatus.INVALID,
            raw_headers=raw_headers,
        )

        if not raw_headers:
            result.errors.append("CSV file contains no header row.")
            return result

        seen_raw: Dict[str, int] = {}
        canonical_sources: Dict[str, str] = {}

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

            if norm_key in CSV_HEADER_ALIASES:
                canonical = CSV_HEADER_ALIASES[norm_key]
                if canonical in canonical_sources:
                    result.errors.append(
                        f"Ambiguous CSV headers: both '{canonical_sources[canonical]}' and '{trimmed}' "
                        f"map to '{canonical}'."
                    )
                    return result
                canonical_sources[canonical] = trimmed
                result.column_map[idx] = canonical
            else:
                result.extra_columns[idx] = trimmed

        # Required columns check
        mapped_fields = set(canonical_sources.keys())
        missing_required: List[str] = []

        if "timestamp" not in mapped_fields:
            missing_required.append("timestamp (aliases: timestamp, time, datetime, capture_time)")
        if "protocol" not in mapped_fields:
            missing_required.append("protocol (aliases: protocol, proto, transport_protocol)")

        has_source_col = "source_address" in mapped_fields or "source_mac" in mapped_fields
        has_dest_col = "destination_address" in mapped_fields or "destination_mac" in mapped_fields

        if not has_source_col:
            missing_required.append("source address/MAC (e.g. source_address, src_ip, or source_mac)")
        if not has_dest_col:
            missing_required.append("destination address/MAC (e.g. destination_address, dst_ip, or destination_mac)")

        if missing_required:
            result.errors.append(
                "Missing required CSV column(s): " + "; ".join(missing_required)
            )
            return result

        result.is_valid = True
        result.validation_status = ValidationStatus.VALID
        return result

    @staticmethod
    def _parse_timestamp(raw_val: str) -> Optional[str]:
        """Validates and normalizes a timestamp string into ISO 8601 UTC format."""
        val = raw_val.strip()
        if not val:
            return None

        # Reject bare numeric-only strings that could accidentally parse as dates or garbage
        if len(val) < 10:
            return None

        normalized = val.replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(normalized)
        except ValueError:
            return None

        # Ensure time component is meaningful (avoid bare date without time unless parsed? Wait: require time)
        if "T" not in val and " " not in val and ":" not in val:
            return None

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.isoformat()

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
        """Validates and normalizes protocol string consistently with E2."""
        clean = raw_val.strip()
        if not clean:
            raise ValueError("Protocol value is empty")
        key = clean.lower()
        if key not in PROTOCOL_NORMALIZATION:
            raise ValueError(f"Unsupported or invalid protocol '{raw_val}'")
        return PROTOCOL_NORMALIZATION[key]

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

    def process_file(
        self,
        file_path: Union[str, Path],
        batch_id: str,
    ) -> CsvParseOutcome:
        """Streams, validates, and normalizes all rows in a CSV file."""
        path_obj = Path(file_path).resolve()
        outcome = CsvParseOutcome(
            is_valid_file=False,
            validation_status=ValidationStatus.INVALID,
        )

        if not path_obj.exists() or not path_obj.is_file():
            outcome.file_errors.append(f"CSV file not found: {path_obj}")
            return outcome

        if path_obj.stat().st_size == 0:
            outcome.file_errors.append("CSV file is empty (0 bytes).")
            return outcome

        # Guard against NUL bytes / binary content disguised as CSV
        try:
            with open(path_obj, "rb") as raw_f:
                sample = raw_f.read(8192)
                if b"\x00" in sample:
                    outcome.file_errors.append("Malformed CSV: binary NUL bytes detected in file.")
                    return outcome
        except OSError as exc:
            outcome.file_errors.append(f"Unable to read CSV file: {exc}")
            return outcome

        seen_row_fingerprints: Set[Tuple[Any, ...]] = set()

        try:
            with open(path_obj, "r", encoding="utf-8-sig", newline="") as f:
                reader = csv.reader(f)

                try:
                    raw_headers = next(reader)
                except StopIteration:
                    outcome.file_errors.append("CSV file is empty and contains no headers.")
                    return outcome

                hdr_res = self.validate_headers(raw_headers)
                if not hdr_res.is_valid:
                    outcome.file_errors.extend(hdr_res.errors)
                    outcome.validation_status = hdr_res.validation_status
                    return outcome

                outcome.mapped_columns = {
                    raw_headers[idx].strip(): canon for idx, canon in hdr_res.column_map.items()
                }
                expected_col_count = len(raw_headers)
                data_row_count = 0

                for csv_line_num, raw_row in enumerate(reader, start=2):
                    # Skip completely blank lines with zero delimiters
                    if len(raw_row) == 0:
                        continue

                    data_row_count += 1
                    outcome.counters.total_packets += 1

                    # Empty row containing delimiters (e.g. ",,,,")
                    if all(not cell.strip() for cell in raw_row):
                        outcome.counters.failed_packets += 1
                        outcome.errors.append(
                            ProcessingErrorRecord(
                                error_id=str(uuid.uuid4()),
                                batch_id=batch_id,
                                log_id=None,
                                error_type="EmptyCsvRow",
                                error_message=f"Row {csv_line_num}: Row contains only empty values.",
                                error_timestamp=datetime.now(timezone.utc).isoformat(),
                            )
                        )
                        continue

                    # Column count mismatch check (e.g. unquoted stray commas or truncated row)
                    if len(raw_row) != expected_col_count:
                        outcome.counters.failed_packets += 1
                        outcome.errors.append(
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
                            )
                        )
                        continue

                    # Map row values into canonical dictionary & extra columns
                    mapped: Dict[str, str] = {}
                    extra_vals: Dict[str, Any] = {}
                    for col_idx, cell_val in enumerate(raw_row):
                        if col_idx in hdr_res.column_map:
                            mapped[hdr_res.column_map[col_idx]] = cell_val.strip()
                        elif col_idx in hdr_res.extra_columns:
                            cleaned_extra = cell_val.strip()
                            if cleaned_extra != "":
                                extra_vals[hdr_res.extra_columns[col_idx]] = cleaned_extra

                    try:
                        # 1. Timestamp (required)
                        ts_iso = self._parse_timestamp(mapped.get("timestamp", ""))
                        if ts_iso is None:
                            raise ValueError(
                                f"Invalid or missing timestamp '{mapped.get('timestamp', '')}'"
                            )

                        # 2. Protocol (required)
                        protocol = self._normalize_protocol(mapped.get("protocol", ""))

                        # 3. IP addresses (optional individually, validated when present)
                        src_ip = self._validate_ip(mapped.get("source_address", ""))
                        dst_ip = self._validate_ip(mapped.get("destination_address", ""))

                        # 4. MAC addresses (optional individually, validated when present)
                        src_mac = self._validate_mac(mapped.get("source_mac", ""))
                        dst_mac = self._validate_mac(mapped.get("destination_mac", ""))

                        # Enforce valid source + destination presence (IP or MAC)
                        if not (src_ip or src_mac):
                            raise ValueError(
                                "Row must provide a valid source_address or source_mac"
                            )
                        if not (dst_ip or dst_mac):
                            raise ValueError(
                                "Row must provide a valid destination_address or destination_mac"
                            )

                        # 5. Optional numeric & wireless attributes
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

                        channel = self._parse_optional_int(mapped.get("channel"), "channel", min_val=0)
                        signal_strength = self._parse_optional_int(
                            mapped.get("signal_strength"), "signal_strength"
                        )
                        ip_ttl = self._parse_optional_int(mapped.get("ip_ttl"), "ip_ttl", min_val=0)
                        payload_size = self._parse_optional_int(
                            mapped.get("payload_size"), "payload_size", min_val=0
                        )

                        bssid = self._validate_mac(mapped.get("bssid", "")) if mapped.get("bssid") else None
                        ssid = mapped.get("ssid") or None
                        frame_type = mapped.get("frame_type") or None
                        frame_subtype = mapped.get("frame_subtype") or None

                        # 6. Duplicate row check within batch
                        fingerprint = (
                            ts_iso,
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
                        )
                        if fingerprint in seen_row_fingerprints:
                            raise ValueError("Duplicate traffic row within CSV batch")

                        if len(seen_row_fingerprints) < MAX_DEDUP_CACHE_SIZE:
                            seen_row_fingerprints.add(fingerprint)

                        # Build wireless metadata dict without inventing missing values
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
                        if src_ip:
                            ip_ver = 6 if ":" in src_ip else 4
                            if not net_proto:
                                net_proto = "IPv6" if ip_ver == 6 else "IPv4"

                        transport_proto = protocol if protocol in ("TCP", "UDP", "ICMP", "ICMPv6") else None

                        raw_details: Dict[str, Any] = {
                            "source_format": "csv",
                            "csv_row_number": csv_line_num,
                        }
                        if extra_vals:
                            raw_details["csv_extra"] = extra_vals

                        log_details: Dict[str, Any] = {
                            "packet_index": data_row_count,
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
                        outcome.records.append(record)
                        outcome.counters.processed_packets += 1

                    except ValueError as row_exc:
                        outcome.counters.failed_packets += 1
                        outcome.errors.append(
                            ProcessingErrorRecord(
                                error_id=str(uuid.uuid4()),
                                batch_id=batch_id,
                                log_id=None,
                                error_type="CsvRowValidationError",
                                error_message=f"Row {csv_line_num}: {row_exc}",
                                error_timestamp=datetime.now(timezone.utc).isoformat(),
                            )
                        )

                    if self.max_rows and data_row_count >= self.max_rows:
                        outcome.warnings.append(
                            f"CSV processing stopped after reaching max_rows={self.max_rows}."
                        )
                        break

                if data_row_count == 0:
                    outcome.file_errors.append(
                        "CSV file contains headers only and no traffic data rows."
                    )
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

        except UnicodeDecodeError as exc:
            outcome.file_errors.append(
                f"Unsupported or invalid CSV text encoding (expected UTF-8 / UTF-8 BOM): {exc}"
            )
            return outcome
        except csv.Error as exc:
            outcome.file_errors.append(f"Malformed CSV syntax: {exc}")
            return outcome
        except Exception as exc:
            outcome.file_errors.append(f"Unexpected CSV parsing failure: {exc}")
            logger.error("Unexpected CSV parsing failure for '%s': %s", path_obj.name, exc)
            return outcome
