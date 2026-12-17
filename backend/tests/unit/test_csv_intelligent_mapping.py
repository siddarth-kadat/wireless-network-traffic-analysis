"""Comprehensive regression tests for intelligent CSV column detection, protocol inference, and relative timestamps."""

import uuid
from pathlib import Path
import pytest

from src.common.constants import ValidationStatus
from src.engines.e1_log_processing.csv_parser import CsvParser


def test_wireshark_tshark_headers_and_tcp_protocol_inference(temp_dir: Path) -> None:
    """Wireshark/Tshark dotted headers map automatically and infer TCP from tcp.* fields."""
    p = temp_dir / "wireshark_tcp.csv"
    p.write_text(
        "frame.number,frame.time_relative,frame.len,ip.src,ip.dst,tcp.srcport,tcp.dstport,tcp.flags,tcp.window_size,tcp.analysis.ack_rtt\n"
        "41,14.350210000,100,192.168.50.20,192.168.50.10,40368,80,0x0002,64800,0.000450\n",
        encoding="utf-8",
    )

    out = CsvParser().process_file(p, batch_id="ws-1")
    assert out.is_valid_file is True
    assert out.counters.processed_packets == 1
    rec = out.records[0]
    assert rec.protocol == "TCP"
    assert rec.timestamp is None  # No capture_start_time supplied -> never fabricate absolute date
    assert rec.source_address == "192.168.50.20"
    assert rec.destination_address == "192.168.50.10"
    assert rec.log_details["packet_index"] == 41
    assert rec.log_details["packet_length"] == 100
    assert rec.log_details["source_port"] == 40368
    assert rec.log_details["destination_port"] == 80
    assert rec.log_details["tcp_flags"] == "0x0002"
    raw = rec.log_details["raw_details"]
    assert raw["protocol_source"] == "inferred"
    assert raw["relative_timestamp"] == pytest.approx(14.35021)
    assert raw["absolute_timestamp_available"] is False
    assert raw["timestamp_type"] == "relative_only"
    assert raw["tcp_window_size"] == 64800
    assert raw["tcp_ack_rtt"] == pytest.approx(0.00045)


def test_zeek_headers_and_epoch_timestamps(temp_dir: Path) -> None:
    """Zeek-style dotted headers map cleanly and convert valid Unix epoch timestamps."""
    p = temp_dir / "zeek.csv"
    p.write_text(
        "ts,id.orig_h,id.orig_p,id.resp_h,id.resp_p,proto,orig_bytes\n"
        "1700000000.125,10.0.0.5,51234,10.0.0.10,53,udp,84\n",
        encoding="utf-8",
    )

    out = CsvParser().process_file(p, batch_id="zeek-1")
    assert out.is_valid_file is True
    rec = out.records[0]
    assert rec.protocol == "UDP"
    assert rec.source_address == "10.0.0.5"
    assert rec.destination_address == "10.0.0.10"
    assert rec.log_details["source_port"] == 51234
    assert rec.log_details["destination_port"] == 53
    assert rec.log_details["packet_length"] == 84
    assert rec.log_details["raw_details"]["protocol_source"] == "explicit"
    assert rec.log_details["raw_details"]["absolute_timestamp_available"] is True
    assert rec.timestamp.startswith("2023-11-14T22:13:20")


def test_wireless_tshark_headers_and_udp_icmp_arp_inference(temp_dir: Path) -> None:
    """Supports eth/wlan/radiotap headers and infers UDP, ICMP, ARP, 802.11 without explicit protocol."""
    p_udp = temp_dir / "udp_only.csv"
    p_udp.write_text(
        "frame.time_epoch,ip.src,ip.dst,udp.srcport,udp.dstport,frame.len\n"
        "1700000000.0,192.168.1.5,8.8.8.8,55555,53,72\n",
        encoding="utf-8",
    )
    out_udp = CsvParser().process_file(p_udp, batch_id="u1")
    assert out_udp.records[0].protocol == "UDP"
    assert out_udp.records[0].log_details["raw_details"]["protocol_source"] == "inferred"

    p_wlan = temp_dir / "wlan.csv"
    p_wlan.write_text(
        "frame.time,eth.src,eth.dst,wlan.fc.type,wlan.fc.subtype,wlan.ssid,wlan.bssid,radiotap.dbm_antsignal\n"
        "2026-12-16T10:00:00Z,02:11:22:33:44:55,ff:ff:ff:ff:ff:ff,0,8,CampusNet,02:11:22:33:44:55,-58\n",
        encoding="utf-8",
    )
    out_wlan = CsvParser().process_file(p_wlan, batch_id="w1")
    assert out_wlan.records[0].protocol == "802.11_MGMT"
    assert out_wlan.records[0].log_details["wireless"]["ssid"] == "CampusNet"
    assert out_wlan.records[0].log_details["wireless"]["bssid"] == "02:11:22:33:44:55"
    assert out_wlan.records[0].log_details["wireless"]["signal_strength"] == -58

    p_icmp = temp_dir / "icmp.csv"
    p_icmp.write_text(
        "frame.time_relative,ip.src,ip.dst,icmp.type,icmp.code\n"
        "1.25,10.0.0.1,10.0.0.2,8,0\n",
        encoding="utf-8",
    )
    assert CsvParser().process_file(p_icmp, batch_id="i1").records[0].protocol == "ICMP"

    p_arp = temp_dir / "arp.csv"
    p_arp.write_text(
        "frame.time_relative,arp.src.proto_ipv4,arp.dst.proto_ipv4,eth.src,eth.dst\n"
        "2.50,192.168.1.10,192.168.1.1,aa:bb:cc:dd:ee:01,ff:ff:ff:ff:ff:ff\n",
        encoding="utf-8",
    )
    assert CsvParser().process_file(p_arp, batch_id="a1").records[0].protocol == "ARP"


def test_relative_timestamp_with_and_without_capture_start_time(temp_dir: Path) -> None:
    """Relative seconds must not become 1970 Unix timestamps; calculates absolute time only when start given."""
    p = temp_dir / "rel.csv"
    p.write_text(
        "frame.time_relative,ip.src,ip.dst,tcp.srcport,tcp.dstport\n"
        "14.5,10.0.0.1,10.0.0.2,1234,80\n",
        encoding="utf-8",
    )

    out_rel = CsvParser().process_file(p, batch_id="r1")
    rec_rel = out_rel.records[0]
    assert rec_rel.timestamp is None
    assert rec_rel.log_details["raw_details"]["relative_timestamp"] == pytest.approx(14.5)
    assert rec_rel.log_details["raw_details"]["absolute_timestamp_available"] is False

    out_derived = CsvParser().process_file(
        p, batch_id="r2", capture_start_time="2026-12-16T10:00:00Z"
    )
    rec_der = out_derived.records[0]
    assert rec_der.timestamp == "2026-12-16T10:00:14.500000+00:00"
    assert rec_der.log_details["raw_details"]["absolute_timestamp_available"] is True
    assert rec_der.log_details["raw_details"]["timestamp_type"] == "derived_from_capture_start"


def test_ambiguous_protocol_and_missing_ip_mac_rows(temp_dir: Path) -> None:
    """Ambiguous protocol clues reject cleanly; TCP rows without IP/MAC preserve partial metadata without fabrication."""
    p = temp_dir / "mixed_edge.csv"
    p.write_text(
        "frame.time_relative,ip.src,ip.dst,tcp.srcport,tcp.dstport,tcp.flags,udp.srcport,udp.dstport\n"
        "1.00,,,40368,80,0x0002,,\n"  # Valid partial TCP row with no IP/MAC
        "2.00,10.0.0.1,10.0.0.2,,,0x0002,5555,53\n"  # Ambiguous: tcp.flags + udp ports populated!
        "2.50,10.0.0.1,10.0.0.2,1234,80,,5555,53\n"  # Conflicting tcp.srcport vs udp.srcport
        "3.00,,,,,,1111,2222\n",  # UDP-only ports with missing IP -> accepted partial UDP
        encoding="utf-8",
    )

    out = CsvParser().process_file(p, batch_id="amb-1")
    assert out.counters.processed_packets == 2
    assert out.counters.failed_packets == 2
    assert "Ambiguous protocol inference" in out.errors[0].error_message
    assert "Conflicting non-empty values" in out.errors[1].error_message

    tcp_partial = out.records[0]
    assert tcp_partial.protocol == "TCP"
    assert tcp_partial.source_address is None
    assert tcp_partial.destination_address is None
    assert tcp_partial.source_mac is None
    assert tcp_partial.log_details["source_port"] == 40368
    assert tcp_partial.log_details["destination_port"] == 80

    # Row lacking both IPs/MACs AND ports rejects cleanly
    p_insuff = temp_dir / "insufficient.csv"
    p_insuff.write_text(
        "timestamp,ip.src,ip.dst,protocol\n"
        "2026-12-16T10:00:00Z,,,TCP\n",
        encoding="utf-8",
    )
    out_ins = CsvParser().process_file(p_insuff, batch_id="ins-1")
    assert out_ins.counters.processed_packets == 0
    assert out_ins.counters.failed_packets == 1
    assert "lacks sufficient" in out_ins.errors[0].error_message


def test_unknown_headers_inspection_and_manual_mapping_override(temp_dir: Path) -> None:
    """Custom unknown headers fail auto-detection cleanly and succeed when manual mapping is provided."""
    p = temp_dir / "custom.csv"
    p.write_text(
        "col_time,col_sender,col_receiver,col_proto,col_size,col_sport,col_dport\n"
        "2026-12-16T10:00:00Z,10.1.1.1,10.1.1.2,TCP,120,5000,443\n",
        encoding="utf-8",
    )

    parser = CsvParser()
    insp = parser.inspect_csv_headers(p)
    assert insp.auto_mapping_confident is False
    assert "timestamp" in insp.missing_requirements
    assert len(insp.preview_rows) == 1

    mapping = {
        "timestamp": "col_time",
        "source_address": "col_sender",
        "destination_address": "col_receiver",
        "protocol": "col_proto",
        "packet_length": "col_size",
        "source_port": "col_sport",
        "destination_port": "col_dport",
    }
    out = parser.process_file(p, batch_id="man-1", column_mapping=mapping)
    assert out.is_valid_file is True
    assert out.counters.processed_packets == 1
    rec = out.records[0]
    assert rec.source_address == "10.1.1.1"
    assert rec.destination_address == "10.1.1.2"
    assert rec.protocol == "TCP"
    assert rec.log_details["packet_length"] == 120
    assert rec.log_details["source_port"] == 5000
    assert rec.log_details["destination_port"] == 443
