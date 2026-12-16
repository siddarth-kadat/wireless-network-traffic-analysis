"""Unit tests for E1 CsvParser (CSV ingestion, header mapping, validation, and normalization)."""

from pathlib import Path
import uuid
import pytest

from src.common.constants import ProcessingStatus, ValidationStatus
from src.engines.e1_log_processing.csv_parser import CsvParser
from src.engines.e1_log_processing.processing_pipeline import E1ProcessingPipeline


def test_valid_csv_with_10_records(temp_dir: Path) -> None:
    """Test 1: Valid CSV with 10 records parses cleanly with UTF-8."""
    csv_path = temp_dir / "valid_10.csv"
    lines = ["timestamp,source_address,destination_address,source_mac,destination_mac,protocol,packet_length,ssid"]
    for i in range(10):
        lines.append(
            f"2026-12-01T10:00:{i:02d}Z,192.168.1.{10+i},192.168.1.1,02:11:22:33:44:{i:02x},02:aa:bb:cc:dd:01,TCP,{64+i},Campus_WiFi"
        )
    csv_path.write_text("\n".join(lines), encoding="utf-8")

    parser = CsvParser()
    out = parser.process_file(csv_path, batch_id=str(uuid.uuid4()))

    assert out.is_valid_file is True
    assert out.validation_status == ValidationStatus.VALID
    assert out.counters.total_packets == 10
    assert out.counters.processed_packets == 10
    assert out.counters.failed_packets == 0
    assert len(out.records) == 10
    assert out.records[0].protocol == "TCP"
    assert out.records[0].log_details["packet_length"] == 64
    assert out.records[0].log_details["wireless"]["ssid"] == "Campus_WiFi"


def test_csv_with_ip_and_mac_addresses_and_bom_quoted_commas(temp_dir: Path) -> None:
    """Test 2: CSV with IP+MAC, UTF-8 BOM, and quoted commas inside extra column."""
    csv_path = temp_dir / "bom_quoted.csv"
    content = (
        "\ufefftimestamp,source_address,destination_address,source_mac,destination_mac,protocol,packet_length,notes\n"
        '2026-12-01T10:00:00+00:00,10.0.0.5,10.0.0.1,AA-BB-CC-DD-EE-01,11-22-33-44-55-66,udp,128,"Wireless, guest VLAN"\n'
    )
    csv_path.write_bytes(content.encode("utf-8"))

    parser = CsvParser()
    out = parser.process_file(csv_path, batch_id="batch-1")
    assert out.is_valid_file is True
    rec = out.records[0]
    assert rec.source_address == "10.0.0.5"
    assert rec.destination_address == "10.0.0.1"
    assert rec.source_mac == "aa:bb:cc:dd:ee:01"
    assert rec.destination_mac == "11:22:33:44:55:66"
    assert rec.protocol == "UDP"
    assert rec.log_details["raw_details"]["csv_extra"]["notes"] == "Wireless, guest VLAN"


def test_csv_with_mac_only_no_ip(temp_dir: Path) -> None:
    """Test 3: Legitimate L2 wireless records containing MAC addresses without IP addresses."""
    csv_path = temp_dir / "mac_only.csv"
    csv_path.write_text(
        "timestamp,source_mac,destination_mac,protocol,frame_type,frame_subtype,ssid\n"
        "2026-12-01T10:00:00Z,02:11:22:33:44:55,ff:ff:ff:ff:ff:ff,802.11_MGMT,Management,Beacon,CorpWiFi\n",
        encoding="utf-8",
    )

    out = CsvParser().process_file(csv_path, batch_id="batch-mac")
    assert out.is_valid_file is True
    assert len(out.records) == 1
    rec = out.records[0]
    assert rec.source_address is None
    assert rec.destination_address is None
    assert rec.source_mac == "02:11:22:33:44:55"
    assert rec.destination_mac == "ff:ff:ff:ff:ff:ff"
    assert rec.protocol == "802.11_MGMT"


def test_csv_with_optional_missing_fields_ip_only(temp_dir: Path) -> None:
    """Test 4: Records with IP addresses, no MACs, and omitted optional length/SSID do not fabricate values."""
    csv_path = temp_dir / "ip_only.csv"
    csv_path.write_text(
        "timestamp,source_address,destination_address,protocol\n"
        "2026-12-01T10:00:00Z,192.168.10.2,8.8.8.8,TCP\n",
        encoding="utf-8",
    )

    out = CsvParser().process_file(csv_path, batch_id="batch-ip")
    assert out.is_valid_file is True
    rec = out.records[0]
    assert rec.source_address == "192.168.10.2"
    assert rec.destination_address == "8.8.8.8"
    assert rec.source_mac is None
    assert rec.destination_mac is None
    assert rec.log_details["packet_length"] is None
    assert rec.log_details["wireless"]["ssid"] is None


def test_csv_alternate_column_aliases(temp_dir: Path) -> None:
    """Test 5: Alternate supported column names map unambiguously."""
    csv_path = temp_dir / "aliases.csv"
    csv_path.write_text(
        "  Capture_Time , src_ip , dst_ip , src_mac , dst_mac , Proto , wireless_ssid , Frame_Length \n"
        "2026-12-01 12:30:00,172.16.0.10,172.16.0.1,00:11:22:33:44:55,66:77:88:99:aa:bb,802.11_data,LabSSID,256\n",
        encoding="utf-8",
    )

    out = CsvParser().process_file(csv_path, batch_id="batch-alias")
    assert out.is_valid_file is True
    rec = out.records[0]
    assert rec.timestamp == "2026-12-01T12:30:00+00:00"
    assert rec.source_address == "172.16.0.10"
    assert rec.destination_address == "172.16.0.1"
    assert rec.source_mac == "00:11:22:33:44:55"
    assert rec.destination_mac == "66:77:88:99:aa:bb"
    assert rec.protocol == "802.11_DATA"
    assert rec.log_details["wireless"]["ssid"] == "LabSSID"
    assert rec.log_details["packet_length"] == 256


def test_csv_invalid_timestamps_rejected(temp_dir: Path) -> None:
    """Test 6: Rows with invalid timestamps are rejected with row-level error."""
    csv_path = temp_dir / "bad_ts.csv"
    csv_path.write_text(
        "timestamp,src_ip,dst_ip,protocol\n"
        "not-a-timestamp,10.0.0.1,10.0.0.2,TCP\n",
        encoding="utf-8",
    )
    out = CsvParser().process_file(csv_path, batch_id="b-ts")
    assert out.counters.processed_packets == 0
    assert out.counters.failed_packets == 1
    assert "Row 2" in out.errors[0].error_message


def test_csv_invalid_ip_addresses_rejected(temp_dir: Path) -> None:
    """Test 7: Rows with invalid IP addresses are rejected."""
    csv_path = temp_dir / "bad_ip.csv"
    csv_path.write_text(
        "timestamp,src_ip,dst_ip,protocol\n"
        "2026-12-01T10:00:00Z,999.999.999.999,10.0.0.2,TCP\n",
        encoding="utf-8",
    )
    out = CsvParser().process_file(csv_path, batch_id="b-ip")
    assert out.counters.processed_packets == 0
    assert out.counters.failed_packets == 1
    assert "Row 2" in out.errors[0].error_message


def test_csv_invalid_mac_addresses_rejected(temp_dir: Path) -> None:
    """Test 8: Rows with invalid MAC addresses are rejected."""
    csv_path = temp_dir / "bad_mac.csv"
    csv_path.write_text(
        "timestamp,src_mac,dst_mac,protocol\n"
        "2026-12-01T10:00:00Z,zz:11:22:33:44:55,ff:ff:ff:ff:ff:ff,802.11_MGMT\n",
        encoding="utf-8",
    )
    out = CsvParser().process_file(csv_path, batch_id="b-mac")
    assert out.counters.processed_packets == 0
    assert out.counters.failed_packets == 1
    assert "Invalid MAC address" in out.errors[0].error_message


def test_csv_missing_required_columns(temp_dir: Path) -> None:
    """Test 9: Missing required columns returns clear header error."""
    csv_path = temp_dir / "missing_cols.csv"
    csv_path.write_text(
        "src_ip,dst_ip\n"
        "10.0.0.1,10.0.0.2\n",
        encoding="utf-8",
    )
    out = CsvParser().process_file(csv_path, batch_id="b-missing")
    assert out.is_valid_file is False
    assert any("Missing required CSV column" in e for e in out.file_errors)


def test_empty_and_header_only_csv(temp_dir: Path) -> None:
    """Test 10: Empty CSV and header-only CSV fail cleanly."""
    empty_csv = temp_dir / "empty.csv"
    empty_csv.write_text("", encoding="utf-8")
    out1 = CsvParser().process_file(empty_csv, batch_id="b-empty")
    assert out1.is_valid_file is False
    assert any("empty" in e.lower() for e in out1.file_errors)

    hdr_only = temp_dir / "headers_only.csv"
    hdr_only.write_text("timestamp,src_ip,dst_ip,protocol\n", encoding="utf-8")
    out2 = CsvParser().process_file(hdr_only, batch_id="b-hdr")
    assert out2.is_valid_file is False
    assert any("headers only" in e.lower() for e in out2.file_errors)


def test_csv_duplicate_and_ambiguous_headers(temp_dir: Path) -> None:
    """Test 11: Duplicate column names and alias collisions are rejected."""
    dup_csv = temp_dir / "dup.csv"
    dup_csv.write_text("timestamp,src_ip,src_ip,dst_ip,protocol\n", encoding="utf-8")
    out1 = CsvParser().process_file(dup_csv, batch_id="b-dup")
    assert out1.is_valid_file is False
    assert any("Duplicate CSV column" in e for e in out1.file_errors)

    amb_csv = temp_dir / "ambiguous.csv"
    amb_csv.write_text("timestamp,src_ip,source_address,dst_ip,protocol\n", encoding="utf-8")
    out2 = CsvParser().process_file(amb_csv, batch_id="b-amb")
    assert out2.is_valid_file is False
    assert any("Ambiguous CSV headers" in e for e in out2.file_errors)


def test_csv_partially_valid_rows_and_duplicates(temp_dir: Path) -> None:
    """Test 12: Partially valid CSV processes valid rows, rejects invalid/duplicate/empty/bad-proto rows."""
    csv_path = temp_dir / "partial.csv"
    csv_path.write_text(
        "timestamp,src_ip,dst_ip,protocol,packet_length\n"
        "2026-12-01T10:00:01Z,192.168.1.10,192.168.1.1,TCP,64\n"
        "2026-12-01T10:00:01Z,192.168.1.10,192.168.1.1,TCP,64\n"  # Duplicate row
        ",,,,\n"  # Empty row
        "bad-date,192.168.1.11,192.168.1.1,TCP,64\n"  # Bad timestamp
        "2026-12-01T10:00:02Z,192.168.1.12,192.168.1.1,UNKNOWN_XYZ,64\n"  # Invalid protocol
        "2026-12-01T10:00:03Z,192.168.1.13,192.168.1.1,UDP,128\n",
        encoding="utf-8",
    )

    pipeline = E1ProcessingPipeline()
    det_out, sto_out = pipeline.process_file(csv_path, user_id="1")

    assert det_out.summary.processing_status == ProcessingStatus.PARTIAL_SUCCESS
    assert det_out.summary.total_packets_encountered == 6
    assert det_out.summary.successfully_processed_packets == 2
    assert det_out.summary.failed_packets == 4
    assert len(det_out.records) == 2
    assert len(sto_out.errors) == 4
    assert sto_out.batch_metadata["file_format"] == "csv"


def test_malformed_and_bad_encoding_csv(temp_dir: Path) -> None:
    """Test 13: Malformed row counts, binary NUL bytes, and invalid UTF-8 bytes are rejected."""
    bad_enc = temp_dir / "bad_enc.csv"
    bad_enc.write_bytes(b"timestamp,src_ip,dst_ip,protocol\n\xff\xfe\xfd,10.0.0.1,10.0.0.2,TCP\n")
    out1 = CsvParser().process_file(bad_enc, batch_id="b-enc")
    assert out1.is_valid_file is False
    assert any("encoding" in e.lower() for e in out1.file_errors)

    nul_csv = temp_dir / "nul.csv"
    nul_csv.write_bytes(b"timestamp,src_ip,dst_ip,protocol\n2026-12-01T10:00:00Z\x00,10.0.0.1,10.0.0.2,TCP\n")
    out2 = CsvParser().process_file(nul_csv, batch_id="b-nul")
    assert out2.is_valid_file is False

    mal_row = temp_dir / "malformed_row.csv"
    mal_row.write_text(
        "timestamp,src_ip,dst_ip,protocol\n"
        "2026-12-01T10:00:00Z,10.0.0.1,10.0.0.2,TCP,EXTRA_COL\n"
        "2026-12-01T10:00:01Z,10.0.0.2,10.0.0.3,TCP\n",
        encoding="utf-8",
    )
    out3 = CsvParser().process_file(mal_row, batch_id="b-mal")
    assert out3.counters.processed_packets == 1
    assert out3.counters.failed_packets == 1
    assert out3.errors[0].error_type == "MalformedCsvRow"


def test_large_csv_streaming(temp_dir: Path) -> None:
    """Test 14: Large CSV file (2,000 rows) streams and normalizes accurately."""
    csv_path = temp_dir / "large.csv"
    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        f.write("timestamp,src_ip,dst_ip,protocol,packet_length\n")
        for i in range(2000):
            sec = i % 60
            minute = (i // 60) % 60
            hour = (i // 3600) % 24
            f.write(
                f"2026-12-01T{hour:02d}:{minute:02d}:{sec:02d}Z,10.0.{i // 254}.{(i % 254) + 1},10.0.0.254,TCP,{60 + (i % 100)}\n"
            )

    out = CsvParser().process_file(csv_path, batch_id="b-large")
    assert out.is_valid_file is True
    assert out.counters.total_packets == 2000
    assert out.counters.processed_packets == 2000
    assert out.counters.failed_packets == 0
