"""Unit tests for E1 Sequential vs Multithreaded Processing and Benchmark Service."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import List
from unittest.mock import patch

import pytest

from src.engines.e1_log_processing.log_parser import ParsedPacket
from src.engines.e1_log_processing.log_processor import ProcessingCounters
from src.engines.e1_log_processing.performance_benchmark import (
    E1PerformanceBenchmark,
    build_performance_interpretation,
    verify_output_equivalence,
)
from src.engines.e1_log_processing.processing_pipeline import (
    E1ProcessingPipeline,
    PacketBatchProcessingResult,
)


def _make_sample_packets(count: int, include_corrupt: bool = False) -> List[ParsedPacket]:
    packets: List[ParsedPacket] = []
    for i in range(1, count + 1):
        if include_corrupt and i % 10 == 0:
            packets.append(
                ParsedPacket(
                    packet_index=i,
                    timestamp=1700000000.0 + i * 0.001,
                    packet_length=0,
                    captured_length=0,
                    is_corrupt=True,
                    parsing_error=f"Simulated corrupt packet #{i}",
                )
            )
        else:
            packets.append(
                ParsedPacket(
                    packet_index=i,
                    timestamp=1700000000.0 + i * 0.001,
                    packet_length=74 + (i % 64),
                    captured_length=74 + (i % 64),
                    link_layer_type="IEEE 802.11 RadioTap",
                    protocol="802.11_MGMT" if i % 2 == 0 else "TCP",
                    source_address=f"192.168.1.{(i % 250) + 1}",
                    destination_address="192.168.1.1",
                    source_mac="00-11-22-33-44-55",
                    destination_mac="FF:FF:FF:FF:FF:FF",
                    bssid="00:14:22:01:23:45",
                    ssid="NetWatchBench",
                    frame_type="Management" if i % 2 == 0 else None,
                    frame_subtype="Deauthentication" if i % 2 == 0 else None,
                    channel=2412,
                    signal_strength=-62,
                    source_port=40000 + (i % 1000) if i % 2 != 0 else None,
                    destination_port=443 if i % 2 != 0 else None,
                )
            )
    return packets


def test_sequential_processing_correctness() -> None:
    """1. Sequential processing processes records one-by-one without worker threads."""
    pipeline = E1ProcessingPipeline(max_workers=4)
    packets = _make_sample_packets(50, include_corrupt=True)

    with patch.object(
        pipeline.concurrent_processor,
        "process_items_concurrently",
        side_effect=AssertionError("Sequential mode must not invoke ConcurrentProcessor"),
    ):
        res = pipeline.process_packets_sequential(packets, batch_id="batch-seq-01")

    assert res.mode == "sequential"
    assert res.worker_threads_used == 1
    assert res.counters.total_packets == 50
    assert res.counters.processed_packets == 45
    assert res.counters.failed_packets == 5
    assert len(res.records) == 45
    assert len(res.errors) == 5
    assert [r.log_details["packet_index"] for r in res.records] == [
        p.packet_index for p in packets if not p.is_corrupt
    ]


def test_multithreaded_processing_correctness() -> None:
    """2. Multithreaded processing distributes chunks across E1 ConcurrentProcessor."""
    pipeline = E1ProcessingPipeline(max_workers=4)
    packets = _make_sample_packets(200, include_corrupt=True)

    res = pipeline.process_packets_concurrent(packets, batch_id="batch-mt-01")

    assert res.mode == "concurrent"
    assert res.configured_workers == 4
    assert res.chunks_processed >= 4
    assert res.counters.total_packets == 200
    assert res.counters.processed_packets == 180
    assert res.counters.failed_packets == 20
    assert len(res.records) == 180
    assert len(res.errors) == 20
    assert [r.log_details["packet_index"] for r in res.records] == [
        p.packet_index for p in packets if not p.is_corrupt
    ]


def test_identical_input_passed_to_both_modes() -> None:
    """3. Benchmark passes the exact same preloaded ParsedPacket sequence to both modes."""
    pipeline = E1ProcessingPipeline(max_workers=4)
    packets = _make_sample_packets(120)
    seen_seq_inputs: List[List[int]] = []
    seen_mt_inputs: List[List[int]] = []

    orig_seq = pipeline.process_packets_sequential
    orig_mt = pipeline.process_packets_concurrent

    def spy_seq(parsed_packets, batch_id):
        seen_seq_inputs.append([p.packet_index for p in parsed_packets])
        return orig_seq(parsed_packets, batch_id)

    def spy_mt(parsed_packets, batch_id, concurrent_processor=None):
        seen_mt_inputs.append([p.packet_index for p in parsed_packets])
        return orig_mt(parsed_packets, batch_id, concurrent_processor=concurrent_processor)

    bench = E1PerformanceBenchmark(max_workers=4)
    with patch.object(pipeline, "process_packets_sequential", side_effect=spy_seq), patch.object(
        pipeline, "process_packets_concurrent", side_effect=spy_mt
    ):
        report = bench.run_comparison(
            packets, batch_id="batch-ident-01", pipeline=pipeline, warmup=False, iterations=2
        )

    assert report["available"] is True
    assert len(seen_seq_inputs) == 2
    assert len(seen_mt_inputs) == 2
    expected_indices = [p.packet_index for p in packets]
    for s_in, m_in in zip(seen_seq_inputs, seen_mt_inputs):
        assert s_in == expected_indices
        assert m_in == expected_indices


def test_output_equivalence_and_mismatch_detection() -> None:
    """4 & 5. Verifies record counts, zero duplicates, normalized fields, and mismatch detection."""
    pipeline = E1ProcessingPipeline(max_workers=4)
    packets = _make_sample_packets(150, include_corrupt=True)

    seq_res = pipeline.process_packets_sequential(packets, batch_id="batch-eq-01")
    mt_res = pipeline.process_packets_concurrent(packets, batch_id="batch-eq-01")

    eq = verify_output_equivalence(seq_res, mt_res, packets)
    assert eq.outputs_match is True
    assert eq.record_counts_match is True
    assert eq.error_counts_match is True
    assert eq.total_matches_input is True
    assert eq.no_duplicates is True
    assert eq.no_missing_records is True
    assert eq.normalized_fields_match is True
    assert eq.sequential_records == eq.multithreaded_records == 135

    mt_res.records[0].protocol = "CORRUPT_DIFF"
    eq_bad = verify_output_equivalence(seq_res, mt_res, packets)
    assert eq_bad.outputs_match is False
    assert eq_bad.normalized_fields_match is False
    assert eq_bad.mismatch_reason is not None


def test_worker_thread_execution_uses_multiple_threads() -> None:
    """6. Verifies multiple worker threads actually execute chunks concurrently."""
    pipeline = E1ProcessingPipeline(max_workers=4)
    packets = _make_sample_packets(2000)

    from src.engines.e1_log_processing.log_processor import LogProcessor

    orig_process_packet = LogProcessor.process_packet
    barrier = threading.Barrier(2, timeout=2.0)
    gate_lock = threading.Lock()
    gated_processors: set[int] = set()

    def synchronized_process_packet(self, parsed_pkt):
        should_wait = False
        proc_id = id(self)
        with gate_lock:
            if proc_id not in gated_processors and len(gated_processors) < 2:
                gated_processors.add(proc_id)
                should_wait = True
        if should_wait:
            barrier.wait()
        return orig_process_packet(self, parsed_pkt)

    with patch.object(LogProcessor, "process_packet", synchronized_process_packet):
        res = pipeline.process_packets_concurrent(packets, batch_id="batch-threads-01")

    assert res.worker_threads_used > 1
    assert res.worker_threads_used <= 4
    assert res.chunks_processed >= 4
    assert len(res.records) == 2000


def test_metrics_calculations_and_perf_counter_accuracy() -> None:
    """7, 8, 9, 10. Verifies perf_counter timings, throughput, speedup, improvement %, and GIL explanation."""
    pipeline = E1ProcessingPipeline(max_workers=4)
    packets = _make_sample_packets(400)
    bench = E1PerformanceBenchmark(max_workers=4)

    report = bench.run_comparison(
        packets, batch_id="batch-metrics-01", pipeline=pipeline, warmup=True, iterations=3
    )

    assert report["available"] is True
    assert report["status"] == "completed"
    assert report["total_records"] == 400
    assert report["outputs_match"] is True

    seq = report["sequential"]
    mt = report["multithreaded"]
    comp = report["comparison"]

    assert seq["end_time"] > seq["start_time"]
    assert mt["end_time"] > mt["start_time"]
    assert seq["execution_time_seconds"] > 0
    assert mt["execution_time_seconds"] > 0

    expected_seq_tp = round(400 / seq["execution_time_seconds"], 2)
    expected_mt_tp = round(400 / mt["execution_time_seconds"], 2)
    assert seq["throughput_records_per_second"] == pytest.approx(expected_seq_tp, rel=1e-2)
    assert mt["throughput_records_per_second"] == pytest.approx(expected_mt_tp, rel=1e-2)

    expected_saved_ms = seq["execution_time_ms"] - mt["execution_time_ms"]
    expected_imp = ((seq["execution_time_seconds"] - mt["execution_time_seconds"]) / seq["execution_time_seconds"]) * 100.0
    expected_speedup = seq["execution_time_seconds"] / mt["execution_time_seconds"]

    assert comp["time_saved_ms"] == pytest.approx(expected_saved_ms, abs=0.05)
    assert comp["improvement_percentage"] == pytest.approx(expected_imp, abs=0.1)
    assert comp["speedup"] == pytest.approx(expected_speedup, abs=0.05)

    slow_mt_interp = build_performance_interpretation(
        total_records=500,
        seq_seconds=0.010,
        mt_seconds=0.020,
        worker_threads=4,
        improvement_pct=-100.0,
        speedup=0.5,
        outputs_match=True,
    )
    assert "GIL" in slow_mt_interp
    assert "slower" in slow_mt_interp
    assert "0.50x" in slow_mt_interp


def test_empty_input_and_zero_records_handling(empty_file: Path) -> None:
    """11. Empty PCAP files and 0 parsed records return unavailable benchmark cleanly."""
    bench = E1PerformanceBenchmark(max_workers=4)
    res_zero = bench.run_comparison([], batch_id="batch-empty-01")
    assert res_zero["available"] is False
    assert res_zero["status"] == "unavailable"
    assert res_zero["total_records"] == 0

    pipeline = E1ProcessingPipeline(max_workers=4)
    det_out, stor_out, parsed_packets, _ = pipeline.process_file_with_packets(empty_file)
    assert det_out.summary.processing_status.value == "FAILED"
    assert parsed_packets == []
    assert stor_out.traffic_logs == []


def test_failure_timeout_and_worker_exception_handling(corrupted_header_pcap: Path) -> None:
    """12. Handles corrupt PCAP, sequential failure, worker thread exception, and timeout."""
    pipeline = E1ProcessingPipeline(max_workers=4)
    det_out, _, parsed_packets, _ = pipeline.process_file_with_packets(corrupted_header_pcap)
    assert det_out.summary.processing_status.value == "FAILED"
    assert parsed_packets == []

    packets = _make_sample_packets(40)
    bench = E1PerformanceBenchmark(max_workers=4)

    with patch.object(
        pipeline,
        "process_packets_sequential",
        side_effect=RuntimeError("Simulated sequential error"),
    ):
        res_seq_err = bench.run_comparison(
            packets, batch_id="batch-err-seq", pipeline=pipeline, warmup=False
        )
    assert res_seq_err["available"] is False
    assert res_seq_err["status"] == "failed"
    assert "Simulated sequential error" in res_seq_err["error"]

    with patch.object(
        pipeline,
        "process_packets_concurrent",
        side_effect=RuntimeError("Simulated worker pool crash"),
    ):
        res_mt_err = bench.run_comparison(
            packets, batch_id="batch-err-mt", pipeline=pipeline, warmup=False
        )
    assert res_mt_err["available"] is False
    assert res_mt_err["status"] == "failed"
    assert "Simulated worker pool crash" in res_mt_err["error"]

    timeout_bench = E1PerformanceBenchmark(max_workers=4, timeout_seconds=0.00001)

    def slow_seq(parsed, batch_id):
        time.sleep(0.01)
        return PacketBatchProcessingResult(
            records=[],
            errors=[],
            counters=ProcessingCounters(),
            start_time=0.0,
            end_time=0.01,
            execution_time_seconds=0.01,
            worker_threads_used=1,
            configured_workers=1,
            mode="sequential",
        )

    with patch.object(pipeline, "process_packets_sequential", side_effect=slow_seq):
        res_to = timeout_bench.run_comparison(
            packets, batch_id="batch-timeout", pipeline=pipeline, warmup=False, iterations=2
        )
    assert res_to["available"] is False
    assert res_to["status"] == "unavailable"
    assert "timeout" in res_to["error"].lower()


def test_large_dataset_10000_records_performance() -> None:
    """13. Benchmarks 10,000 packet records end-to-end in E1 without loss or duplication."""
    pipeline = E1ProcessingPipeline(max_workers=4)
    packets = _make_sample_packets(10000)
    bench = E1PerformanceBenchmark(max_workers=4, chunk_size=1000)

    report = bench.run_comparison(
        packets,
        batch_id="batch-10k-01",
        pipeline=pipeline,
        warmup=True,
        iterations=3,
    )

    assert report["available"] is True
    assert report["status"] == "completed"
    assert report["total_records"] == 10000
    assert report["processed_records"] == 10000
    assert report["outputs_match"] is True
    assert report["multithreaded"]["chunks_processed"] == 10
    assert report["multithreaded"]["worker_threads"] > 1
    assert report["sequential"]["execution_time_ms"] > 0
    assert report["multithreaded"]["execution_time_ms"] > 0


def test_csv_sequential_vs_concurrent_equivalence_and_benchmark(temp_dir: Path) -> None:
    """14. Benchmarks CSV row validation/normalization with sequential vs concurrent equivalence."""
    from src.engines.e1_log_processing.performance_benchmark import verify_csv_output_equivalence

    csv_path = temp_dir / "bench_csv.csv"
    lines = ["frame.number,frame.time_relative,frame.len,ip.src,ip.dst,tcp.srcport,tcp.dstport"]
    for i in range(1, 501):
        lines.append(f"{i},{0.001 * i:.6f},64,10.0.0.{(i % 250) + 1},10.0.0.254,{40000 + i},443")
    # Include one exact duplicate row and one invalid-IP row to verify deterministic matching
    lines.append("1,0.001000,64,10.0.0.2,10.0.0.254,40001,443")
    lines.append("502,0.502000,64,999.999.999.999,10.0.0.254,40502,443")
    csv_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    pipeline = E1ProcessingPipeline(max_workers=4)
    csv_input = pipeline.csv_parser.load_csv_rows(csv_path)
    assert csv_input.is_valid_file is True
    assert len(csv_input.raw_rows) == 502

    seq_outcome, seq_res = pipeline.process_csv_sequential(csv_input, batch_id="csv-seq-01")
    mt_outcome, mt_res = pipeline.process_csv_concurrent(csv_input, batch_id="csv-seq-01")

    assert seq_outcome.counters.processed_packets == mt_outcome.counters.processed_packets == 500
    assert seq_outcome.counters.failed_packets == mt_outcome.counters.failed_packets == 2
    assert seq_res.worker_threads_used == 1
    assert mt_res.chunks_processed >= 4

    eq = verify_csv_output_equivalence(seq_res, mt_res, expected_total=502)
    assert eq.outputs_match is True
    assert eq.no_duplicates is True
    assert eq.no_missing_records is True
    assert eq.normalized_fields_match is True

    # Verify mismatch detection catches payload divergence
    mt_res.records[0].protocol = "UDP"
    eq_bad = verify_csv_output_equivalence(seq_res, mt_res, expected_total=502)
    assert eq_bad.outputs_match is False
    assert eq_bad.normalized_fields_match is False

    bench = E1PerformanceBenchmark(max_workers=4)
    report = bench.run_csv_comparison(
        csv_input=csv_input,
        batch_id="csv-bench-01",
        pipeline=pipeline,
        warmup=True,
        iterations=3,
    )
    assert report["available"] is True
    assert report["status"] == "completed"
    assert report["input_format"] == "csv"
    assert report["total_records"] == 502
    assert report["processed_records"] == 500
    assert report["failed_records"] == 2
    assert report["outputs_match"] is True
    assert report["sequential"]["execution_time_ms"] > 0
    assert report["multithreaded"]["execution_time_ms"] > 0
    assert report["sequential"]["throughput_records_per_second"] > 0
    assert report["multithreaded"]["throughput_records_per_second"] > 0
    assert "speedup" in report["comparison"]

    # Empty/None CSV benchmark input returns clean unavailable payload
    empty_report = bench.run_csv_comparison(None, batch_id="csv-bench-empty")
    assert empty_report["available"] is False
    assert empty_report["status"] == "unavailable"
