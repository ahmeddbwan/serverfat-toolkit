"""Tests for hardware discovery parsers, PERCCLI2, Redfish, and provenance."""
from __future__ import annotations

from app.adapters.parsers import (
    parse_dmidecode,
    parse_ethtool,
    parse_fio_json,
    parse_iperf3_json,
    parse_lsblk,
    parse_lscpu,
    parse_lspci_vvv,
    parse_memtester,
    parse_mlc,
    parse_sensors_json,
    parse_smartctl_json,
    parse_stream,
    parse_sysbench_cpu,
)
from app.adapters.perccli import parse_perccli_outputs
from app.adapters.redfish import parse_redfish_payloads
from app.models import Provenance
from tests.fixtures.sample_outputs import (
    DMIDECODE_R760,
    ETHTOOL_DRV,
    ETHTOOL_INFO,
    ETHTOOL_PERM,
    ETHTOOL_STATS,
    FIO_JSON,
    IPERF3_JSON,
    LSBLK_R760_JSON,
    LSCPU_R760_JSON,
    LSPCI_R760,
    MEMTESTER_OUTPUT,
    MLC_OUTPUT,
    PERCCLI_CTRL_JSON,
    SENSORS_JSON,
    SMARTCTL_NVME_JSON,
    STREAM_OUTPUT,
    SYSBENCH_OUTPUT,
)


def test_dmidecode_r760_parsing():
    d = parse_dmidecode(DMIDECODE_R760)
    assert d["system"]["manufacturer"] == "Dell Inc."
    assert d["system"]["model"] == "PowerEdge R760"
    assert d["system"]["service_tag"] == "DEMO001"
    assert d["system"]["provenance"] == Provenance.FIRMWARE.value
    assert d["bios"]["version"] == "2.2.5"
    assert len(d["dimms"]) == 3
    pop = [x for x in d["dimms"] if x["populated"]]
    assert len(pop) == 2
    assert pop[0]["type"] == "DDR5"
    assert pop[0]["inferred_socket"] == 0
    assert pop[1]["inferred_socket"] == 1
    assert len(d["psus"]) == 2
    assert d["psus"][0]["max_watts"] == 1400


def test_lscpu_and_lspci_and_lsblk():
    cpu = parse_lscpu(LSCPU_R760_JSON)
    assert cpu["model_name"] == "Intel(R) Xeon(R) Platinum 8458P"
    assert cpu["sockets"] == 2
    assert cpu["physical_cores"] == 88
    assert cpu["logical_cpus"] == 176
    assert "amx_tile" in cpu["instruction_sets"]

    pci = parse_lspci_vvv(LSPCI_R760)
    assert len(pci) == 2
    assert pci[0]["max_link_speed"] == "16GT/s"
    assert pci[1]["cur_link_width"] == "x4"

    blk = parse_lsblk(LSBLK_R760_JSON)
    assert len(blk["blockdevices"]) == 2
    assert blk["flat"]["nvme0n1p2"]["pkname"] == "nvme0n1"


def test_perccli_and_smart_and_ethtool_and_sensors():
    perc = parse_perccli_outputs(PERCCLI_CTRL_JSON)
    assert perc["controllers"][0]["model"] == "PERC H965i Front"
    assert perc["controllers"][0]["cachevault_status"] == "Optimal"
    assert perc["virtual_disks"][0]["raid_level"] == "RAID10"
    assert len(perc["physical_disks"]) == 2
    assert perc["physical_disks"][0]["temperature_c"] == 34

    sc = parse_smartctl_json(SMARTCTL_NVME_JSON)
    assert sc["smart_passed"] is True
    assert sc["power_on_hours"] == 142

    et = parse_ethtool(ETHTOOL_INFO, ETHTOOL_DRV, ETHTOOL_PERM, ETHTOOL_STATS)
    assert et["speed_mbps"] == 100000
    assert et["driver"] == "mlx5_core"
    assert et["permanent_mac"] == "02:00:00:00:00:01"

    sens = parse_sensors_json(SENSORS_JSON)
    assert sens["temperatures"][0]["temp_c"] == 48.0
    assert sens["temperatures"][0]["crit_c"] == 100.0


def test_redfish_payload_normalization():
    rf = parse_redfish_payloads(
        {"Manufacturer": "Dell", "Model": "PowerEdge R760", "SerialNumber": "DEMO001", "Status": {"Health": "OK"}},
        {"Temperatures": [{"Name": "CPU1 Temp", "ReadingCelsius": 52, "UpperThresholdCritical": 98, "Status": {"Health": "OK"}}],
         "Fans": [{"Name": "Fan1", "Reading": 6400, "ReadingUnits": "RPM", "Status": {"Health": "OK"}}]},
        {"PowerSupplies": [{"Name": "PSU1", "PowerCapacityWatts": 1400, "Status": {"Health": "OK"}}],
         "PowerControl": [{"PowerConsumedWatts": 410}],
         "Redundancy": [{"Name": "PS Redundancy", "Mode": "Failover", "Status": {"Health": "OK"}}]},
        {"Members@odata.count": 1, "Members": [{"Created": "2026-12-04", "Severity": "OK", "Message": "System booted"}]},
    )
    assert rf["power_watts"] == 410
    assert rf["temperatures"][0]["crit_c"] == 98
    assert rf["sel_count"] == 1


def test_benchmark_parsers():
    sb = parse_sysbench_cpu(SYSBENCH_OUTPUT)
    assert sb["events_per_second"] == 142310.45

    st = parse_stream(STREAM_OUTPUT)
    assert st["triad_mb_s"] == 195123.6
    assert st["validated"] is True

    fio = parse_fio_json(FIO_JSON)
    assert fio["read_mb_s"] == 3328.0
    assert fio["read_lat_p99_ms"] == 18.5

    ip3 = parse_iperf3_json(IPERF3_JSON)
    assert ip3["gbps"] == 93.35
    assert ip3["retransmits"] == 2

    mt = parse_memtester(MEMTESTER_OUTPUT)
    assert mt["passed"] is True
    assert mt["tested_mb"] == 1024

    mlc = parse_mlc(MLC_OUTPUT)
    assert mlc["idle_latency_ns"] == 89.4
    assert mlc["all_reads_mb_s"] == 310420.5

