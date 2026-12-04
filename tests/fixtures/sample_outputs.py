"""Realistic captured outputs from Dell PowerEdge R760 and enterprise Linux tools."""
from __future__ import annotations

import json

DMIDECODE_R760 = """# dmidecode 3.5
Getting SMBIOS data from sysfs.
SMBIOS 3.5.0 present.

Handle 0x0000, DMI type 0, 26 bytes
BIOS Information
\tVendor: Dell Inc.
\tVersion: 2.2.5
\tRelease Date: 08/12/2024
\tBIOS Revision: 2.2

Handle 0x0100, DMI type 1, 27 bytes
System Information
\tManufacturer: Dell Inc.
\tProduct Name: PowerEdge R760
\tVersion: Not Specified
\tSerial Number: DEMO001
\tUUID: 00000000-0000-4000-8000-000000000001
\tSKU Number: SKU=0B2B;ModelName=PowerEdge R760
\tFamily: PowerEdge

Handle 0x0200, DMI type 2, 15 bytes
Base Board Information
\tManufacturer: Dell Inc.
\tProduct Name: 03051G
\tVersion: A00
\tSerial Number: .DEMO001.SYNTH000000001.

Handle 0x1000, DMI type 16, 23 bytes
Physical Memory Array
\tLocation: System Board Or Motherboard
\tError Correction Type: Multi-bit ECC
\tMaximum Capacity: 8 TB
\tNumber Of Devices: 32

Handle 0x1100, DMI type 17, 92 bytes
Memory Device
\tTotal Width: 80 bits
\tData Width: 64 bits
\tSize: 64 GB
\tLocator: A1
\tBank Locator: Not Specified
\tType: DDR5
\tSpeed: 4800 MT/s
\tManufacturer: Samsung
\tSerial Number: SYNTHDIMM01
\tPart Number: M321R8GA0BB0-CQKVG
\tRank: 2
\tConfigured Memory Speed: 4800 MT/s

Handle 0x1101, DMI type 17, 92 bytes
Memory Device
\tSize: 64 GB
\tLocator: B1
\tBank Locator: Not Specified
\tType: DDR5
\tSpeed: 4800 MT/s
\tManufacturer: Samsung
\tSerial Number: SYNTHDIMM02
\tPart Number: M321R8GA0BB0-CQKVG
\tRank: 2
\tConfigured Memory Speed: 4800 MT/s

Handle 0x1102, DMI type 17, 92 bytes
Memory Device
\tSize: No Module Installed
\tLocator: A2
\tType: DDR5

Handle 0x0900, DMI type 9, 17 bytes
System Slot Information
\tDesignation: PCIe Slot 1
\tType: x16 PCI Express 5
\tCurrent Usage: In Use
\tBus Address: 0000:17:00.0

Handle 0x2700, DMI type 39, 22 bytes
System Power Supply
\tLocation: PSU1
\tName: PWR SPLY,1400W,RDNT
\tManufacturer: DELL
\tSerial Number: SYNTHPSU000001
\tModel Part Number: 0F64M5
\tMax Power Capacity: 1400 W
\tStatus: Present, OK
\tPlugged: Yes
\tPresent: Yes

Handle 0x2701, DMI type 39, 22 bytes
System Power Supply
\tLocation: PSU2
\tName: PWR SPLY,1400W,RDNT
\tManufacturer: DELL
\tSerial Number: SYNTHPSU000002
\tModel Part Number: 0F64M5
\tMax Power Capacity: 1400 W
\tStatus: Present, OK
\tPlugged: Yes
\tPresent: Yes
"""

LSCPU_R760_JSON = json.dumps({
    "lscpu": [
        {"field": "Architecture:", "data": "x86_64"},
        {"field": "Vendor ID:", "data": "GenuineIntel"},
        {"field": "Model name:", "data": "Intel(R) Xeon(R) Platinum 8458P"},
        {"field": "Socket(s):", "data": "2"},
        {"field": "Core(s) per socket:", "data": "44"},
        {"field": "Thread(s) per core:", "data": "2"},
        {"field": "CPU(s):", "data": "176"},
        {"field": "Virtualization:", "data": "VT-x"},
        {"field": "NUMA node(s):", "data": "2"},
        {"field": "NUMA node0 CPU(s):", "data": "0-43,88-131"},
        {"field": "NUMA node1 CPU(s):", "data": "44-87,132-175"},
        {"field": "L3 cache:", "data": "165 MiB"},
        {"field": "Flags:", "data": "fpu vme de avx2 avx512f avx512_vnni amx_bf16 amx_tile aes sha_ni vmx"},
    ]
})

LSPCI_R760 = """0000:17:00.0 Ethernet controller: Mellanox Technologies MT2892 Family [ConnectX-6 Dx]
\tPhysical Slot: 1
\tControl: I/O- Mem+ BusMaster+
\tNUMA node: 0
\tCapabilities: [60] Express (v2) Endpoint, MSI 00
\t\tLnkCap:\tPort #0, Speed 16GT/s, Width x16, ASPM not supported
\t\tLnkSta:\tSpeed 16GT/s (ok), Width x16 (ok)
\tCapabilities: [100 v2] Advanced Error Reporting
\t\tUESta:\tDLP- SDES- TLP- FCP- CmpltTO- CmpltAbrt- UnxCmplt- RxOF- MalfTLP- ECRC- UnsupReq- ACSViol-
\t\tCESta:\tRxErr- BadTLP- BadDLLP- Rollover- Timeout- AdvNonFatalErr-
\tKernel driver in use: mlx5_core

0000:31:00.0 RAID bus controller: Dell PERC H965i Front (rev 01)
\tPhysical Slot: 2
\tNUMA node: 0
\tCapabilities: [60] Express (v2) Endpoint, MSI 00
\t\tLnkCap:\tPort #0, Speed 16GT/s, Width x8, ASPM not supported
\t\tLnkSta:\tSpeed 16GT/s (ok), Width x4 (downgraded)
\tKernel driver in use: mpi3mr
"""

LSBLK_R760_JSON = json.dumps({
    "blockdevices": [
        {
            "name": "nvme0n1", "kname": "nvme0n1", "pkname": None, "path": "/dev/nvme0n1",
            "type": "disk", "size": 480103981056, "model": "Dell BOSS-N1", "serial": "SYNTHBOSS01",
            "tran": "nvme", "rota": False,
            "children": [
                {"name": "nvme0n1p1", "kname": "nvme0n1p1", "pkname": "nvme0n1", "path": "/dev/nvme0n1p1",
                 "type": "part", "size": 1127219200, "fstype": "vfat", "mountpoints": ["/boot/efi"]},
                {"name": "nvme0n1p2", "kname": "nvme0n1p2", "pkname": "nvme0n1", "path": "/dev/nvme0n1p2",
                 "type": "part", "size": 478970000000, "fstype": "ext4", "mountpoints": ["/"]},
            ],
        },
        {
            "name": "sda", "kname": "sda", "pkname": None, "path": "/dev/sda",
            "type": "disk", "size": 3840000000000, "model": "PERC H965i Front", "serial": "VD001",
            "tran": "sas", "rota": False,
            "children": [
                {"name": "sda1", "kname": "sda1", "pkname": "sda", "path": "/dev/sda1",
                 "type": "part", "size": 3839000000000, "fstype": "ext4", "mountpoints": ["/mnt/fat_data"]},
            ],
        },
    ]
})

PERCCLI_CTRL_JSON = json.dumps({
    "Controllers": [{
        "Command Status": {"Controller": 0, "Status": "Success"},
        "Response Data": {
            "Basics": {"Model": "PERC H965i Front", "Serial Number": "SYNTHPERC01", "PCI Address": "00:31:00:00"},
            "Version": {"Firmware Version": "8.7.0.0", "Driver Name": "mpi3mr", "Driver Version": "8.6.1.0"},
            "HwCfg": {"On Board Memory Size": "8192MB"},
            "Status": {"Controller Status": "Optimal"},
            "Cachevault_Info": [{"State": "Optimal"}],
            "VD LIST": [
                {"DG/VD": "0/0", "TYPE": "RAID10", "State": "Optl", "Access": "RW", "Cache": "RWBD", "Size": "3.49 TB",
                 "Name": "DATA_VD0", "OS Drive Name": "/dev/sda"}
            ],
            "PD LIST": [
                {"EID:Slt": "64:0", "DID": 0, "State": "Onln", "Size": "1.746 TB", "Intf": "NVMe", "Med": "SSD",
                 "Model": "SAMSUNG MZQL21T9HCJR", "SN": "SYNTHNVME001", "Media Error Count": 0,
                 "Other Error Count": 0, "Predictive Failure Count": 0, "Drive Temperature": "34C",
                 "S.M.A.R.T alert flagged by drive": "No"},
                {"EID:Slt": "64:1", "DID": 1, "State": "Onln", "Size": "1.746 TB", "Intf": "NVMe", "Med": "SSD",
                 "Model": "SAMSUNG MZQL21T9HCJR", "SN": "SYNTHNVME002", "Media Error Count": 0,
                 "Other Error Count": 0, "Predictive Failure Count": 0, "Drive Temperature": "35C",
                 "S.M.A.R.T alert flagged by drive": "No"},
            ],
        },
    }]
})

SMARTCTL_NVME_JSON = json.dumps({
    "model_name": "Dell BOSS-N1",
    "serial_number": "SYNTHBOSS01",
    "device": {"protocol": "NVMe"},
    "smart_status": {"passed": True},
    "temperature": {"current": 39},
    "power_on_time": {"hours": 142},
    "nvme_smart_health_information_log": {
        "critical_warning": 0,
        "temperature": 39,
        "percentage_used": 1,
        "media_errors": 0,
    },
})

ETHTOOL_INFO = """Settings for ens1f0np0:
\tSupported link modes:   1000baseT/Full 10000baseT/Full
\t                        25000baseCR/Full 100000baseCR4/Full
\tSpeed: 100000Mb/s
\tDuplex: Full
\tLink detected: yes
"""
ETHTOOL_DRV = """driver: mlx5_core
version: 24.01-0.3.3
firmware-version: 22.39.2048 (SYNTHFW000001)
bus-info: 0000:17:00.0
"""
ETHTOOL_PERM = "Permanent address: 02:00:00:00:00:01\n"
ETHTOOL_STATS = "     rx_crc_errors: 0\n     rx_dropped: 0\n     tx_errors: 0\n"

SENSORS_JSON = json.dumps({
    "coretemp-isa-0000": {
        "Package id 0": {"temp1_input": 48.0, "temp1_max": 85.0, "temp1_crit": 100.0},
        "Core 0": {"temp2_input": 45.0, "temp2_max": 85.0, "temp2_crit": 100.0},
    }
})

SYSBENCH_OUTPUT = """sysbench 1.0.20 (using system LuaJIT 2.1.0-beta3)
Running the test with following options:
Number of threads: 176
CPU speed:
    events per second:  142310.45
General statistics:
    total time:                          60.0012s
    total number of events:              8538640
Latency (ms):
         min:                                    0.85
         avg:                                    1.23
         max:                                    4.91
         95th percentile:                        1.48
"""

STREAM_OUTPUT = """ServerFAT STREAM benchmark
Array size = 8388608 (elements), Offset = 0 (elements)
Memory per array = 64.0 MiB
Total memory required = 192.0 MiB
Each kernel executed 10 times.
Number of Threads requested = 8
Function    Best Rate MB/s  Avg time     Min time     Max time
Copy:           185432.1     0.000730     0.000724     0.000750
Scale:          181200.4     0.000748     0.000741     0.000760
Add:            192450.8     0.001055     0.001045     0.001080
Triad:          195123.6     0.001040     0.001031     0.001060
Solution Validates: avg error less than 1e-6
"""

FIO_JSON = json.dumps({
    "jobs": [{
        "jobname": "seq_read",
        "error": 0,
        "read": {
            "io_bytes": 4294967296,
            "bw": 3250000.0,
            "iops": 3173.8,
            "clat_ns": {"mean": 10080000.0, "percentile": {"95.000000": 14200000.0, "99.000000": 18500000.0}},
        },
        "write": {"io_bytes": 0, "bw": 0.0, "iops": 0.0, "clat_ns": {}},
    }]
})

IPERF3_JSON = json.dumps({
    "end": {
        "sum_sent": {"seconds": 30.0, "bits_per_second": 93400000000.0, "retransmits": 2},
        "sum_received": {"seconds": 30.0, "bits_per_second": 93350000000.0},
    }
})

MEMTESTER_OUTPUT = """memtester version 4.6.0 (64-bit)
got  1024MB (1073741824 bytes), trying mlock ...locked.
Loop 1/1:
  Stuck Address       : ok
  Random Value        : ok
  Compare XOR         : ok
  Compare SUB         : ok
Done.
"""

MLC_OUTPUT = """Intel(R) Memory Latency Checker - Linux v3.11a
Measuring idle latencies (in ns)...
\t\tNuma node
Numa node\t     0\t     1
       0\t  89.4\t 148.2
Measuring Peak Injection Memory Bandwidths for the system
ALL Reads        :  310420.5
3:1 Reads-Writes :  285110.2
"""

