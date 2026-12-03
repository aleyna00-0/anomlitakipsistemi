import time
import psutil
from datetime import datetime

try:
    from scapy.all import sniff, IP, TCP, UDP  # type: ignore
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False


def get_top_processes(limit=5):
    """O an çalışan süreçler arasında en yüksek CPU/RAM tüketenleri listeler."""
    procs = []
    for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
        try:
            info = p.info
            cpu = info.get("cpu_percent") or 0.0
            mem = info.get("memory_percent") or 0.0
            procs.append({
                "pid": info.get("pid"),
                "name": info.get("name") or "unknown",
                "cpu": round(float(cpu), 1),
                "mem": round(float(mem), 1),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    procs.sort(key=lambda x: (x["cpu"] + x["mem"]), reverse=True)
    return procs[:limit]


def get_scapy_packet_snapshot(enable_sniff=False, timeout_sec=0.4, count=12):
    """İsteğe bağlı kısa süreli scapy paket dinlemesi; Npcap/izin yoksa güvenli fallback döner."""
    if not enable_sniff or not SCAPY_AVAILABLE:
        return 0, "pasif/psutil"
    try:
        packets = sniff(timeout=timeout_sec, count=count, store=True)
        tcp_cnt = sum(1 for pkt in packets if pkt.haslayer(TCP))
        udp_cnt = sum(1 for pkt in packets if pkt.haslayer(UDP))
        ip_cnt = sum(1 for pkt in packets if pkt.haslayer(IP))
        return len(packets), f"scapy(pkt:{len(packets)}, ip:{ip_cnt}, tcp:{tcp_cnt}, udp:{udp_cnt})"
    except Exception:
        return 0, "psutil_fallback"


def get_system_metrics(enable_scapy_sniff=False):
    """Bağlı cihazın 20 parametresini, donanım kapasitesini, süreçlerini ve TCP/IP durumunu okur."""
    cpu_percent = psutil.cpu_percent(interval=0.3)
    cpu_freq_obj = psutil.cpu_freq()
    cpu_freq = round(cpu_freq_obj.current, 1) if cpu_freq_obj else 0.0
    cpu_count = psutil.cpu_count(logical=True) or 1

    ram = psutil.virtual_memory()
    ram_percent = ram.percent
    ram_used_mb = round(ram.used / (1024 ** 2), 1)
    ram_free_mb = round(ram.available / (1024 ** 2), 1)
    ram_total_gb = round(ram.total / (1024 ** 3), 2)

    swap = psutil.swap_memory()
    swap_percent = swap.percent

    root_path = "C:\\" if psutil.WINDOWS else "/"
    disk = psutil.disk_usage(root_path)
    disk_percent = disk.percent
    disk_free_gb = round(disk.free / (1024 ** 3), 2)

    disk_io = psutil.disk_io_counters()
    disk_read_bytes = disk_io.read_bytes if disk_io else 0
    disk_write_bytes = disk_io.write_bytes if disk_io else 0

    net_io = psutil.net_io_counters()
    net_sent = net_io.bytes_sent if net_io else 0
    net_recv = net_io.bytes_recv if net_io else 0

    process_count = len(psutil.pids())
    uptime_hours = round((time.time() - psutil.boot_time()) / 3600, 2)

    try:
        conns = psutil.net_connections(kind="tcp")
        tcp_connections = len(conns)
        established_tcp = sum(1 for c in conns if c.status == psutil.CONN_ESTABLISHED)
    except (psutil.AccessDenied, OSError):
        tcp_connections = len(psutil.net_connections(kind="inet"))
        established_tcp = tcp_connections

    battery = psutil.sensors_battery()
    battery_percent = round(battery.percent, 1) if battery else 100.0

    sniffed_count, net_engine_mode = get_scapy_packet_snapshot(enable_sniff=enable_scapy_sniff)
    top_procs = get_top_processes(limit=5)
    top_proc_summary = ", ".join(
        [f"{p['name']}(CPU:{p['cpu']}%/RAM:{p['mem']}%)" for p in top_procs[:3]]
    )

    metrics = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "p1_cpu_percent": cpu_percent,
        "p2_cpu_freq": cpu_freq,
        "p3_cpu_count": cpu_count,
        "p4_ram_percent": ram_percent,
        "p5_ram_used_mb": ram_used_mb,
        "p6_ram_free_mb": ram_free_mb,
        "p7_swap_percent": swap_percent,
        "p8_disk_percent": disk_percent,
        "p9_disk_free_gb": disk_free_gb,
        "p10_disk_read_bytes": disk_read_bytes,
        "p11_disk_write_bytes": disk_write_bytes,
        "p12_net_sent": net_sent,
        "p13_net_recv": net_recv,
        "p14_process_count": process_count,
        "p15_uptime_hours": uptime_hours,
        "p16_tcp_connections": tcp_connections,
        "p17_battery_percent": battery_percent,
        "p18_tcp_established": established_tcp,
        "p19_ram_total_gb": ram_total_gb,
        "p20_system_health_score": round(max(0.0, 100.0 - ((cpu_percent + ram_percent) / 2.0)), 2),
        "sniffed_packets": sniffed_count,
        "net_engine_mode": net_engine_mode,
        "top_processes": top_procs,
        "top_proc_summary": top_proc_summary,
    }
    return metrics


if __name__ == "__main__":
    m = get_system_metrics(enable_scapy_sniff=False)
    for k, v in m.items():
        if k != "top_processes":
            print(f"{k}: {v}")