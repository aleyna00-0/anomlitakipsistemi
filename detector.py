from datetime import datetime, timedelta
import math
from pathlib import Path
import time
from generator import get_system_metrics

WINDOW_SIZE = 15
MIN_BASELINE_SAMPLES = 10
RETENTION_DAYS = 45  # 1 ay öncesini koruyup 45 günden eski günlük logları otomatik temizler

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "logs"
LEGACY_LOG_FILE = BASE_DIR / "anomalies.log"


def get_daily_log_path(date_str=None):
    """Belirtilen gün (veya bugün) için günlük log dosyasının yolunu döndürür."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    if not date_str:
        date_str = datetime.now().strftime("%Y-%m-%d")
    return LOG_DIR / f"anomalies_{date_str}.log"


def cleanup_old_logs(retention_days=RETENTION_DAYS):
    """Belirlenen günden eski günlük log dosyalarını otomatik temizler."""
    if not LOG_DIR.exists():
        return
    cutoff_date = (datetime.now() - timedelta(days=retention_days)).date()
    for log_file in LOG_DIR.glob("anomalies_*.log"):
        date_part = log_file.stem.replace("anomalies_", "")
        try:
            file_date = datetime.strptime(date_part, "%Y-%m-%d").date()
            if file_date < cutoff_date:
                log_file.unlink(missing_ok=True)
        except ValueError:
            continue


def list_log_dates():
    """Kayıtlı log tarihlerini yeniden eskiye sıralı döndürür."""
    if not LOG_DIR.exists():
        return []
    dates = []
    for log_file in LOG_DIR.glob("anomalies_*.log"):
        date_part = log_file.stem.replace("anomalies_", "")
        try:
            datetime.strptime(date_part, "%Y-%m-%d")
            dates.append(date_part)
        except ValueError:
            continue
    return sorted(dates, reverse=True)


class AdaptiveSystemDetector:
    """Bağlı cihazın kapasitesine ve mevcut iş yüküne göre öğrenip ardışık sapmalarda alarm verir."""

    def __init__(self, window_size=WINDOW_SIZE, min_samples=MIN_BASELINE_SAMPLES):
        self.window_size = window_size
        self.min_samples = min_samples
        self.samples = []
        self.streak_counts = {
            "cpu": 0,
            "ram": 0,
            "proc": 0,
            "tcp": 0,
            "net": 0,
        }
        self.prev_net_sent = None
        self.prev_net_recv = None
        self.prev_time = None

    def _stats(self, key):
        vals = [s[key] for s in self.samples]
        n = len(vals)
        mean = sum(vals) / n
        variance = sum((x - mean) ** 2 for x in vals) / n
        std = math.sqrt(variance)
        return mean, std

    def _is_spike(self, key, current_val, min_std=3.0, z_mult=2.8, rel_mult=1.55):
        if len(self.samples) < self.min_samples:
            return False, None
        mean, std = self._stats(key)
        effective_std = max(std, min_std)
        z_score = (current_val - mean) / effective_std
        if z_score >= z_mult and current_val > mean * rel_mult:
            return True, (round(mean, 2), round(std, 2), round(z_score, 2))
        return False, None

    def _update_streak(self, metric_key, triggered, required_streak=2):
        if triggered:
            self.streak_counts[metric_key] += 1
        else:
            self.streak_counts[metric_key] = 0
        return self.streak_counts[metric_key] >= required_streak

    def _capacity_scale(self, metrics):
        """Çok çekirdekli ve yüksek RAM'li cihazlarda mevcut yükü kaldırabilme esnekliği sağlar."""
        cores = max(1, int(metrics.get("p3_cpu_count") or 1))
        ram_gb = float(metrics.get("p19_ram_total_gb") or 8.0)

        core_factor = 1.0 + min(0.35, max(0.0, (cores - 4) * 0.04))
        ram_factor = 1.0 + min(0.30, max(0.0, (ram_gb - 8.0) * 0.02))
        return core_factor, ram_factor

    def evaluate(self, metrics):
        now = time.time()
        reasons = []

        sent_rate = 0.0
        recv_rate = 0.0
        if self.prev_net_sent is not None and self.prev_time is not None:
            dt = max(now - self.prev_time, 0.2)
            sent_rate = max(0.0, (metrics["p12_net_sent"] - self.prev_net_sent) / dt)
            recv_rate = max(0.0, (metrics["p13_net_recv"] - self.prev_net_recv) / dt)

        self.prev_net_sent = metrics["p12_net_sent"]
        self.prev_net_recv = metrics["p13_net_recv"]
        self.prev_time = now

        enriched = dict(metrics)
        enriched["net_sent_bps"] = sent_rate
        enriched["net_recv_bps"] = recv_rate

        if len(self.samples) < self.min_samples:
            self.samples.append(enriched)
            if len(self.samples) > self.window_size:
                self.samples.pop(0)
            return (
                False,
                [],
                f"Cihazın mevcut iş yükü profili öğreniliyor ({len(self.samples)}/{self.min_samples} örnek)...",
            )

        core_factor, ram_factor = self._capacity_scale(enriched)

        cpu_raw, cpu_info = self._is_spike(
            "p1_cpu_percent",
            enriched["p1_cpu_percent"],
            min_std=4.0 * core_factor,
            z_mult=2.8,
            rel_mult=1.55 * core_factor,
        )
        if self._update_streak("cpu", cpu_raw, required_streak=2):
            mean_c, _, z_c = cpu_info
            reasons.append(
                f"CPU Ani Sapma: %{enriched['p1_cpu_percent']} (Profil ort: %{mean_c}, Z:{z_c}) | Süreçler: {enriched['top_proc_summary']}"
            )

        ram_raw, ram_info = self._is_spike(
            "p4_ram_percent",
            enriched["p4_ram_percent"],
            min_std=2.5 * ram_factor,
            z_mult=2.8,
            rel_mult=1.25 * ram_factor,
        )
        if self._update_streak("ram", ram_raw, required_streak=2):
            mean_r, _, z_r = ram_info
            reasons.append(
                f"RAM Ani Sapma: %{enriched['p4_ram_percent']} (Profil ort: %{mean_r}, Z:{z_r}) | Süreçler: {enriched['top_proc_summary']}"
            )

        proc_raw, proc_info = self._is_spike(
            "p14_process_count",
            enriched["p14_process_count"],
            min_std=5.0 * core_factor,
            z_mult=2.8,
            rel_mult=1.20,
        )
        if self._update_streak("proc", proc_raw, required_streak=2):
            mean_p, _, _ = proc_info
            reasons.append(
                f"Aktif Süreç Sıçraması: {enriched['p14_process_count']} süreç (Profil ort: ~{int(mean_p)}) | {enriched['top_proc_summary']}"
            )

        tcp_raw, tcp_info = self._is_spike(
            "p16_tcp_connections",
            enriched["p16_tcp_connections"],
            min_std=10.0,
            z_mult=2.8,
            rel_mult=1.45,
        )
        if self._update_streak("tcp", tcp_raw, required_streak=2):
            mean_t, _, _ = tcp_info
            reasons.append(
                f"TCP/IP Bağlantı Sıçraması: {enriched['p16_tcp_connections']} bağlantı (Profil ort: ~{int(mean_t)}, Aktif TCP: {enriched['p18_tcp_established']})"
            )

        sent_raw, _ = self._is_spike(
            "net_sent_bps",
            enriched["net_sent_bps"],
            min_std=15000.0,
            z_mult=2.8,
            rel_mult=2.5,
        )
        recv_raw, _ = self._is_spike(
            "net_recv_bps",
            enriched["net_recv_bps"],
            min_std=15000.0,
            z_mult=2.8,
            rel_mult=2.5,
        )
        if self._update_streak("net", sent_raw or recv_raw, required_streak=2):
            sent_kb = round(enriched["net_sent_bps"] / 1024, 1)
            recv_kb = round(enriched["net_recv_bps"] / 1024, 1)
            reasons.append(
                f"TCP/IP Trafik Sıçraması: Gönderim {sent_kb} KB/s, Alım {recv_kb} KB/s ({enriched['net_engine_mode']})"
            )

        if not reasons:
            self.samples.append(enriched)
            if len(self.samples) > self.window_size:
                self.samples.pop(0)
            return (
                False,
                [],
                f"Cihaz Profili Uyumlu ({len(self.samples)} örnek) | Yoğun süreç: {enriched['top_proc_summary']}",
            )

        return True, reasons, "Öğrenilen Profil Üzerinde Ani Sapma Tespit Edildi"


def write_anomaly_log(timestamp, reasons):
    """Anomaliyi o günün dosyasına yazar ve eski dosyaları otomatik temizler."""
    cleanup_old_logs(RETENTION_DAYS)
    date_part = timestamp.split(" ")[0] if " " in timestamp else datetime.now().strftime("%Y-%m-%d")
    daily_file = get_daily_log_path(date_part)
    with open(daily_file, "a", encoding="utf-8") as f:
        for r in reasons:
            f.write(f"[{timestamp}] ANOMALI -> {r}\n")
    # İsteğe bağlı tek dosyada da son satırların görünmesi için güncel tut
    with open(LEGACY_LOG_FILE, "a", encoding="utf-8") as f:
        for r in reasons:
            f.write(f"[{timestamp}] ANOMALI -> {r}\n")