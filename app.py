from datetime import datetime
import os
import subprocess
import sys
import pandas as pd
import streamlit as st
from detector import (
    AdaptiveSystemDetector,
    RETENTION_DAYS,
    cleanup_old_logs,
    get_daily_log_path,
    list_log_dates,
    write_anomaly_log,
)
from generator import SCAPY_AVAILABLE, get_system_metrics


def _bootstrap_streamlit_if_direct_run() -> bool:
    """VS Code'da 'Run' ile doğrudan python app.py çalıştırıldığında Streamlit'i başlatır."""
    if os.environ.get("RUNNING_IN_STREAMLIT") == "1":
        return False

    try:
        from streamlit.runtime.scriptrunner import get_script_run_ctx

        if get_script_run_ctx() is not None:
            return False
    except Exception:
        pass

    env = os.environ.copy()
    env["RUNNING_IN_STREAMLIT"] = "1"
    script_path = os.path.abspath(__file__)
    script_dir = os.path.dirname(script_path)

    subprocess.run(
        [sys.executable, "-m", "streamlit", "run", script_path],
        cwd=script_dir,
        env=env,
        check=False,
    )
    return True


if _bootstrap_streamlit_if_direct_run():
    sys.exit(0)

cleanup_old_logs(RETENTION_DAYS)

st.set_page_config(
    page_title="20 Parametreli Dinamik Anomali & TCP/IP Paneli",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ 20 Parametreli Dinamik Donanım, İş Süreci ve TCP/IP Paneli")
st.markdown(
    "Sabit eşik oranları kullanmadan bağlı bilgisayarın donanım kapasitesine, "
    "mevcut çalışma yoğunluğuna, iş süreçlerine ve TCP/IP akışına göre sapma tespit eder."
)

if "detector" not in st.session_state:
    st.session_state.detector = AdaptiveSystemDetector()
if "history" not in st.session_state:
    st.session_state.history = []
if "total_anomalies" not in st.session_state:
    st.session_state.total_anomalies = 0
if "running" not in st.session_state:
    st.session_state.running = False
if "latest_metrics" not in st.session_state:
    st.session_state.latest_metrics = None
if "latest_eval" not in st.session_state:
    st.session_state.latest_eval = (False, [], "Profili öğreniliyor — sistem hazır.")

col_btn1, col_btn2, col_btn3 = st.columns([1.4, 1.4, 3.2])
with col_btn1:
    if st.button("Sistemi Başlat / Durdur"):
        st.session_state.running = not st.session_state.running
with col_btn2:
    if st.button("Cihaz Profilini Sıfırla"):
        st.session_state.detector = AdaptiveSystemDetector()
        st.session_state.history = []
        st.session_state.total_anomalies = 0
        st.session_state.latest_metrics = None
        st.session_state.latest_eval = (False, [], "Profil sıfırlandı — yeni profil öğreniliyor.")
with col_btn3:
    use_scapy = st.checkbox(
        f"Scapy paket dinleme dene ({'hazır' if SCAPY_AVAILABLE else 'kurulu değil'})",
        value=False,
    )


def load_log_text_for_date(selected_date):
    log_path = get_daily_log_path(selected_date)
    if log_path.exists():
        content = log_path.read_text(encoding="utf-8").strip()
        if content:
            lines = content.splitlines()
            return "\n".join(reversed(lines[-50:]))
    return f"{selected_date} tarihi için kaydedilmiş anomali satırı bulunmuyor."


def step_monitoring(enable_scapy: bool):
    metrics = get_system_metrics(enable_scapy_sniff=enable_scapy)
    timestamp = metrics["timestamp"]
    is_anomaly, reasons, status_msg = st.session_state.detector.evaluate(metrics)

    st.session_state.latest_metrics = metrics
    st.session_state.latest_eval = (is_anomaly, reasons, status_msg)

    st.session_state.history.append({
        "Zaman": timestamp.split()[1] if " " in timestamp else timestamp,
        "CPU (%)": metrics["p1_cpu_percent"],
        "RAM (%)": metrics["p4_ram_percent"],
        "Disk (%)": metrics["p8_disk_percent"],
        "TCP Bağlantı": metrics["p16_tcp_connections"],
    })
    if len(st.session_state.history) > 25:
        st.session_state.history.pop(0)

    if is_anomaly:
        st.session_state.total_anomalies += 1
        write_anomaly_log(timestamp, reasons)


def render_dashboard(metrics, is_anomaly, reasons, status_msg):
    if not st.session_state.running and not st.session_state.history:
        st.info(
            "Sistem henüz başlatılmadı. Anlık ölçümleri ve anomali takibini başlatmak için "
            "**'Sistemi Başlat / Durdur'** butonuna basın. İlk 10 örnekte cihaz profili öğrenilir."
        )
        return

    if metrics is None:
        return

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("CPU Kullanımı", f"%{metrics['p1_cpu_percent']}")
    col2.metric("RAM Kullanımı", f"%{metrics['p4_ram_percent']}")
    col3.metric(
        "TCP Bağlantı",
        f"{metrics['p16_tcp_connections']} (Aktif: {metrics['p18_tcp_established']})",
    )
    col4.metric("Toplam Anomali", st.session_state.total_anomalies)

    if is_anomaly:
        st.error("🚨 ANOMALİ TESPİT EDİLDİ — " + " | ".join(reasons))
    elif "profili öğreniliyor" in status_msg.lower() or "öğreniliyor" in status_msg.lower():
        st.info(f"📡 {status_msg}")
    else:
        st.success(f"✅ NORMAL AKIM — {status_msg}")

    if st.session_state.history:
        df = pd.DataFrame(st.session_state.history).set_index("Zaman")
        st.line_chart(df[["CPU (%)", "RAM (%)", "Disk (%)", "TCP Bağlantı"]], height=260)

    st.subheader("⚙️ Aktif İş Süreçleri (CPU / RAM Tüketenler)")
    proc_df = pd.DataFrame(metrics["top_processes"])
    if not proc_df.empty:
        proc_df.columns = ["PID", "İş Süreci", "CPU (%)", "RAM (%)"]
        st.dataframe(proc_df, use_container_width=True, height=180, hide_index=True)

    st.subheader("📊 Anlık 20 Parametre Tablosu")
    raw_rows = [
        (k, v) for k, v in metrics.items() if k not in ("top_processes", "top_proc_summary")
    ]
    metrics_df = pd.DataFrame(raw_rows, columns=["Parametre Adı", "Anlık Değer"])
    metrics_df["Anlık Değer"] = metrics_df["Anlık Değer"].astype(str)
    st.dataframe(metrics_df, use_container_width=True, height=230, hide_index=True)

    st.subheader(f"🗂️ Otomatik Günlük Log Kayıtları (Son {RETENTION_DAYS} Gün Korunur)")
    today_str = datetime.now().strftime("%Y-%m-%d")
    available_dates = list_log_dates()
    if today_str not in available_dates:
        available_dates.insert(0, today_str)

    selected_date = st.selectbox(
        "İncelemek İstediğiniz Günlük Log Tarihi",
        options=available_dates,
        index=0,
        key="date_sel_fixed",
    )
    disk_log_text = load_log_text_for_date(selected_date)
    st.text_area(
        f"Log Dosyası: logs/anomalies_{selected_date}.log",
        value=disk_log_text,
        height=170,
        disabled=True,
        key=f"log_fixed_{selected_date}",
    )


@st.fragment(run_every=2)
def live_panel(enable_scapy: bool):
    if st.session_state.running:
        step_monitoring(enable_scapy)
        is_anomaly, reasons, status_msg = st.session_state.latest_eval
    else:
        is_anomaly, reasons, _ = st.session_state.latest_eval
        status_msg = (
            "Akış duraklatıldı (Cihaz profili korundu)."
            if st.session_state.history
            else "Profili öğreniliyor — sistem hazır."
        )

    render_dashboard(st.session_state.latest_metrics, is_anomaly, reasons, status_msg)


live_panel(use_scapy)