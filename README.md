Uygulamanın Bilgisayarda Çalıştırılması (Adım Adım)

1. Proje dosyalarını indirin ve klasöre girin:
   - GitHub sayfasından "Code -> Download ZIP" ile dosyaları indirin ve bir klasöre çıkartın (veya deponuzu klonlayın).
   - İçinde "app.py", "detector.py", "generator.py" ve "requirements.txt" dosyalarının bulunduğu klasöre girin.

2. Terminal / Komut İstemcisi açın:
   - Proje klasörünün içindeyken üst adres çubuğuna "cmd" veya "powershell" yazıp Enter'a basın (ya da klasör içinde boş bir alana Shift + Sağ Tık yapıp burada terminal açın).

3. Gerekli kütüphaneleri kurun:
   Açılan terminal ekranına şu komutu yazıp Enter'a basın ve kurulumun tamamlanmasını bekleyin:
   pip install -r requirements.txt

4. Uygulamayı başlatın:
   Kurulum bittikten sonra aynı terminale şu komutu yazıp Enter'a basın:
   python -m streamlit run app.py

5. Tarayıcıdan uygulamayı görüntüleyin:
   Komut çalıştıktan sonra uygulama varsayılan tarayıcınızda otomatik açılacaktır. Otomatik açılmazsa terminalde görünen yerel adresi (örneğin http://localhost:8501) tarayıcınıza yapıştırıp açabilirsiniz.

Notlar:
- "python -m streamlit run app.py" komutu, sistemde "streamlit" komutu doğrudan tanımlı olmasa bile uygulamayı sorunsuz başlatır.
- Ortamda paket yakalama sürücüsü (Npcap/libpcap) bulunmazsa terminalde paket yakalama ile ilgili bir uyarı görünebilir; bu durum uygulamanın çalışmasını engellemez ve panel açılır.
