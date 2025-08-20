# 🛡️ RansomWatch – Ransomware Early Warning & Auto-Isolation

## 📖 Deskripsi
**RansomWatch** adalah project Python sederhana namun powerful untuk mendeteksi aktivitas yang menyerupai **ransomware**.  
Jika terdeteksi tanda-tanda enkripsi massal, script ini akan memicu **alarm** dan melakukan **lockdown** (mengubah folder target menjadi read-only).  

Proyek ini cocok untuk belajar konsep **deception, anomaly detection, dan incident response** dalam cyber security.

---

## ✨ Fitur
- **Canary File**: membuat file umpan; jika disentuh/diubah → alarm.  
- **Burst Detector**: mendeteksi lonjakan modifikasi file → alarm.  
- **Entropy Check**: menghitung entropi file baru/terubah; entropi tinggi → indikasi enkripsi → alarm.  
- **Auto Lockdown**: mengubah file & folder menjadi read-only.  
- **Logging**: menyimpan semua event ke `alerts.log`.

---

## 🛠 Persyaratan
- Python 3.8+
- Library:
  ```bash
  pip install watchdog psutil
