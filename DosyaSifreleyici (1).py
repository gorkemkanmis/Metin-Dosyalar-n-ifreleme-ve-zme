import os
import struct
import tkinter as tk
from tkinter import filedialog

# Kütüphane kontrolü
try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import serialization, hashes
except ImportError:
    print("Hata: cryptography kütüphanesini yükleyin: pip install cryptography")

# Ayarlar
SIFRE = "135798"
ANAHTAR_DOSYASI = os.path.join(os.path.expanduser("~"), "Desktop", "anahtarim.pem")

class SifrelemeUygulamasi:
    def __init__(self, ana_pencere):
        self.pencere = ana_pencere
        self.pencere.title("Dosya Şifreleme Uygulaması")
        self.pencere.geometry("450x420")
        
        self.ozel_anahtar = None
        self.genel_anahtar = None

        # Arayüz elemanları
        self.etiket = tk.Label(self.pencere, text="Güvenli Dosya Sistemi", font=("Arial", 14, "bold"))
        self.etiket.pack(pady=20)
        
        self.durum_paneli = tk.Label(self.pencere, text="Hazır", fg="blue")
        self.durum_paneli.pack(pady=5)

        # Butonlar
        tk.Button(self.pencere, text="Anahtar Oluştur", command=self.anahtar_uret_tetikle, width=20).pack(pady=10)
        tk.Button(self.pencere, text="Anahtarı Sisteme Yükle", command=self.anahtar_yukle, width=20).pack(pady=5)
        
        tk.Label(self.pencere, text="--------------------------------").pack(pady=10)
        
        alt_kutu = tk.Frame(self.pencere)
        alt_kutu.pack()
        tk.Button(alt_kutu, text="Şifrele", command=self.dosya_sifrele, bg="green", width=10).pack(side=tk.LEFT, padx=5)
        tk.Button(alt_kutu, text="Çöz", command=self.dosya_coz, bg="red", width=10).pack(side=tk.LEFT, padx=5)

    def mesaj_yaz(self, metin, renk="black"):
        # Ekrandaki durum yazısını günceller
        self.durum_paneli.config(text=metin, fg=renk)
        print(f"Sistem: {metin}")
        # Mac'te ekranın anlık tazelenmesi için 
        self.pencere.update_idletasks()

    def anahtar_uret_tetikle(self):
        # Mac'te donmayı önlemek için işlemi bir miktar geciktirerek başlatır
        self.mesaj_yaz("Anahtar üretiliyor... (Lütfen bekleyin)", "orange")
        # 100 milisaniye sonra asıl işlemi başlat (Ekranın nefes almasını sağlar)
        self.pencere.after(100, self.anahtar_uret_asli)

    def anahtar_uret_asli(self):
        try:
            # RSA Anahtarı üretimi
            yeni_anahtar = rsa.generate_private_key(public_exponent=65537, key_size=2048)

            # Anahtarı dosyaya yazılabilir hale getir
            veriler = yeni_anahtar.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(SIFRE.encode())
            )

            # Kullanıcı ana dizinine kaydet
            with open(ANAHTAR_DOSYASI, "wb") as f:
                f.write(veriler)

            self.ozel_anahtar = yeni_anahtar
            self.genel_anahtar = yeni_anahtar.public_key()
            self.mesaj_yaz("✅ Tamamlandı: Anahtar üretildi!", "green")

        except Exception as e:
            self.mesaj_yaz(f"Hata: {str(e)}", "red")

    def anahtar_yukle(self):
        if not os.path.exists(ANAHTAR_DOSYASI):
            self.mesaj_yaz("Hata: Anahtar dosyası bulunamadı!", "red")
            return
        try:
            with open(ANAHTAR_DOSYASI, "rb") as f:
                data = f.read()
            self.ozel_anahtar = serialization.load_pem_private_key(data, password=SIFRE.encode())
            self.genel_anahtar = self.ozel_anahtar.public_key()
            self.mesaj_yaz("✅ Anahtar yüklendi.", "green")
        except:
            self.mesaj_yaz("Şifre hatası!", "red")

    def dosya_sifrele(self):
        if not self.genel_anahtar:
            self.mesaj_yaz("Önce anahtar yükle!", "red")
            return
        yol = filedialog.askopenfilename()
        if not yol: return
        try:
            aes_key = Fernet.generate_key()
            f = Fernet(aes_key)
            with open(yol, "rb") as dosya: veri = dosya.read()
            sifreli_veri = f.encrypt(veri)
            sifreli_aes = self.genel_anahtar.encrypt(aes_key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
            with open(yol, "wb") as dosya:
                dosya.write(struct.pack(">I", len(sifreli_aes)))
                dosya.write(sifreli_aes)
                dosya.write(sifreli_veri)
            self.mesaj_yaz("🔒 Dosya şifrelendi.", "green")
        except: self.mesaj_yaz("Hata!", "red")

    def dosya_coz(self):
        if not self.ozel_anahtar:
            self.mesaj_yaz("Önce anahtar yükle!", "red")
            return
        yol = filedialog.askopenfilename()
        if not yol: return
        try:
            with open(yol, "rb") as dosya:
                uzunluk = struct.unpack(">I", dosya.read(4))[0]
                s_aes = dosya.read(uzunluk)
                s_veri = dosya.read()
            aes_key = self.ozel_anahtar.decrypt(s_aes, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
            f = Fernet(aes_key)
            with open(yol, "wb") as dosya: dosya.write(f.decrypt(s_veri))
            self.mesaj_yaz("🔓 Dosya çözüldü.", "green")
        except: self.mesaj_yaz("Hata!", "red")

if __name__ == "__main__":
    kok_pencere = tk.Tk()
    uygulama = SifrelemeUygulamasi(kok_pencere)
    kok_pencere.mainloop()