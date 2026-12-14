import express from 'express';
import { createHash, timingSafeEqual, randomBytes } from 'node:crypto';
import { setTimeout as bekle } from 'node:timers/promises';
import { rolleriBul } from './kisi-veritabani.js';
import { createRemoteJWKSet } from 'jose';
import { yapilandirmaOlustur, yetkilendirmeBaslat, donusuIsle, client } from './oidc-istemci.js';
import { cikisTokeniDogrula, CikisTokeniHatasi, GorulenJtiler } from './cikis-token-dogrulama.js';

function cozulmusParcalar(token) {
  try {
    const [b, y] = String(token).split('.');
    return { baslik: JSON.parse(Buffer.from(b, 'base64url')), iddialar: JSON.parse(Buffer.from(y, 'base64url')) };
  } catch {
    return { baslik: null, iddialar: null };
  }
}

const kacis = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function cerezOku(istek, ad) {
  for (const parca of (istek.get('cookie') ?? '').split(';')) {
    const [anahtar, ...deger] = parca.trim().split('=');
    if (anahtar === ad) return deger.join('=');
  }
  return null;
}

const DEMO_ICERIKLER = {
  intibak: {
    renk: '#1e40af', rozet: 'Eğitim-Öğretim & Muafiyet',
    ozet: 'Yatay geçiş, DGS ve önceki yükseköğretim kurumlarından alınan derslerin AKTS/içerik eşleştirme ve muafiyet süreçleri.',
    kartlar: [
      { baslik: 'Bekleyen Başvuru', deger: '14 Dosya', alt: '2026-2027 Güz Dönemi' },
      { baslik: 'Komisyon Onaylı', deger: '38 Ders', alt: 'Müfredat Eşleşmesi Tamam' },
      { baslik: 'Ortalama İşlem Süresi', deger: '2.4 Gün', alt: 'Otomatik Transkript Analizi' }
    ],
    tabloBaslik: ['Başvuru No', 'Öğrenci', 'Geldiği Kurum', 'Talep Edilen Ders', 'Durum'],
    satirlar: [
      ['INT-2026-041', 'Elif Demirtaş (990000001)', 'Konya Teknik Üni.', 'BM204 - Veri Yapıları (6 AKTS)', 'Komisyon İncelemesinde'],
      ['INT-2026-039', 'Mert Kaya (990000002)', 'Ankara Üni.', 'BM301 - İşletim Sistemleri (5 AKTS)', 'Onaylandı'],
      ['INT-2026-035', 'Ahmet Yılmaz (221301044)', 'Eskişehir Osmangazi Üni.', 'MAT102 - Lineer Cebir (5 AKTS)', 'Bölüm Kurulu Bekliyor']
    ]
  },
  staj: {
    renk: '#047857', rozet: 'Zorunlu Uygulamalı Eğitim',
    ozet: '20 + 20 iş günü zorunlu yaz stajı başvuruları, SGK işe giriş bildirgeleri, kurum kabulleri ve dijital staj defteri değerlendirmesi.',
    kartlar: [
      { baslik: 'Aktif Stajyer', deger: '86 Öğrenci', alt: 'SGK Girişleri Tamamlandı' },
      { baslik: 'Defter Değerlendirme', deger: '19 Rapor', alt: 'Komisyon Puanlaması Bekliyor' },
      { baslik: 'Anlaşmalı Kurum', deger: '142 Firma', alt: 'Teknokent & Savunma Sanayii' }
    ],
    tabloBaslik: ['Staj Kodu', 'Öğrenci', 'Kurum / Firma', 'Tarih Aralığı', 'SGK & Onay'],
    satirlar: [
      ['STJ-2026-112', 'Elif Demirtaş (990000001)', 'ASELSAN Konya Sistem A.Ş.', '06.07.2026 - 31.07.2026', 'SGK Onaylı • Aktif'],
      ['STJ-2026-108', 'Mert Kaya (990000002)', 'TUSAŞ - Kazan Yerleşkesi', '03.08.2026 - 28.08.2026', 'Defter Teslim Edildi'],
      ['STJ-2026-094', 'Zeynep Koç (221301018)', 'Konya Büyükşehir Bld. BİDB', '06.07.2026 - 31.07.2026', 'Tamamlandı (Başarılı)']
    ]
  },
  etikkurul: {
    renk: '#6d28d9', rozet: 'Araştırma & Yayın Etiği',
    ozet: 'TÜBİTAK, BAP ve lisansüstü tez çalışmaları için bilimsel araştırma etik kurul başvuruları, hakem atamaları ve kurul kararları.',
    kartlar: [
      { baslik: 'Gündemdeki Dosya', deger: '9 Başvuru', alt: 'Aralık 2026 Toplantısı' },
      { baslik: 'Onaylanan Proje', deger: '64 Çalışma', alt: '2026 Yılı Toplamı' },
      { baslik: 'Revizyon Bekleyen', deger: '3 Dosya', alt: 'Aydınlatılmış Onam Formu' }
    ],
    tabloBaslik: ['Dosya No', 'Proje Yürütücüsü', 'Araştırma Başlığı', 'Kurul Tarihi', 'Karar'],
    satirlar: [
      ['ETK-2026-88', 'Doç. Dr. Zeynep Arslan', 'Tıbbi Görüntülemede Yapay Zeka Destekli Erken Tanı', '18.12.2026', 'Raportör İncelemesinde'],
      ['ETK-2026-84', 'Prof. Dr. Kerem Aydın', 'Otonom Deniz Araçlarında Çoklu Sensör Füzyonu', '04.12.2026', 'Etik Açıdan Uygun'],
      ['ETK-2026-79', 'Arş. Gör. Mert Kaya', 'Büyük Ölçekli Sağlık Verilerinde Anonimleştirme', '20.11.2026', 'Etik Açıdan Uygun']
    ]
  },
  mezuniyet: {
    renk: '#b45309', rozet: 'Mezuniyet & İlişik Kesme',
    ozet: '240 AKTS yeterlilik kontrolü, zorunlu/seçmeli ders uyumu, kütüphane-laboratuvar ilişik kesme ve diploma basım onayı.',
    kartlar: [
      { baslik: 'Mezun Adayı', deger: '72 Öğrenci', alt: '2026-2027 Güz Dönemi' },
      { baslik: 'AKTS Kontrolü Tamam', deger: '58 Öğrenci', alt: 'Danışman & Öğrenci İşleri Onaylı' },
      { baslik: 'Tek Ders Sınavı', deger: '6 Öğrenci', alt: 'Başvuru Süreci Açık' }
    ],
    tabloBaslik: ['Öğrenci No', 'Ad Soyad', 'Tamamlanan AKTS', 'AGNO', 'Mezuniyet Durumu'],
    satirlar: [
      ['990000001', 'Elif Demirtaş', '240 / 240 AKTS', '3.42', 'Danışman Onayı Tamam'],
      ['211301055', 'Emre Canpolat', '240 / 240 AKTS', '3.18', 'Bölüm Kurulu Onayında'],
      ['211301012', 'Selin Öztürk', '235 / 240 AKTS', '2.94', 'Staj Notu Bekleniyor']
    ]
  },
  bolumkurul: {
    renk: '#991b1b', rozet: 'Akademik Yönetim & Karar',
    ozet: 'Bölüm kurulu toplantı çağrıları, ders görevlendirmeleri, komisyon seçimleri ve e-imzalı karar tutanağı arşivi.',
    kartlar: [
      { baslik: 'Planlanan Toplantı', deger: '17.12.2026', alt: 'Saat 14:00 • Toplantı Salonu' },
      { baslik: 'Gündem Maddesi', deger: '7 Madde', alt: 'İntibak, Staj & Ders Görevlendirme' },
      { baslik: '2026 Alınan Karar', deger: '148 Karar', alt: 'EBYS Entegre Arşiv' }
    ],
    tabloBaslik: ['Karar No', 'Toplantı Tarihi', 'Gündem Konusu', 'Raportör', 'Durum'],
    satirlar: [
      ['BKK-2026/24-1', '10.12.2026', '2026-2027 Bahar Dönemi Ders Görevlendirmeleri', 'Prof. Dr. Kerem Aydın', 'Kesinleşti'],
      ['BKK-2026/24-2', '10.12.2026', 'TÜBİTAK 2209-A Proje Danışmanlık Onayları', 'Doç. Dr. Zeynep Arslan', 'Kesinleşti'],
      ['BKK-2026/25-1', '17.12.2026', 'Yatay Geçiş İntibak Komisyonu Raporu Görüşülmesi', 'İdari Personel Burak Çelik', 'Gündemde']
    ]
  },
  danismanlik: {
    renk: '#0369a1', rozet: 'Akademik Rehberlik & Ders Onayı',
    ozet: 'Dönem başı ders kayıt kontrolleri, önkoşul denetimi, akademik uyarı takibi ve randevulu öğrenci görüşme kayıtları.',
    kartlar: [
      { baslik: 'Danışmanlık Öğrencisi', deger: '42 Öğrenci', alt: '1. - 4. Sınıf Dağılımı' },
      { baslik: 'Ders Kayıt Onayı', deger: '39 / 42', alt: '3 Öğrenci Revizyon Bekliyor' },
      { baslik: 'Haftalık Görüşme', deger: '8 Randevu', alt: 'Perşembe 13:30 - 16:30' }
    ],
    tabloBaslik: ['Öğrenci No', 'Öğrenci Adı', 'Sınıf / AGNO', 'Seçilen Ders / AKTS', 'Danışman Onayı'],
    satirlar: [
      ['990000001', 'Elif Demirtaş', '4. Sınıf • 3.42', '6 Ders • 30 AKTS', 'Onaylandı'],
      ['990000002', 'Mert Kaya', 'Doktora • 3.75', '3 Ders • 24 AKTS', 'Onaylandı'],
      ['231301089', 'Kaan Demir', '2. Sınıf • 1.88', '5 Ders • 28 AKTS', 'Görüşme Bekliyor']
    ]
  },
  iskur: {
    renk: '#0f766e', rozet: 'İŞKUR Gençlik & Kısmi Zamanlı Çalışma',
    ozet: 'Üniversite birimleri ve laboratuvarları için İŞKUR Gençlik Programı ile kısmi zamanlı öğrenci ilanları, puantaj ve devam takibi.',
    kartlar: [
      { baslik: 'Açık Kontenjan', deger: '25 Pozisyon', alt: 'Bilgi İşlem, Kütüphane & Lab' },
      { baslik: 'Aktif Çalışan Öğrenci', deger: '48 Öğrenci', alt: 'Aralık 2026 Puantaj Dönemi' },
      { baslik: 'Günlük Ücret / Destek', deger: '1.083 TL', alt: 'Haftada En Fazla 3 Gün' }
    ],
    tabloBaslik: ['İlan Kodu', 'Çalışma Birimi', 'Pozisyon', 'Kontenjan', 'Başvuru Durumu'],
    satirlar: [
      ['ISK-2026-01', 'Bilgi İşlem Daire Başkanlığı', 'Yazılım & Ağ Destek Asistanı', '8 Öğrenci', 'Başvurular Açık'],
      ['ISK-2026-02', 'Mühendislik Fak. Yapay Zeka Lab.', 'Araştırma & Veri Hazırlama Asistanı', '5 Öğrenci', 'Değerlendirmede'],
      ['ISK-2026-03', 'Merkez Kütüphane', 'Kataloglama ve Dijital Arşiv Görevlisi', '12 Öğrenci', 'Yerleştirme Tamam']
    ]
  },
  mudek: {
    renk: '#4338ca', rozet: 'Kalite Güvencesi & Akreditasyon',
    ozet: 'MÜDEK Program Çıktıları (PÇ) ile Ders Öğrenme Çıktıları (DÖÇ) ilişkilendirme matrisleri, rubrikler ve özdeğerlendirme kanıt arşivi.',
    kartlar: [
      { baslik: 'Program Çıktısı', deger: '11 Ana PÇ', alt: 'MÜDEK 3.0 Ölçütleri Uyumlu' },
      { baslik: 'Ders Dosyası Tamamlanma', deger: '%94', alt: '47 / 50 Ders Yüklendi' },
      { baslik: 'Ortalama PÇ Sağlama', deger: '3.62 / 4.00', alt: 'Hedef Eşik: 3.00 Üzeri' }
    ],
    tabloBaslik: ['Ders Kodu', 'Ders Adı', 'Sorumlu Öğretim Üyesi', 'İlişkili PÇler', 'Dosya Durumu'],
    satirlar: [
      ['BM401', 'Yazılım Mühendisliği', 'Doç. Dr. Zeynep Arslan', 'PÇ-2, PÇ-4, PÇ-8', 'Kanıtlar Yüklendi'],
      ['BM305', 'Veritabanı Yönetim Sistemleri', 'Prof. Dr. Kerem Aydın', 'PÇ-1, PÇ-3, PÇ-6', 'Kanıtlar Yüklendi'],
      ['BM412', 'Yapay Zeka ve Makine Öğrenmesi', 'Arş. Gör. Mert Kaya', 'PÇ-2, PÇ-5, PÇ-11', 'Anket Sonucu Bekliyor']
    ]
  },
  lisansproje: {
    renk: '#15803d', rozet: 'Bitirme & Tasarım Projeleri',
    ozet: 'Bilgisayar Mühendisliği Tasarımı ve Bitirme Projesi konu önerileri, ekip eşleştirmeleri, ara rapor teslimleri ve jüri sunum takvimi.',
    kartlar: [
      { baslik: 'Kayıtlı Proje Ekibi', deger: '34 Grup', alt: '112 Son Sınıf Öğrencisi' },
      { baslik: 'Ara Rapor Teslimi', deger: '31 / 34', alt: 'Son Teslim: 25.12.2026' },
      { baslik: 'TÜBİTAK 2209 Destekli', deger: '12 Proje', alt: 'Sanayi & Araştırma Odaklı' }
    ],
    tabloBaslik: ['Proje Kodu', 'Proje Başlığı', 'Danışman', 'Ekip Üyeleri', 'Aşama'],
    satirlar: [
      ['PRJ-2026-01', 'Selçuk Üniversitesi TekSifre (SSO) Kimlik Doğrulama Sistemi', 'Prof. Dr. Kerem Aydın', 'Elif Demirtaş, Ayşenur Eren', 'Canlı Entegrasyon'],
      ['PRJ-2026-07', 'İlaç Ambalajı Görüntülerinden Sesli Erişilebilirlik Asistanı', 'Doç. Dr. Zeynep Arslan', 'Sıla Songül Ağca', 'Ara Rapor Onaylı'],
      ['PRJ-2026-14', 'Otonom İnsansız Deniz Aracı Engelden Kaçınma Yazılımı', 'Prof. Dr. Kerem Aydın', 'Mert Kaya ve Ekibi', 'Saha Testi']
    ]
  },
  sinavanaliz: {
    renk: '#be123c', rozet: 'Ölçme, Değerlendirme & İstatistik',
    ozet: 'Vize, final ve bütünleme sınavlarının soru bazlı başarı analizleri, çan eğrisi (bağıl sistem) dağılımları ve sınıf ortalamaları.',
    kartlar: [
      { baslik: 'Analiz Edilen Ders', deger: '46 Ders', alt: '2026-2027 Güz Vize Dönemi' },
      { baslik: 'Bölüm Genel Ortalaması', deger: '68.4 / 100', alt: 'Standart Sapma: 14.2' },
      { baslik: 'Başarı Oranı (CC ve Üstü)', deger: '%81.5', alt: 'Önceki Yıla Göre +%4.2' }
    ],
    tabloBaslik: ['Ders Kodu', 'Ders Adı', 'Sınava Giren', 'Sınıf Ortalaması', 'Başarı Oranı'],
    satirlar: [
      ['BM204', 'Veri Yapıları ve Algoritmalar', '118 Öğrenci', '64.8', '%78.0'],
      ['BM305', 'Veritabanı Yönetim Sistemleri', '104 Öğrenci', '72.1', '%86.5'],
      ['BM401', 'Yazılım Mühendisliği', '92 Öğrenci', '76.4', '%91.3']
    ]
  },
  capyandal: {
    renk: '#7e22ce', rozet: 'Çift Anadal & Yandal Programları',
    ozet: 'Fakülte içi ve fakülteler arası ÇAP/Yandal kontenjan ilanları, AGNO sıralaması, çift diploma ders saydırma ve dönem kaydı işlemleri.',
    kartlar: [
      { baslik: 'Aktif ÇAP Öğrencisi', deger: '29 Öğrenci', alt: 'Endüstri, EEM ve Matematik ÇAP' },
      { baslik: 'Aktif Yandal Öğrencisi', deger: '18 Öğrenci', alt: 'Yazılım & Veri Bilimi Yandal' },
      { baslik: 'Yeni Dönem Kontenjanı', deger: '20 Kişi', alt: 'Minimum 3.00 AGNO Şartı' }
    ],
    tabloBaslik: ['Öğrenci No', 'Ad Soyad', 'Anadal Bölümü', 'Hedef ÇAP / Yandal', 'Durum'],
    satirlar: [
      ['990000001', 'Elif Demirtaş', 'Bilgisayar Mühendisliği', 'Endüstri Mühendisliği (ÇAP)', 'Aktif • 3. Yarıyıl'],
      ['221304019', 'Burak Özer', 'Elektrik-Elektronik Müh.', 'Bilgisayar Mühendisliği (Yandal)', 'Aktif • 2. Yarıyıl'],
      ['231301062', 'Merve Yıldırım', 'Bilgisayar Mühendisliği', 'Matematik Bölümü (ÇAP)', 'Başvuru Onaylandı']
    ]
  }
};

function sayfa(kod, ad, oturum) {
  const k = oturum?.kullanici;
  const icerik = DEMO_ICERIKLER[kod] ?? {
    renk: '#1e3a8a', rozet: 'Selçuk Üniversitesi Otomasyonu',
    ozet: `${ad} kurumsal modülü.`,
    kartlar: [], tabloBaslik: [], satirlar: []
  };

  if (!k) {
    return `<!doctype html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${kacis(ad)}</title><style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#f1f5f9;margin:0;display:flex;align-items:center;justify-content:center;min-height:100vh;color:#1e293b}
.kutu{background:#fff;padding:36px;border-radius:16px;box-shadow:0 10px 25px rgba(0,0,0,.08);max-width:440px;width:90%;text-align:center;border-top:5px solid ${icerik.renk}}
h1{font-size:22px;margin:0 0 10px}p{color:#475569;line-height:1.5;margin-bottom:24px}
.btn{display:inline-block;background:${icerik.renk};color:#fff;text-decoration:none;padding:12px 24px;border-radius:10px;font-weight:600}
</style></head><body><div class="kutu">
<div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:${icerik.renk};margin-bottom:8px">SELÇUK ÜNİVERSİTESİ</div>
<h1>${kacis(ad)}</h1>
<p id="giris-yok">Bu otomasyona erişmek için Tek Şifre kurumsal hesabınızla oturum açmalısınız.</p>
<a href="/giris" id="giris-baglantisi" class="btn">Tek Şifre ile Giriş Yap</a>
</div></body></html>`;
  }

  const kartlarHtml = icerik.kartlar.map((c) => `
    <div class="stat-card">
      <div class="stat-title">${kacis(c.baslik)}</div>
      <div class="stat-val" style="color:${icerik.renk}">${kacis(c.deger)}</div>
      <div class="stat-sub">${kacis(c.alt)}</div>
    </div>`).join('');

  const basliklarHtml = icerik.tabloBaslik.map((b) => `<th>${kacis(b)}</th>`).join('');
  const satirlarHtml = icerik.satirlar.map((s) => `<tr>${s.map((h, idx) => idx === s.length - 1
    ? `<td><span class="pill" style="background:${icerik.renk}15;color:${icerik.renk}">${kacis(h)}</span></td>`
    : `<td>${kacis(h)}</td>`).join('')}</tr>`).join('');

  return `<!doctype html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${kacis(ad)} — Selçuk Üniversitesi</title><style>
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#f8fafc;margin:0;color:#0f172a}
header{background:${icerik.renk};color:#fff;padding:16px 28px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;box-shadow:0 2px 10px rgba(0,0,0,.1)}
.brand{display:flex;align-items:center;gap:12px}
.logo{width:38px;height:38px;border-radius:10px;background:rgba(255,255,255,.18);display:flex;align-items:center;justify-content:center;font-weight:800;font-size:16px}
.brand h1{font-size:18px;margin:0;font-weight:700}
.brand small{display:block;opacity:.85;font-size:12px}
.nav-actions{display:flex;align-items:center;gap:10px}
.portal-link{color:#fff;text-decoration:none;background:rgba(255,255,255,.16);padding:8px 14px;border-radius:8px;font-size:13px;font-weight:600}
.logout-btn{background:#fff;color:${icerik.renk};border:none;padding:8px 14px;border-radius:8px;font-size:13px;font-weight:700;cursor:pointer}
main{max-width:1100px;margin:28px auto;padding:0 20px}
.user-banner{background:#fff;border-radius:14px;padding:18px 22px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;border:1px solid #e2e8f0;margin-bottom:22px}
.badge{display:inline-block;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:700;background:${icerik.renk}15;color:${icerik.renk}}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px;margin-bottom:24px}
.stat-card{background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:20px}
.stat-title{font-size:13px;color:#64748b;font-weight:600}
.stat-val{font-size:26px;font-weight:800;margin:6px 0}
.stat-sub{font-size:12px;color:#94a3b8}
.panel{background:#fff;border:1px solid #e2e8f0;border-radius:14px;overflow:hidden}
.panel-head{padding:16px 22px;border-bottom:1px solid #e2e8f0;display:flex;justify-content:space-between;align-items:center}
.panel-head h2{margin:0;font-size:16px}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{padding:13px 20px;text-align:left;border-bottom:1px solid #f1f5f9}
th{background:#f8fafc;color:#475569;font-weight:600;font-size:12px;text-transform:uppercase}
tr:last-child td{border-bottom:none}
.pill{padding:4px 10px;border-radius:999px;font-size:12px;font-weight:600}
</style></head><body>
<header>
  <div class="brand">
    <div class="logo">SÜ</div>
    <div><h1>${kacis(ad)}</h1><small>Selçuk Üniversitesi • Tek Şifre (OIDC) Entegre Modül</small></div>
  </div>
  <div class="nav-actions">
    <a href="https://localhost:3000/portal" class="portal-link">← Tek Şifre Portalına Dön</a>
    <form method="post" action="/cikis" style="margin:0"><button type="submit" id="cikis-dugmesi" class="logout-btn">Oturumu Kapat</button></form>
  </div>
</header>
<main>
  <div class="user-banner">
    <div>
      <span class="badge">${kacis(icerik.rozet)}</span>
      <p id="hosgeldiniz" style="margin:8px 0 4px;font-size:16px;font-weight:700">Hoş geldiniz, ${kacis(k.name)}</p>
      <div style="font-size:13px;color:#64748b">${kacis(icerik.ozet)}</div>
    </div>
    <div style="text-align:right;font-size:13px;color:#334155">
      <div><strong>Aktif Rol:</strong> ${kacis(k.aktif_rol)}</div>
      <div id="birim"><strong>Birim:</strong> ${kacis(k.birim)}</div>
      <div id="numara"><strong>Kurum No:</strong> ${kacis(k.ogrenci_no ?? k.sicil_no ?? '-')}</div>
    </div>
  </div>
  <div class="grid">${kartlarHtml}</div>
  <div class="panel">
    <div class="panel-head"><h2>Güncel İşlem ve Kayıt Listesi</h2><span style="font-size:12px;color:#64748b">Canlı Demo Verisi</span></div>
    <div style="overflow-x:auto"><table><thead><tr>${basliklarHtml}</tr></thead><tbody>${satirlarHtml}</tbody></table></div>
  </div>
</main></body></html>`;
}

function anahtarEslesiyor(gelen, beklenen) {
  const a = createHash('sha256').update(gelen).digest();
  const b = createHash('sha256').update(beklenen).digest();
  return timingSafeEqual(a, b);
}

function numaraAlaniGecerli(deger) {
  return deger === undefined || deger === null || (typeof deger === 'string' && deger.length > 0 && deger.length <= 64);
}

export function uygulamaOlustur({ kod, ad, port, rolApiAnahtari, clientSecret, issuer, tarayiciAdresi, veriDizini, durumAl }) {
  const app = express();
  const donusAdresi = `${tarayiciAdresi}/giris-donus`;
  let yapilandirmaSozu = null;
  const oidcYapilandirmasi = () => {
    yapilandirmaSozu ??= yapilandirmaOlustur({ issuer, clientId: kod, clientSecret }).catch((hata) => {
      yapilandirmaSozu = null;
      throw hata;
    });
    return yapilandirmaSozu;
  };
  app.disable('x-powered-by');
  const gunluk = (mesaj) => console.log(`[${kod}] ${mesaj}`);

  app.use(async (_istek, _cevap, devam) => {
    const { durum, yavasGecikmeMs } = durumAl();
    if (durum === 'yavas') await bekle(yavasGecikmeMs);
    devam();
  });

  app.get('/saglik', (_istek, cevap) => {
    cevap.json({ kod, durum: durumAl().durum });
  });

  app.post('/sso/roller', express.json({ limit: '4kb' }), async (istek, cevap) => {
    const baslangic = Date.now();
    const yetki = istek.get('authorization') ?? '';
    const gelenAnahtar = yetki.startsWith('Bearer ') ? yetki.slice(7) : '';
    if (!gelenAnahtar || !anahtarEslesiyor(gelenAnahtar, rolApiAnahtari)) {
      return cevap.status(401).json({ hata: 'yetkisiz' });
    }
    const govde = istek.body;
    if (!govde || typeof govde !== 'object' || Array.isArray(govde)
      || !numaraAlaniGecerli(govde.ogrenci_no) || !numaraAlaniGecerli(govde.sicil_no)
      || (!govde.ogrenci_no && !govde.sicil_no)) {
      return cevap.status(400).json({ hata: 'gecersiz_istek' });
    }
    const roller = await rolleriBul(veriDizini, kod, { ogrenci_no: govde.ogrenci_no ?? null, sicil_no: govde.sicil_no ?? null });
    gunluk(`rol sorgusu -> ${roller.length} rol (${Date.now() - baslangic} ms)`);
    cevap.json({ roller });
  });

  const CEREZ = `uyg_${kod}_oturum`;
  const oturumlar = new Map();
  const BOSTA_MS = 30 * 60 * 1000;
  const AZAMI_SN = 8 * 60 * 60;
  function oturumAl(istek) {
    const kimlik = cerezOku(istek, CEREZ);
    const oturum = kimlik ? oturumlar.get(kimlik) : null;
    if (!oturum) return null;
    const simdi = Date.now();
    const authTime = oturum.kullanici?.auth_time;
    if (simdi - oturum.sonErisim > BOSTA_MS || (authTime && simdi / 1000 - authTime > AZAMI_SN)) {
      oturumlar.delete(kimlik);
      return null;
    }
    oturum.sonErisim = simdi;
    return oturum;
  }
  function oturumOlustur(cevap, veri) {
    const kimlik = randomBytes(32).toString('base64url');
    oturumlar.set(kimlik, { ...veri, olusturma: Date.now(), sonErisim: Date.now() });
    cevap.cookie(CEREZ, kimlik, { httpOnly: true, secure: true, sameSite: 'lax', path: '/' });
    return kimlik;
  }
  function sidOturumlariniKapat({ sid, sub }) {
    let adet = 0;
    for (const [kimlik, oturum] of oturumlar) {
      const k = oturum.kullanici;
      if (!k) continue;
      if ((sid && k.sid === sid) || (!sid && sub && k.sub === sub)) {
        oturumlar.delete(kimlik);
        adet++;
      }
    }
    return adet;
  }

  let jwksKumesi = null;
  const jwksAl = async () => (jwksKumesi ??= createRemoteJWKSet(new URL((await oidcYapilandirmasi()).serverMetadata().jwks_uri)));
  const gorulenJtiler = new GorulenJtiler();
  const sonBildirimler = [];
  const guvenlikBasliklari = (_istek, cevap, devam) => {
    cevap.set({
      'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': `default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; form-action 'self' ${new URL(issuer).origin}; frame-ancestors 'none'; base-uri 'none'`,
    });
    devam();
  };
  app.get('/favicon.ico', (_istek, cevap) => cevap.status(204).end());

  // Portaldan veya doğrudan gelindiğinde oturum yoksa otomatik OIDC akışını başlatır
  app.get('/', guvenlikBasliklari, async (istek, cevap) => {
    const oturum = oturumAl(istek);
    if (!oturum?.kullanici) {
      const yapilandirma = await oidcYapilandirmasi();
      const { url, bekleyen } = await yetkilendirmeBaslat(yapilandirma, donusAdresi);
      oturumOlustur(cevap, { bekleyen });
      return cevap.redirect(303, url.href);
    }
    cevap.type('html').send(sayfa(kod, ad, oturum));
  });

  app.get('/giris', guvenlikBasliklari, async (_istek, cevap) => {
    const yapilandirma = await oidcYapilandirmasi();
    const { url, bekleyen } = await yetkilendirmeBaslat(yapilandirma, donusAdresi);
    oturumOlustur(cevap, { bekleyen });
    cevap.redirect(303, url.href);
  });

  app.get('/giris-donus', guvenlikBasliklari, async (istek, cevap) => {
    const oturum = oturumAl(istek);
    if (!oturum?.bekleyen) return cevap.redirect(303, '/giris');
    const bekleyen = oturum.bekleyen;
    delete oturum.bekleyen;
    const gelenUrl = new URL(donusAdresi);
    gelenUrl.search = new URL(istek.originalUrl, donusAdresi).search;
    try {
      const { iddialar, idToken } = await donusuIsle(await oidcYapilandirmasi(), gelenUrl, bekleyen);
      const { sub, name, aktif_rol, birim, ogrenci_no, sicil_no, sid, auth_time } = iddialar;
      oturumlar.delete(cerezOku(istek, CEREZ));
      oturumOlustur(cevap, { kullanici: { sub, name, aktif_rol, birim, ogrenci_no, sicil_no, sid, auth_time }, idToken });
      gunluk(`giriş: ${aktif_rol}@${birim}`);
      cevap.redirect(303, '/');
    } catch (hata) {
      const yetkiYok = hata?.error === 'access_denied';
      cevap.status(yetkiYok ? 403 : 400).type('html').send(`<!doctype html><html lang="tr"><body style="font-family:sans-serif;padding:40px;text-align:center"><h2>Erişim Reddedildi</h2><p>${yetkiYok ? 'Aktif rolünüz bu otomasyona erişim yetkisine sahip değil.' : 'Oturum doğrulanamadı.'}</p><a href="https://localhost:3000/portal">Tek Şifre Portalına Dön</a></body></html>`);
    }
  });

  app.post('/cikis', guvenlikBasliklari, async (istek, cevap) => {
    const oturum = oturumAl(istek);
    oturumlar.delete(cerezOku(istek, CEREZ));
    cevap.clearCookie(CEREZ, { path: '/' });
    if (!oturum?.idToken) return cevap.redirect(303, 'https://localhost:3000/giris?cikis=1');
    const url = client.buildEndSessionUrl(await oidcYapilandirmasi(), {
      id_token_hint: oturum.idToken,
      post_logout_redirect_uri: `${tarayiciAdresi}/`,
      state: randomBytes(16).toString('base64url'),
    });
    cevap.redirect(303, url.href);
  });

  app.post('/sso/cikis', express.urlencoded({ extended: false, limit: '8kb' }), async (istek, cevap) => {
    cevap.set({ 'Cache-Control': 'no-store' });
    const token = istek.body?.logout_token;
    const kayit = { zaman: new Date().toISOString(), ...cozulmusParcalar(token) };
    try {
      const { sid, sub } = await cikisTokeniDogrula(token, { issuer, clientId: kod, jwks: await jwksAl(), gorulenler: gorulenJtiler });
      kayit.gecerli = true;
      kayit.kapatilan = sidOturumlariniKapat({ sid, sub });
      cevap.status(200).end();
    } catch (hata) {
      kayit.gecerli = false;
      kayit.hata = hata instanceof CikisTokeniHatasi ? hata.message : 'doğrulama hatası';
      cevap.status(400).json({ error: 'invalid_request' });
    } finally {
      sonBildirimler.push(kayit);
      if (sonBildirimler.length > 50) sonBildirimler.shift();
    }
  });

  app.get('/_sanal/cikis-bildirimleri', (istek, cevap) => {
    const anahtar = istek.get('x-sanal-test-anahtari') ?? '';
    if (!anahtar || !anahtarEslesiyor(anahtar, rolApiAnahtari)) return cevap.status(401).json({ hata: 'yetkisiz' });
    cevap.set('Cache-Control', 'no-store').json({ bildirimler: sonBildirimler, acik_oturum: [...oturumlar.values()].filter((o) => o.kullanici).length });
  });

  app.use((hata, _istek, cevap, _devam) => {
    if (hata.type === 'entity.parse.failed') return cevap.status(400).json({ hata: 'gecersiz_json' });
    gunluk(`HATA: ${hata.message}`);
    cevap.status(500).json({ hata: 'sunucu_hatasi' });
  });

  return app;
}