# Test API inceleme raporu ve uyum planı

- **Tarih:** 2026-12-03
- **İncelenen kaynaklar** (yalnızca okundu): `https://tf.selcuk.edu.tr/testapi/openapi.json`, `https://tf.selcuk.edu.tr/testapi/test-verileri`
- **Durum:** Seçenek B onaylandı (bkz. 7. bölüm). API entegrasyonu, hocanın 8. bölümdeki sorulara vereceği cevapları bekliyor; o zamana kadar entegrasyon kodu yazılmayacak.

> API uçları çağrılmadı; hata/zaman aşımı davranışı yalnızca belgelerdeki bilgidir.
> Test verilerindeki şifreler bu belgeye ve hiçbir dosyaya yazılmamıştır; gerekirse yalnızca `.env`'de tutulur.
> Test verisindeki öğrenci numaraları gerçek numara biçimindedir; kurala göre (test numaraları `99` ile başlar)
> soru 11 cevaplanana kadar bu numaralar depodaki hiçbir dosyaya yazılmaz.

## API özeti

| Uç | Ne döner |
|---|---|
| `GET /health` | Durum, sürüm, `veri_yuklenme_zamani`, kayıt sayıları, `api_anahtari_gerekli`, `veri_hatasi` |
| `GET /birimler` | Tüm birimler: `birimkod`, `birim_adi`, `fakulte`, `personel_sayisi` |
| `GET /birim/{birimkod}/personel` | Birim bilgisi + personel listesi: `sicil`, `unvan`, `ad_soyad`, `unvan_ad_soyad` |
| `GET /danisman/{sicil}/ogrenciler` | `danisman_sicil`, `danisman`, `ogrenci_sayisi`, `ogrenciler[]` (öğrenci alanlarının tamamı) |
| `GET /ogrenci/{ogrenci_no}` | Öğrenci alanları + `danisman_sicil`, `danisman` |
| `POST /hesap/dogrula` | Gövde `{eposta, sifre}` → `{eposta, dogrulandi}` |

Test verisi: 5 birim (hepsi Teknoloji Fakültesi: 033000 Dekanlık, 033001 Bilgisayar Müh., 033002 Elektrik-Elektronik Müh., 033003 Makine Müh., 033004 İnşaat Müh.), 50 personel, 50 öğrenci, 10 danışman, 50 hesap (25 personel, 25 öğrenci).

Öğrenci alanları: `ogrenci_no`, `ad_soyad`, `fakulte`, `bolum`, `sinif`, `gano`, `mezun_olabilir`, `ogrenim_durumu` (Aktif / Mezuniyet Aşamasında / Pasif / Kayıt Dondurmuş; enum değil, açıklamada), `uyruk`.

## 1. Şifre doğrulama (`POST /hesap/dogrula`)

**Numaradan e-postaya kural:**

- **Öğrenci: var.** `<ogrenci_no>@ogr.selcuk.edu.tr` — test verisindeki 25 öğrenci hesabının 25'inde tutuyor. Numaradan hesaplanır, saklanmaz.
- **Personel: yok.** Adres adın baş harfi + soyaddan oluşuyor (Türkçe harfler ASCII'ye çevrilmiş), sicille bağı yok. Belirsiz de: "Ömer Aksoy" (hesabı `oaksoy`) ile hesabı olmayan "Onur Aksoy" aynı adrese düşer. Personel kaydında e-posta alanı da yok. `kullanicilar.eposta` sütunu var ama güvenilir bir kaynağı yok → hocaya soru 1.

**Gerekenler (kimlik servisi):**

1. `kimlik/src/sifre/bilgi-api.js` adında yeni yöntem; `sifre/index.js` içindeki `YONTEMLER`'e eklenir. `.env`: `SIFRE_DOGRULAMA_YONTEMI=bilgi_api`, `BILGI_API_ADRESI`, `BILGI_API_ANAHTARI` (şimdilik boş). Zaman sınırı `config/guvenlik.json`'a (ör. 3 sn).
2. `rotalar/giris.js` > `kullaniciBul` `eposta` sütununu da seçer. Öğrenci adresi numaradan hesaplanır, personel adresi tablodan okunur.
3. **Sözleşmeye üçüncü durum:** yöntem bugün yalnızca `true` ya da `false` döner. API'ye ulaşılamazsa bu "şifre yanlış" sayılmamalı. Yöntem ayrı bir hata fırlatır; `giris.js` "Şu an giriş yapılamıyor" der, kilit sayacını artırmaz, `sifre_servisi_hatasi` olayını yazar.
4. **Güvenlik:**
   - `redirect: 'error'` kullanılır; 307/308 yönlendirmesi şifreli gövdeyi başka adrese yeniden gönderebilir.
   - TLS doğrulaması açık kalır.
   - İstek/cevap gövdesi asla günlüğe yazılmaz.
   - Cevapta yalnızca `dogrulandi === true` değerine bakılır.
5. **Süre eşitliği:** sözleşmeye göre kişi bulunamazsa da aynı sürede `false` dönülmeli. Kişi bulunamazsa var olmayan sahte bir adresle aynı çağrı yapılır, böylece süre dağılımı aynı kalır. `asgari_yanit_ms` korunur.
6. Hesap ve IP kilitleri bizim tarafta kalır; API'de hız sınırı belgelenmemiş.

## 2. Roller

API'de rol sorgulama ucu yok. Roller şu alanlardan çıkarılabilir:

| Rol | Uç | Alan / kural | Birim |
|---|---|---|---|
| `ogrenci` | `GET /ogrenci/{no}` ya da danışman listeleri | Kayıt var ve `ogrenim_durumu` ∈ {Aktif, Mezuniyet Aşamasında}. Kayıt Dondurmuş açık soru (soru 4). Pasif → rol yok. | `fakulte` + `bolum` adından eşlenir (4. bölüm) |
| `danisman` | `GET /danisman/{sicil}/ogrenciler` | `ogrenci_sayisi > 0` (yalnızca aktif öğrenciler mi sayılmalı: soru 8) | Danışmanın personel birimi |
| `akademik_personel` | `GET /birim/{kod}/personel` | `unvan` akademik listede: Prof. Dr., Doç. Dr., Dr. Öğr. Üyesi, Öğr. Gör. (Dr.), Arş. Gör. (Dr.) | Listelendiği `birimkod` |
| `idari_personel` | aynı | `unvan` idari listede: Fakülte Sekreteri, Şef, Bilgisayar İşletmeni, Memur, Teknisyen | aynı |

- Unvan sınıflandırması koda yazılmaz; ayrı bir yapılandırma dosyasından (ör. `config/unvanlar.json`) gelir. Listede olmayan unvan → rol yok sayılır, günlüğe yazılır (bugünkü `rol_yok_sayildi` ile aynı davranış).
- **Dekan ve bölüm başkanı bilgisi API'de YOK.** İdari görev alanı yok; Dekanlık birimi yalnızca idari personeli listeliyor. Bu iki rol `totp_zorunlu` olduğu için önemli → soru 2.

## 3. Arka plan eşitlemesi

Sicil → birim/unvan eşleşmesi her girişte değil, belirli aralıklarla çalışan bir eşitlemeyle tutulur.

**İstek sayısı (test verisine göre):**

| Adım | İstek |
|---|---|
| `GET /birimler` | 1 |
| `GET /birim/{kod}/personel` × 5 birim | 5 |
| `GET /danisman/{sicil}/ogrenciler`, yalnızca akademik unvanlılar (16+10+9+8) | 43 (tüm personel taranırsa 50) |
| **Toplam** | **49** (en fazla 56) |

- Danışman listeleri öğrencinin fakülte, bölüm ve durum bilgisini de içerir. Test verisindeki 50 öğrencinin hepsinin danışmanı var (8+5+5+4+5+4+5+5+5+4 = 50). Bu yüzden öğrenci başına `/ogrenci/{no}` çağrısı gerekmez.
- 6 saatte bir çalışırsa günde yaklaşık 196 istek eder.

**İşleyiş:**

- **Tek çalıştırıcı:** Redis kilidiyle aynı anda tek eşitleme. En fazla 4 paralel istek; hata olursa artan beklemeyle yeniden deneme.
- **Tutarlı geçiş:** Yeni veri önce ayrı bir tabloya yazılır, tek bir transaction'la eskisinin yerine geçer. Yarım kalan eşitleme eski veriyi bozmaz.
- **Güvenlik eşiği:** Yeni veri öncekinden %20'den fazla küçükse ya da `/health` cevabında `veri_hatasi` doluysa veri uygulanmaz, uyarı olayı yazılır.
- Listeden kaybolan kişinin rolü düşer; kullanıcı kaydı silinmez (`aktif=false`).
- **Gerçek ölçekte sorun:** danışman taraması akademisyen başına bir istek demek. Toplu/sayfalı bir öğrenci listesi ucu ya da "şu tarihten beri değişenler" ucu istenmeli (soru 3).

## 4. Birim kodları

| Bugünkü uydurma kod | API karşılığı |
|---|---|
| MUH | 033000 (Dikkat: bizde Mühendislik Fakültesi, API'de Teknoloji Fakültesi) |
| BM | 033001 |
| EEM | 033002 |
| MM | 033003 |
| INS | 033004 |
| FEN, OIDB, PDB, BIDB, KDB | Karşılığı yok (soru 6) |

**Plan:**

1. `config/birimler.json` yetkili kaynak olarak kalır, kodlar 6 haneli metin olur ("033001"). API baştaki sıfırı kendisi tamamlıyor; biz her zaman 6 hane saklarız.
2. Eşitleme `/birimler` sonucunu dosyayla karşılaştırır; fark varsa yalnızca olay yazılır, dosya otomatik değiştirilmez.
3. **Öğrencinin bölüm adından birim koduna eşleme:**
   - Fakülte ve bölüm adı normalleştirilir: NFC, Türkçe küçük harf, fazla boşluklar teke indirilir.
   - Sonra `/birimler` cevabındaki (`fakulte`, `birim_adi`) çiftiyle **birebir** eşleştirilir.
   - Yazım farkları için `config/birim-eslemeleri.json` tutulur. Bulanık eşleştirme yapılmaz.
   - Eşleşmeyen kayıt `bilinmeyen_birim` olarak yok sayılır ve günlüğe yazılır.
4. Sanal uygulama verisi, `test/beklenen-roller.json` ve testler birlikte güncellenir.

## 5. Asgari veri

**Kullanılacak alanlar:**

| Alan | Nasıl |
|---|---|
| `ogrenci_no`, `sicil` | Kimlik eşleştirmesi |
| `ad_soyad` | `name` iddiası. Ad ve soyad tek alanda geliyor (soru 9). |
| `fakulte`, `bolum` | Yalnızca birim kodunu bulmak için anlık kullanılır; saklanan şey birim kodudur. |
| `ogrenim_durumu` | Anlık; saklanan şey türetilen rol/aktiflik bilgisidir. |
| `unvan` | Rolü türetmek için; saklanan şey rol türüdür. |
| `birimkod` | Saklanır |
| `ogrenci_sayisi` | Yalnızca "danışman mı?" bilgisini türetmek için |

**Hiçbir yerde saklanmayacak alanlar** (veritabanı, Redis, oturum, olay kaydı, günlük):

- `gano`, `mezun_olabilir`, `uyruk`, `sinif`
- danışmanın öğrenci listesi, `danisman` adı
- öğrencinin e-postası (numaradan hesaplanır)
- şifre

Bunun için JSON ayrıştırılır ayrıştırılmaz yalnızca izinli alanlar seçilir; ham cevap hiçbir yere aktarılmaz. Gizlilik taramasına `gano`, `uyruk` ve `mezun_olabilir` anahtarları eklenir.

## 6. API anahtarı ve hatalar

- **API anahtarı gerekmiyor.** Güvenlik şeması tanımlı değil; `/health` cevabında `api_anahtari_gerekli: false`. Yine de `.env`'de boş bir değişken olarak hazır tutulur.
- **`/hesap/dogrula`:** şifre doğru da olsa yanlış da olsa **HTTP 200** döner, fark yalnızca `dogrulandi` alanındadır. Hesabın var olup olmadığını söylemez; pasif hesapta da `false` döner. E-posta büyük/küçük harfe duyarsız, şifre duyarlı.
- **Bulunamayan kayıt:** 404, gövde `{"detail": "..."}`.
- **Biçim hatası:** 422 (FastAPI `HTTPValidationError`). Bu cevaptaki `input` alanı gönderilen değeri geri yansıtabilir, yani şifre dönebilir. **422 cevabı hiçbir zaman günlüğe yazılmaz.**
- **Belgelenmeyenler:** 429, 5xx, zaman aşımı, hız sınırı. Hepsi "servis hatası" sayılır; zaman sınırı, `redirect: 'error'` ve cevap boyutu sınırı uygulanır.

## 7. Sanal uygulamalar ve rol sorgulama sözleşmesi

| Seçenek | Ne değişir | Artı | Eksi |
|---|---|---|---|
| A. Köprü servisi: tek servis `/sso/roller` sözleşmesini API verisiyle sağlar | Yeni konteyner, rol → uygulama eşlemesi | Kimlik servisi hiç değişmez | Rol–uygulama eşlemesi ayrı dosya ister; her uygulamanın kendi yetkisi kaybolur |
| **B. Sanal uygulamalar veriyi API'den alır (ONAYLANDI)** | `sanal-uygulamalar` içinde ortak eşitleme; her uygulama kendi kuralıyla süzer (OBS yalnızca öğrenciler, PBS yalnızca personel, …) | Onaylı mimari ("roller uygulamalardan sorgulanır") korunur; kimlik servisinin rol akışı değişmez | İdari görevler yine ayrı bir kaynaktan gelir |
| C. Kimlik servisi rolleri doğrudan API'den çıkarır | `rol-sorgu.js` yeniden yazılır | En az parça | Onaylı mimari kararı bozar |

**Karar (kullanıcı, 2026-12-03): Seçenek B.**

- Kimlik servisi yalnızca **kimlikleri** eşitler: kim var, adı ne, aktif mi.
- Roller uygulamalarda üretilir.
- Otomatik testler bugünkü sabit veriyle kalır; testler dış ağa bağımlı olmaz.
- API modu bir ayarla açılır (yalnızca demo için).

## 8. Hocaya sorulacaklar

1. Personelin e-postası sicilden nasıl bulunur? (Ömer Aksoy ile Onur Aksoy aynı adrese düşüyor.) Personel kaydına `eposta` alanı eklenebilir mi, ya da `/hesap/dogrula` sicil numarası kabul edebilir mi?
2. Dekan ve bölüm başkanı bilgisi hangi sistemden gelecek?
3. Toplu ya da sayfalı bir öğrenci listesi ucu ve "şu tarihten beri değişenler" ucu verilebilir mi?
4. Kayıt Dondurmuş ve Mezuniyet Aşamasında olan öğrenci giriş yapabilir mi, hangi rolle? (Test verisinde kaydını dondurmuş bir öğrencinin hesabı aktif.)
5. Bir sicil birden fazla birimde olabilir mi (görevlendirme)?
6. Lisansüstü öğrenciler, enstitüler, daire başkanlıkları ve diğer fakülteler kapsamda mı?
7. Arş. Gör. ve Öğr. Gör. akademik personel mi sayılıyor? Unvanların tam ve kesin listesi var mı?
8. Danışman rolü yalnızca aktif öğrencisi olanlara mı verilecek?
9. `ad_soyad` yerine ayrı `ad` ve `soyad` alanları verilebilir mi?
10. `birimkod` kalıcı bir kod mu (ör. YÖKSİS birim kodu)?
11. Test numaraları gerçek biçimde (ör. 2026… ile başlıyor). Bizim kuralımız test numaralarının `99` ile başlaması. Bu numaraların gerçek öğrencilerle çakışmadığı garanti mi? Bunları test dosyalarımıza yazabilir miyiz?
12. Hız sınırı, zaman aşımı ve SLA ne olacak? Canlı ortamda API anahtarı, mTLS ya da IP kısıtı gelecek mi?
13. API tarafında hatalı şifre kilidi var mı? Varsa birinin, başkasının hesabını bilerek kilitlemesi riski doğar.
14. 422 cevabında `input` alanı şifreyi geri yansıtıyor mu?
15. Veri ne sıklıkla güncelleniyor? Buna göre eşitleme aralığını belirleyebiliriz.
