# Selçuk Üniversitesi Tek Şifre Giriş Sistemi (SSO)

> Geliştirme sürüyor. Tam demo senaryosu son adımda bu belgeye eklenecek.

## Hızlı kurulum (geliştirme)

Gerekenler: Node.js 22+, Docker Desktop.

```powershell
npm install                                    # kurulum betiğinin sertifika kütüphanesi
npm run kurulum                                # .env (rastgele parolalar/anahtarlar) + geliştirme sertifikaları
docker compose up -d --build
docker compose exec kimlik node src/tohum.js   # sahte test kullanıcıları ve uygulama kayıtları
```

Ardından geliştirme CA'sını bir kez Windows'a tanıtın (aşağıda), sonra **https://localhost:3000** adresini açın.
Test kullanıcılarının şifresi `.env` dosyasındaki `TOHUM_TEST_SIFRESI` değeridir.

Kurulum betiğinin diğer kullanımları:

| Komut | Ne yapar |
|---|---|
| `npm run kurulum -- --eksikleri-ekle` | `.env`'de olmayan yeni değişkenleri ekler; var olan değerlere dokunmaz. Sertifikalar yoksa üretir. |
| `npm run kurulum -- --sertifika-yenile` | Geliştirme CA'sını ve sertifikaları yeniden üretir (CA değişir, aşağıya bakın). |
| `npm run kurulum -- --zorla` | `.env`'yi baştan üretir; **tüm** parolalar ve anahtarlar değişir. |

## Geliştirme ortamında HTTPS

Geliştirme ortamı da HTTPS kullanır: tarayıcılar (özellikle Safari ve iPhone'daki tüm tarayıcıların kullandığı
WebKit) `Secure` çerezleri yalnızca HTTPS'te saklar. `npm run kurulum` şunları `sertifikalar/` klasörüne üretir
(klasör `.gitignore`'dadır):

| Dosya | Ne |
|---|---|
| `gelistirme-ca.crt` | Yerel geliştirme sertifika otoritesi (CA). Tarayıcıya tanıtılacak dosya budur. |
| `kimlik.crt` / `.key` | Kimlik servisinin sertifikası (`localhost`, `kimlik`, `127.0.0.1`, `::1`) |
| `sanal-uygulamalar.crt` / `.key` | Sanal uygulamaların sertifikası (`localhost`, `sanal-uygulamalar`, `127.0.0.1`, `::1`) |

Bu CA'yı Windows'a eklemek güvenlidir, çünkü:

- **CA'nın özel anahtarı diske hiç yazılmaz.** Sertifikalar üretildikten sonra bellekten atılır; bu yüzden bu CA ile yeni sertifika üretilemez.
- **CA ad kısıtlıdır (Name Constraints).** Anahtar bir şekilde ele geçse bile CA yalnızca `localhost`, `kimlik`, `sanal-uygulamalar`, `127.0.0.0/8` ve `::1` için geçerli sertifika imzalayabilir; örneğin bir banka sitesi için geçerli sertifika üretilemez.

Servisler arası HTTPS isteklerinde sertifika doğrulaması **hiçbir zaman kapatılmaz**. Konteynerler CA'yı
`NODE_EXTRA_CA_CERTS` ile tanır; bilgisayardaki test ve betikler `npm run ...` ile (arka planda `scripts/ca-ile.mjs`)
aynı şekilde çalışır. `npm test` içindeki `test/tls-dogrulama.test.mjs` bunu denetler.

### Geliştirme sertifikasını Windows'a tanıtma

Bunu bir kez yaparsınız; sonra tarayıcı her açılışta uyarı göstermez. Yönetici yetkisi gerekmez (yalnızca kendi kullanıcı hesabınıza eklenir).

**1. Parmak izini not edin.** Proje klasöründe PowerShell açın:

```powershell
(Get-PfxCertificate .\sertifikalar\gelistirme-ca.crt).Thumbprint
```

Çıkan 40 karakterlik değer (SHA-1 parmak izi) bir sonraki adımda Windows'un göstereceği değerle aynı olmalıdır.

**2. CA'yı "Güvenilen Kök Sertifika Yetkilileri" deposuna ekleyin** (Chrome ve Edge bu depoyu kullanır):

```powershell
Import-Certificate -FilePath .\sertifikalar\gelistirme-ca.crt -CertStoreLocation Cert:\CurrentUser\Root
```

Windows bir **Güvenlik Uyarısı** penceresi açar ve "Selcuk SSO Gelistirme CA (yalnizca yerel)" sertifikasının
parmak izini gösterir. 1. adımdaki değerle aynıysa **Evet**'e tıklayın.

> Grafik arayüzle yapmak isterseniz: `sertifikalar\gelistirme-ca.crt` dosyasına çift tıklayın, sonra şu sırayla ilerleyin:
> 1. **Sertifika Yükle...**
> 2. **Geçerli Kullanıcı** → İleri
> 3. **Tüm sertifikaları aşağıdaki depolama alanına yerleştir** → **Gözat...** → **Güvenilen Kök Sertifika Yetkilileri** → Tamam → İleri
> 4. **Son** → güvenlik uyarısında parmak izini kontrol edip **Evet**

**3. Firefox kullanıyorsanız:** Güncel Firefox sürümleri Windows'un güven deposunu da okur. Okuyup okumadığını şöyle kontrol edin:
1. Adres çubuğuna `about:config` yazın.
2. `security.enterprise_roots.enabled` değerinin `true` olduğunu doğrulayın.

Bu değer `true` değilse CA'yı Firefox'a ayrıca ekleyin:
1. **Ayarlar → Gizlilik ve Güvenlik → Sertifikalar → Sertifikaları Göster... → Yetkili Makamlar** sekmesi → **İçe Aktar...**
2. `gelistirme-ca.crt` dosyasını seçin.
3. **"Web sitelerini tanımlamak için bu sertifika yetkilisine güven"** kutusunu işaretleyin.

**4. Tarayıcıyı tamamen kapatıp açın** ve **https://localhost:3000** adresine gidin. Adres çubuğunda uyarı olmamalı, kilit simgesi görünmelidir.

**Kontrol / kaldırma:**

```powershell
# Ekli mi?
Get-ChildItem Cert:\CurrentUser\Root | Where-Object Subject -like '*Selcuk SSO Gelistirme CA*'
# Kaldır
Get-ChildItem Cert:\CurrentUser\Root | Where-Object Subject -like '*Selcuk SSO Gelistirme CA*' | Remove-Item
```

**Sertifikaları yenileme (1 yıl geçerlidir):**
1. `npm run kurulum -- --sertifika-yenile` komutunu çalıştırın.
2. Eski CA'yı yukarıdaki komutla kaldırın, yenisini 2. adımdaki gibi ekleyin.
3. `docker compose up -d --force-recreate` komutunu çalıştırın.

**Komut satırından erişim:** Windows'un `curl.exe` programı sertifika iptal (revocation) bilgisi arar; yerel sertifikalarda bu bilgi yoktur. Zincir doğrulaması açık kalacak şekilde şöyle kullanın:

```powershell
curl.exe --ssl-revoke-best-effort --cacert sertifikalar\gelistirme-ca.crt https://localhost:3000/saglik
```

> Not: Servisler yalnızca `127.0.0.1`'e bağlı olduğu için gerçek bir iPhone'dan erişilemez. WebKit (Safari/iPhone motoru) uyumluluğu uçtan uca testlerde Playwright ile denetlenir.

## Testler

Sistem `docker compose up -d` ile ayakta ve tohum verisi yüklü olmalıdır.

| Komut | Ne çalışır | Süre |
|---|---|---|
| `npm test` | Bilgisayardan çalışan testler: TLS doğrulaması, rol sözleşmesi, IP güveni, giriş/kilit/CSRF/oturum, rol kartları/portal, olay kayıtlarında gizlilik | yaklaşık 3 dk |
| `npm run test:e2e` | Gerçek tarayıcılar (Chromium, Firefox, WebKit) ile uçtan uca giriş, rol kartları ve portal; Playwright Docker imajında | yaklaşık 1,5 dk (ilk seferde imaj indirilir) |
| `npm run test:hepsi` | İkisi birden. Biri başarısız olsa bile diğeri de çalışır; sonunda iki sonucun durumu yazılır | |
| `npm run denetim:olaylar` | Olay kayıtları tablosunun TAMAMINDA gizli bilgi denetimi (1000'erlik parçalar; değerler raporlanmaz) | |
| `npm run rol-sorgula -- --sicil 90002` | Sanal uygulamalara elle rol sorgusu | |

Yalnızca bazı tarayıcılarla e2e: `$env:TARAYICILAR="chromium,firefox"; npm run test:e2e`

`npm test` iki aşamada çalışır: önce tüm testler, en son gizlilik taraması (bu çalıştırmanın ürettiği tüm olay kayıtlarını tarar).
Her aşamanın sonunda bir **ÖZET** tablosu basılır: her test dosyası ve dosyadaki her grup (e2e'de her tarayıcı) için geçen/başarısız sayıları.

> Testler sanal uygulamaları geçici olarak "yavaş"/"kapalı" yapar ve veri dosyalarını geçici olarak değiştirir; bitince geri alır. Bir test yarıda kesilirse `sanal-uygulamalar/ayarlar/uygulamalar.json` içindeki durumları `normal` yapın.

## Demo ve test hesapları

Elle denemeler için **demo hesaplarını** kullanın (öğrenci `990000001`, `990000002`; sicil `90001`–`90005`, `90097`, `90099`).
Otomatik testler bunlara hiç dokunmaz; yalnızca ikizleri olan **test hesaplarını** kullanır (öğrenci `9901xxxxx`, sicil `T9xxxx`, adlarında "(Test)").

## Yönetici işlemleri

### Yönetim paneli

Adres: `https://localhost:3000/yonetim` (yönetici hesabıyla, örn. sicil `90099`, giriş yaptıktan sonra sağ üstteki **Yönetim** düğmesi).

- **Kimler girebilir:** yalnızca `yonetici` bayrağı olan ve o oturumda iki adımlı doğrulamayı (TOTP) tamamlamış kişiler. Yetki her istekte veritabanından yeniden okunur.
- **Uygulamalar:** listeleme, yeni uygulama kaydı, düzenleme (adresler, ad, etkin/pasif).
  - Kod ve client_id sonradan değiştirilemez.
  - Adresler yalnızca `https://` olabilir ve standart biçimde yazılmalıdır.
  - Kayıtta üretilen client secret ve rol API anahtarı **yalnızca bir kez** gösterilir. Kaybedilirse düzenleme sayfasından yenilenir; eski değer o anda geçersiz olur.
- **Kullanıcılar:** ad ya da numarayla arama. Satırdaki **TOTP sıfırla** düğmesi önce kişinin adını ve durumunu gösterir, onaylanınca sıfırlar. Yönetici kendi kaydını panelden sıfırlayamaz.
- **Olay kaydı:** her işlem, işlemi yapan yöneticiyle birlikte olay kaydına yazılır: `yonetim_uygulama_ekleme`, `yonetim_uygulama_duzenleme` (değişen alanların önceki ve sonraki değeri), `yonetim_anahtar_yenileme`, `totp_sifirlandi`. Anahtar değerleri hiçbir zaman yazılmaz.
- **Dikkat:** `tohum.js` yeniden çalıştırılırsa 10 sanal uygulamanın kaydı tohum dosyasındaki değerlere döner.

### TOTP sıfırlama komutu

Telefonunu ve kurtarma kodlarını kaybeden kullanıcı için (panelin komut satırı karşılığı):

```powershell
npm run totp-sifirla -- --sicil 90003 --yapan 90099
```

- `--sicil` (ya da `--ogrenci`): TOTP kaydı sıfırlanacak kişi.
- `--yapan`: işlemi yapan yöneticinin sicil numarası. Olay kaydına "kim" olarak yazılır.
- Komut önce **yöneticinin kendi güncel TOTP kodunu** ister.
  - Kod hatalıysa işlem yapılmaz ve hatalı deneme yöneticinin kilit sayacına girer.
  - Aynı kod ikinci kez kullanılamaz.
  - Böylece olay kaydındaki "yapan" bilgisi gerçekten doğrulanmış olur.
- Kod doğrulanınca kişinin adını, TOTP durumunu, kalan kurtarma kodunu ve açık oturum sayısını gösterir. Devam etmek için `evet` yazılması gerekir.
- Sıfırlanınca TOTP kaydı ve kurtarma kodları silinir ve kişinin açık oturumları kapatılır. Kişi bir sonraki girişinde QR kodla yeniden kayıt olur.
- İşlem olay kayıtlarına `totp_sifirlandi` olarak yazılır: kimin kaydı sıfırlandı, kim sıfırladı, ne zaman ve hangi kanaldan.

## Sonraki adımlar (bu sürümün kapsamı dışında)

- **Şifre sıfırlama.**
- **Canlı ortam:** kurumsal sertifika ile HTTPS, Nginx (ters vekil), gerçek alan adı.
  - `GUVENILEN_PROXY` yalnızca Nginx'in adresi olmalı.
  - `TEST_IP_TAKLIDI` kapalı olmalı (canlıda açıksa servis zaten başlamaz).
  - Oturum çerezine `__Host-` öneki eklenmeli.
- **AD/LDAP:** Şifre doğrulama modülünün AD/LDAP'a bağlanması. Yalnızca şifre modülü değişir.
- **OIDC imza anahtarı rotasyonu:** JWKS'te eski ve yeni anahtar birlikte yayınlanır.
- **`VERI_SIFRELEME_ANAHTARI` rotasyonu:**
  - Yeni anahtar eklenir; JWE başlığındaki `kid` ile her alanın hangi anahtarla şifrelendiği bilinir.
  - Bir bakım betiği tüm şifreli alanları (TOTP sırları, rol API anahtarları) eski anahtarla çözüp yenisiyle yeniden şifreler.
  - Ardından eski anahtar kaldırılır.
- **KVKK saklama süresi:**
  - Süresi dolan olay kayıtları arşivlenir veya silinir.
  - İlişiği kesilen pasif kullanıcılar anonimleştirilir: ad, e-posta ve numaralar silinir, `id` kalır.
  - `olaylar` tablosunun "silinemez" kuralı bozulmaz. Bu işlemleri yalnızca ayrı bir bakım veritabanı rolü yapabilir; tetikleyici, bu rol ve saklama süresini aşmış kayıtlar dışında silmeye izin vermez.
- **Yük testi:**
  - argon2 bellek ayarının (doğrulama başına 64 MiB) yoğun giriş anlarında, örneğin ders kayıt döneminde, sunucuyu zorlayıp zorlamadığı ölçülür.
  - **Her girişte en az 600 ms bekletme ile argon2 bellek kullanımının birlikte etkisi** ölçülmelidir. Bekletme süresince bağlantılar açık kalır, argon2 ise bu süre içinde 64 MiB tutar. Yoğunlukta eşzamanlı bağlantı sayısı ve toplam bellek birlikte artar.
  - Eşzamanlı doğrulama sayısı sınırlanır ve parametreler ölçüme göre ayarlanır.
- **İzleme, alarm ve yedekleme.**
