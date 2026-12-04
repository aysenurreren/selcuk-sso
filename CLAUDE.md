# Selçuk Üniversitesi Tek Şifre Giriş Sistemi (SSO) — Proje Kuralları

Bu projede kullanıcıyla **Türkçe** konuşulur. Her adım önce planlanır, onay alınır, sonra uygulanır; her adımın sonunda nasıl test edileceği anlatılır.

## Kesin kurallar

1. **Çalışma alanı:** Yalnızca `C:\Users\pc\selcuk-sso-v2` klasörü içinde çalış. Bu klasörün dışındaki hiçbir dosya veya klasörü okuma, listeleme, arama veya değiştirme.
2. **Git yok:** Hiçbir git komutu çalıştırma.
3. **Gizli bilgiler:** Şifreler, anahtarlar ve secret'lar yalnızca `.env` dosyasında durur, koda yazılmaz. Her yeni değişken `.env.example` dosyasına da (sahte/örnek değerle) eklenir.
4. **Ağ:** Tüm portlar `127.0.0.1`'e bağlanır (Docker Compose'da `127.0.0.1:PORT:PORT` biçiminde).
5. **Kriptografi:** Kriptografi elle yazılmaz; sınanmış kütüphaneler kullanılır:
   - Şifre özeti: `argon2`
   - Token / JWKS: `jose`
   - TOTP: `otplib`
6. **Veri:** Gerçek kişi bilgisi kullanılmaz; tüm veriler sahtedir. **T.C. kimlik numarası hiçbir yerde kullanılmaz** (alan, değişken, örnek veri dahil).
7. **TLS doğrulaması asla kapatılmaz.** `NODE_TLS_REJECT_UNAUTHORIZED=0`, `rejectUnauthorized: false`, Playwright `ignoreHTTPSErrors`, `--ignore-certificate-errors`, `curl -k` gibi ayarlar hiçbir yerde kullanılmaz. Geliştirme CA'sı `NODE_EXTRA_CA_CERTS` ile (bilgisayarda: `node scripts/ca-ile.mjs` / `npm run ...`) tanıtılır. `test/tls-dogrulama.test.mjs` bunu denetler.
8. **Geçici dosyalar da proje klasörünün içinde** açılır (`%TEMP%` dahil dışarıya hiçbir şey yazılmaz).

## Onaylanmış mimari kararlar

- **Rol kartı** = (rol, birim) çifti. Aynı çift birden fazla uygulamadan gelirse tek kart gösterilir.
- **Roller** `config/roller.json`, **birimler** `config/birimler.json` (kod → Türkçe ad) dosyasından gelir. Rol sorgulama cevabında birim **kodla** gelir (`{ "rol": "ogrenci", "birim": "BM" }`). Listede olmayan rol veya birim kodu gelirse o rol yok sayılır ve günlüğe yazılır.
- **Rol kartları ekranına her dönüşte** roller uygulamalardan yeniden sorgulanır (paralel, istek başına 2 sn zaman sınırı).
- **Hiç rol gelmezse** "Şu an hiçbir uygulamada yetkiniz bulunamadı" mesajı gösterilir. Hangi uygulamaların cevap vermediği yalnızca günlüğe yazılır, kullanıcıya gösterilmez.
- **Oturumda girilen uygulamaların listesi** (ve hangi rolle girildiği) tutulur.
- **Çıkışta** back-channel logout yalnızca o oturumda gerçekten girilen uygulamalara gider.
- **Rol değiştirmede** eski rolle girilmiş uygulamalara back-channel logout gönderilir. Hiçbir uygulamada eski rolle açık oturum kalmaz.
- **Yönetim paneli:** Kullanıcı tablosunda `yonetici` bayrağı bulunur ve yöneticiler için TOTP zorunludur. Paneldeki tüm işlemler (ekleme, düzenleme, anahtar yenileme) işlemi yapan kişiyle birlikte olay kayıtlarına yazılır.
- **Ağ:** Tarayıcı adresleri `localhost`, konteynerler arası adresler Docker servis adlarıdır. Token'daki `iss` her zaman genel adrestir (`KIMLIK_ISSUER`).

- **Numara biçimleri** (öğrenci no, sicil no) koda veya veritabanı kısıtına yazılmaz; `config/kimlik-bicimleri.json` dosyasından gelir. Öğrenci numarası 9 hanedir. Test numaraları `99` ile başlar (gerçek numara kullanılmaz).
- **Geliştirme ortamı da HTTPS'tir.** `npm run kurulum` ad kısıtlı (yalnızca localhost, kimlik, sanal-uygulamalar, loopback) bir geliştirme CA'sı ve sunucu sertifikaları üretir (`sertifikalar/`, gitignore'da). CA'nın özel anahtarı diske hiç yazılmaz; yenilemede yeni CA üretilir.
- **İstemci IP'si:** `X-Forwarded-For` yalnızca `GUVENILEN_PROXY`'de yazılı ara sunuculardan gelirse dikkate alınır; liste boşsa hiç alınmaz. Testlerin IP taklidi yalnızca `TEST_IP_TAKLIDI=acik` + `X-Test-Istemci-Ip` + doğru `X-Test-Anahtar` ile yapılır; `NODE_ENV=production` iken bu ayar açıksa servis başlamaz.
- **Olay kayıtlarında girilen numara:** biçim dışıysa `[biçim dışı]`; sistemde kayıtlı değilse `GUNLUK_HMAC_ANAHTARI` ile HMAC-SHA256 özeti; kayıtlı kişiye aitse açık.
- **CSRF reddi** nedeniyle (origin/oturum/token) günlüğe ve olay kayıtlarına yazılır; token değerleri yazılmaz.
- **Rol akışı tek kod yolundan geçer:** Başarılı giriş → `GET /roller` (roller HER SEFERİNDE yeniden sorgulanır; kart listesi oturuma yazılır) → 0 kart: "yetki yok" ekranı / 1 kart: otomatik seçim ve `/portal` / çok kart: kart ekranı. `POST /roller/sec` yalnızca oturumdaki kart listesindeki bir (rol, birim) çiftini kabul eder. Portaldaki bağlantılar `/git/:kod` üzerinden geçer; yalnızca aktif rolün uygulamalarına izin verilir ve `uygulama_gecisi` olayı yazılır.
- **Rol sorgusu olayları:** `rol_sorgusu` (özet: cevap veren/vermeyen, kart sayısı), `rol_sorgu_hatasi` (uygulama başına: zaman_asimi, baglanti_hatasi, http_xxx, gecersiz_cevap), `rol_yok_sayildi` (bilinmeyen_rol, bilinmeyen_birim, gecersiz_bicim). Rol sorgusu yönlendirme izlemez (`redirect: 'error'`), cevap boyutu sınırlıdır.
- **İki adımlı doğrulama (TOTP):** Şifreden sonra, rol kartlarından önce. Gerekirse: yönetici, `totp_zorunlu` rolü olan (dekan, bölüm başkanı) ya da TOTP'yi zaten etkinleştirmiş kişi. Roller her `/roller`'da yeniden sorgulandığı için sonradan dekan olan kişi bir sonraki girişte (açık oturumu da kart ekranında) durdurulur. Kurallar: ±1 adım (30 sn) tolerans; kabul edilen son adım `totp_son_adim`'da tutulur, aynı/eski adım reddedilir (tekrar koruması); 10 kurtarma kodu, yalnızca bir kez gösterilir, `KURTARMA_KODU_ANAHTARI` ile HMAC-SHA256 özeti saklanır, tek kullanımlıktır; yeni cihaz kaydı (`/totp/yeni-cihaz`) eski sırrı ve kodları geçersiz kılar. Hatalı TOTP ve kurtarma kodları hesap/IP kilit sayacına girer. **Hesap sayacı yalnızca giriş TAMAMLANINCA sıfırlanır** (`giris-tamamla.js`); şifre adımında sıfırlansaydı TOTP sınırsız denenebilirdi.
- **OIDC sağlayıcı (kimlik/src/oidc/):** Discovery `/.well-known/openid-configuration`, JWKS `/.well-known/jwks.json`, `/oidc/authorize`, `/oidc/token`, `/oidc/userinfo`. Yalnızca Authorization Code + PKCE S256 (plain ve PKCE'siz reddedilir); state ve nonce zorunlu; dönüşte `iss` (RFC 9207). Uygulama tanınmıyorsa ya da redirect_uri kayıtlı adresle BİREBİR eşleşmiyorsa hata sayfası, yönlendirme yok. Kod: 60 sn (`config/guvenlik.json` > oidc), tek kullanım (Redis GETDEL, anahtar kodun SHA-256 özeti), uygulamaya + dönüş adresine + PKCE'ye bağlı; kullanılmış kod 15 dk hatırlanır, tekrar denenirse o koddan verilen erişim token'ları iptal edilir (`kod_tekrar_kullanimi`). Kod yalnızca AKTİF rolün uygulamaları için verilir (yoksa `access_denied`). ID token ES256; iddialar: iss, sub (kullanıcı UUID), aud, exp, iat, auth_time, nonce, sid (oturumNo), amr, jti, name, aktif_rol, birim, ve rol öğrenciyse `ogrenci_no`, değilse `sicil_no` — başka kişisel bilgi yok. Erişim token'ı opak (Redis, 5 dk). Uygulamadan gelen istek, giriş/TOTP/rol seçimi bitene kadar oturumda bekletilir ve `/oidc/authorize/devam` ile sürdürülür; form gönderiminden sonra uygulamaya dönüş, CSP `form-action 'self'` yüzünden **ara sayfa + meta yenileme** ile yapılır.
- **Sanal uygulamalar OIDC istemcisi:** `openid-client` (standart kütüphane; `sanal-uygulamalar/src/oidc-istemci.js`). **Önemli bulgu (2026-11-29):** openid-client, token uç noktasından TLS ile alınan ID token'ın İMZASINI varsayılan olarak doğrulamaz (OIDC Core §3.1.3.7 buna izin verir); imzası bozulmuş / aktif_rol'ü değiştirilmiş / başka anahtarla imzalanmış token'lar testlerde kabul edildi. `client.enableNonRepudiationChecks(config)` ile imza doğrulaması zorunlu kılındı. ENTEGRASYON.md'de diğer ekiplere aynı uyarı yazılmalı.
- **Çıkış (8. adım):** Back-channel logout (`kimlik/src/oidc/cikis-bildirimi.js`): logout token iss, aud, iat, exp (120 sn), jti, sid, sub, events; nonce yok; ES256, `typ: logout+jwt`. YALNIZCA oturumda girilen uygulamalara (`girilenUygulamalar`), paralel, uygulama başına 2 sn; sonuç her uygulama için `cikis_bildirimi` olayı (neden: cikis | end_session | rol_degisimi | yonetici_islemi). Tetikleyenler: portal `/cikis`, `/oidc/logout` (end_session), rol değişimi (eski rolle girilenler; listeden çıkarılır), `totp-sifirla` (kapatılan her oturum). end_session: `id_token_hint` kimlik servisinin imzasıyla doğrulanır (süresi dolmuşsa da kabul), `post_logout_redirect_uri` yalnızca ipucunun uygulamasının kayıtlı adresiyle birebir eşleşirse; ipucu yok/geçersiz/başka kişiye aitse oturum kapatılmaz, onay sayfası. Uygulama tarafı logout token doğrulaması `sanal-uygulamalar/src/cikis-token-dogrulama.js` (jose; openid-client bunu sunmaz). Sanal uygulamada `/_sanal/cikis-bildirimleri` yalnızca test aracıdır (imzasız başlık/yük; rol API anahtarıyla korunur). SSO oturumunun süresi dolunca bildirim GİTMEZ (Redis TTL); uygulamalara yerel oturumu ≤ 30 dk hareketsizlik ve ≤ auth_time + 8 saat tutmaları önerilir (ENTEGRASYON.md).
- **Geliştirmede "localhost" sorunu:** issuer `https://localhost:3000`; sanal uygulamalar konteynerinin içinde 127.0.0.1:3000 → kimlik:3000 yönlendirilir (`KIMLIK_YONLENDIRME`), e2e konteynerinde de 3000 ve 4001–4010 yönlendirilir. Canlı ortamda gerçek alan adı olduğu için gerekmez. Tarayıcılar localhost çerezlerini port ayırt etmeden paylaştığı için uygulama çerez adları uygulamaya özgüdür (`uyg_<kod>_oturum`).
- **Test kullanıcısı "Can Yıldız" (sicil 90097)** hiçbir uygulamada kaydı olmayan personeldir; "yetki yok" ekranını sınar.
- **Referrer-Policy `same-origin`** olmalıdır. `no-referrer` tarayıcıların form gönderiminde `Origin: null` yollamasına yol açar ve CSRF Origin kontrolü her girişi reddeder.

## Test altyapısı notları

- `test/lib/altyapi.mjs` içindeki `docker compose` çağrıları 512 MB çıktı sınırıyla çalışır. Önceden Node'un varsayılan 1 MB sınırı vardı; olay tablosu büyüyünce gizlilik taraması `ENOBUFS` ile hiç yapılamadan başarısız oluyordu (2026-11-28). Sınır aşılırsa test "tarama YAPILAMADI" diye açıkça hata verir.
- `npm run test:hepsi` (`scripts/hepsi.mjs`) host testleri başarısız olsa da e2e testlerini çalıştırır.
- **Gizlilik taraması kapsamı (kullanıcı kararı "C", 2026-11-28):** `npm test` başında olaylar tablosundaki en büyük id alınır (`scripts/test-calistir.mjs`, saat değil id); gizlilik testi yalnızca bu çalıştırmanın kayıtlarını (id > başlangıç) tarar ve **en son** çalışır (testler iki aşamada koşar; node --test dosyaları alfabetik çalıştırdığı için). Tablonun TAMAMI ayrı komutla denetlenir: `npm run denetim:olaylar` (1000'erlik parçalar; ihlal raporu değer içermez, yalnızca olay id'si, tür ve alan). Kısa TOTP kodları yalnızca serbest alanlarda (`ayrinti`, `kullanici_ajani`) ve sayı sınırıyla aranır.
- **Karakter denetimi:** `test/kod-karakterleri.test.mjs` — adlar yalnızca ASCII (acorn ile); Kiril, Yunan, görünmez karakter hiçbir yerde yok. **Dikkat:** Claude'un dosya yazma aracı içerikteki `\uXXXX` kaçışlarını gerçek karaktere çevirebiliyor; yasak karakterler kodda yalnızca sayısal kod noktalarıyla (`String.fromCodePoint(0x200B)`) yazılır.
- **Yönetici test hesabının (T90099) şifresi `TOHUM_YONETICI_SIFRESI`'dir** (tohum.js yöneticilere ayrı şifre verir), `TOHUM_TEST_SIFRESI` değil. 2026-12-03'te yeni testlerdeki 401 hatasının nedeni buydu.
- **Kilit sayaçları dosya başına (kullanıcı kararı, 2026-12-03):** `kilitleriTemizle(KILIT_HESAPLARI)`, yani her test dosyası yalnızca KENDİ kullandığı test ikizlerinin sayaçlarını (+ IP ve var olmayan numara sayaçlarını) temizler. Test ikizi olmayan numara (demo dahil) verilirse hata verir. Yeni bir test hesabı kullanan dosya listesine eklemelidir. Host ve e2e aynı ikizleri paylaşır; her grup başlarken kendi ikizlerini hazırlar (e2e: `scripts/e2e-hazirla.mjs`).
- **Eşzamanlı çalıştırma kilidi:** `scripts/test-kilidi.mjs`, proje kökündeki `.test-kilidi` dosyası. `test:hepsi` ve `npm test` kilidi alır (alt süreçler `TEST_KILIDI` ile devralır), `e2e-hazirla` denetler. Sahibi canlıysa açık hatayla durur; sahibi ölmüşse kilidi kaldırdığını yazıp devam eder.
- **Özet raporcu:** İptal edilen testler (`cancelledByParent`) ayrı sayılır, geçmiş sayılmaz. before/after kancası hatası "başarısız (kurulum)" sayılır. Son satır `TOPLAM: g geçti, b başarısız, i iptal, a atlandı`. `test:hepsi` bu satırları toplar; iptal > 0 ise başarısız çıkar.
- **Yönetici TOTP kodu gereken komut testleri** tekrar koruması yüzünden yeni zaman adımı bekleyebilir (`siradakiKod`, test/lib/totp.mjs); bu bilinçli bir bekleme.
- **E2E TOTP:** Her tarayıcı ayrı TEST hesabıyla (chromium: T90003, firefox: T90004, webkit: T90099); `scripts/e2e-hazirla.mjs` önce bunların TOTP kaydını sıfırlar.

## Bilinen kararsız (flaky) testler

- **`test/giris.test.mjs` › "yanıt süreleri ölçülebilir biçimde farklı değil"** — 2026-11-28'de bir tam test çalıştırmasında (ağır Docker derlemesi ve WebKit zaman aşımlarının hemen ardından) bir kez başarısız oldu; ardından 8 tekil çalıştırmanın 8'i geçti (fark 0,4–3,5 ms, t değerleri iki yöne dağılıyor). Başarısız çalıştırmanın ham ölçümleri kaybedildi, neden bilinmiyor. Eşik **gevşetilmedi**; test başarısız olursa ham ölçümleri hata mesajına yazar. Tekrar başarısız olursa ölçümler kullanıcıyla birlikte incelenecek.
  - Aynı gün, HTTPS geçişinden sonraki tam çalıştırmada geçti ama "kullanıcı yok" tarafında ss 58,3 ms (ortalama 627,0 / medyan 615,9 ms) çıktı: tek bir aykırı ölçüm ortalama farkını 14,4 ms'ye (sınır 20 ms) taşıdı.
  - **Karar (kullanıcı onayı):** Ölçüt artık **medyan farkı < 20 ms**. Ortalama farkı ve ham ölçümler bilgi olarak raporlanır. Ortalamalara dayalı Welch |t| < 3 kontrolü de korunuyor (sürekli küçük kaymayı yakalamak için).
  - Medyana geçtikten sonraki bir çalıştırmada ortalama farkı 44,7 ms, medyan farkı 0,0 ms, t = −1,09 çıktı (eski ölçütle başarısız olurdu). Aykırı ölçümler önceki çalıştırmalarda "kullanıcı yok", bu çalıştırmada "şifre yanlış" tarafındaydı: iki yönlü aykırılık sızıntıdan çok ölçüm gürültüsünü (Docker/Windows zamanlaması) düşündürüyor.

## Netleştirilecek varsayımlar

Sanal uygulama verileri aşağıdaki varsayımlarla hazırlandı. Uygulama ekipleriyle görüşmede doğrulanmalı; değişirse `sanal-uygulamalar/ayarlar/veri/*.json` ve `test/beklenen-roller.json` birlikte güncellenir.

1. **Lisansüstü öğrenciler OBS'de değil.** Doktora/yüksek lisans öğrencileri yalnızca Lisansüstü Eğitim Sistemi'nde tutulur; OBS yalnızca lisans öğrencilerini bilir. (Mert Kaya OBS'de yok.)
2. **Lisansüstü öğrencinin birimi enstitüdür** (`FEN`), kayıtlı olduğu anabilim dalı/bölüm değil.
3. **Akademik Danışmanlık sistemi yalnızca lisans** öğrencilerini ve danışmanlarını kapsar. Lisansüstü danışmanlık (tez danışmanı) Lisansüstü Eğitim Sistemi'ndedir; orada danışmanın birimi de `FEN` olarak döner.
4. **Personel Bilgi Sistemi yalnızca sicil numarasıyla** eşleşir; araştırma görevlisi olan doktora öğrencisi orada yalnızca personeldir.
5. **Kart sistemi kişi başına tek kart** tutar; hem öğrenci hem personel olan kişi personel kartıyla (sicil no) kayıtlıdır.
6. **Bazı uygulamalar aynı kişiyi iki ayrı kayıtla** tutabilir (Uzaktan Eğitim: öğrenci no ile bir kayıt, sicil no ile bir kayıt). Rol sorgusu ikisini birleştirir.
7. **Dekanın birimi fakültedir** (`MUH`), öğretim üyesi olarak bağlı olduğu bölüm (`MM`) değil; aynı kişi iki farklı birimle iki rol alır.
8. **İdari görev rolleri (bölüm başkanı, dekan) EBYS'de de döner**, çünkü resmi yazışmalar bu sıfatla imzalanır.
9. Kişi bir uygulamada `{"roller": []}` dönerse o uygulamada **hiç yetkisi yok** sayılır; uygulama içi alt yetkiler (ör. "salt okuma") SSO kapsamında değildir.

## Demo ve test hesapları

- **Demo hesapları** (elle deneme için): öğrenci `990000001`, `990000002`; sicil `90001`–`90005`, `90097`, `90099`.
- **Test hesapları** (yalnızca otomatik testler): her demo hesabının ikizi — öğrenci `9901xxxxx`, sicil `T9xxxx`; `tohum/kullanicilar.json`, `test/beklenen-roller.json` ve sanal uygulama verilerinde `"test_hesabi": true`.
- **Testler demo hesaplarına HİÇ dokunmaz:** `test/lib` demo numarasıyla girişi, TOTP sıfırlamayı ve `kullaniciId` sorgusunu reddeder; `kilitleriTemizle` demo hesaplarının sayaçlarını silmez; `test/demo-dokunulmazlik.test.mjs` en son çalışıp bu çalıştırmada demo kullanıcılarına ait hiç olay kaydı oluşmadığını doğrular. (`rol-kontrol` testi sanal uygulamalara yalnızca okuma amaçlı rol sorgusu yapar; kimlik servisine dokunmaz.)

## Yönetici komutları

- `npm run totp-sifirla -- --sicil <no> --yapan <yönetici sicil>` (ya da `--ogrenci <no>`): TOTP kaydını ve kurtarma kodlarını siler, kişinin açık oturumlarını kapatır (oturum dizini + Redis taraması), `totp_sifirlandi` olayını kim/kimin/kanal bilgisiyle yazar. **Önce `--yapan` yöneticinin kendi güncel TOTP kodunu ister** (`yonetim/yonetici-dogrulama.js`; hatalı kod → işlem yok, `yonetici_dogrulama` olayı, yöneticinin hesap kilit sayacı artar; tekrar koruması geçerli). Kişi bilgisi ancak kod doğrulandıktan sonra gösterilir, ardından "evet" istenir. Olayda `yapan_dogrulama: totp_kodu` (panelde `oturum_totp`). İşlem mantığı `kimlik/src/yonetim/totp-sifirlama.js`'te; panel aynı fonksiyonu kullanır. Yönetici kendi kaydını sıfırlayamaz (komut ve panel).

## Üniversite test API'si (tf.selcuk.edu.tr/testapi)

- İnceleme raporu ve uyum planı: `docs/api-inceleme.md` (2026-12-03).
- **Seçenek B onaylandı, API entegrasyonu hocanın cevaplarını bekliyor.** Kimlik servisi yalnızca kimlikleri eşitler; roller sanal uygulamalarda üretilir; otomatik testler sabit veriyle kalır; API modu bir ayarla açılır. Personel e-postası (sicil → e-posta kuralı yok) ve dekan/bölüm başkanı kaynağı netleşmeden entegrasyon kodu yazılmaz, dekan/bölüm başkanı görev yönetimi de eklenmez.
- Test verisindeki şifreler hiçbir dosyaya yazılmaz (gerekirse yalnızca `.env`). Test verisindeki gerçek biçimli öğrenci numaraları, hoca onaylayana kadar depoya yazılmaz.

## Plan: kalan adımlar

- **7. adım — OIDC:** discovery, JWKS, authorization code + PKCE, token, userinfo; sanal uygulamalarda "Hoş geldiniz, [ad]. Rolünüz: [aktif_rol]" sayfası.
- **9. adım — Yönetim paneli: UYGULANDI (2026-12-03).** `kimlik/src/rotalar/yonetim.js`, `kimlik/src/yonetim/uygulama-kaydi.js`, görünümler `yonetim-*.ejs`, test `test/yonetim.test.mjs`.
  - Erişim: aktif + `yonetici` + bu oturumda `ikinciFaktor === 'tamam'`; yetki her istekte DB'den okunur; yönetici olmayana 403 + `yonetim_yetkisiz_erisim`.
  - Uygulama: kod/client_id değişmez; adresler yalnızca https, standart biçim (`new URL(x).href === x`), kullanıcı adı/şifre ve `#` yok. client secret (argon2id) ve rol API anahtarı (JWE) yalnızca işlem cevabında BİR KEZ gösterilir. Anahtar yenilemede önce onay sayfası.
  - Olaylar: `yonetim_uygulama_ekleme` (başarısızsa yalnızca `hatali_alanlar`), `yonetim_uygulama_duzenleme` (`degisiklikler`: alan → önce/sonra; değişiklik yoksa olay yok), `yonetim_anahtar_yenileme` (`yenilenen`: client_secret | rol_api), `totp_sifirlandi` (kanal `yonetim_paneli`). Hepsinde `yapan_id` + `yapan`/`yapan_sicil`.
  - Kullanıcılar: arama (LIKE joker karakterleri kaçışlı, en fazla 50 satır); "TOTP sıfırla" → onay sayfası (ad, durum) → sıfırlama.
  - Testin oluşturduğu `test-xxxxxx` uygulamaları silinemediği için PASİF bırakılır (listede pasif olarak görünür).
  - Dekan/bölüm başkanı görev yönetimi EKLENMEDİ (kaynağı hocayla netleşecek).
- **10. adım — Belgeler ve uçtan uca test:** README demo senaryosu, ENTEGRASYON.md. ENTEGRASYON.md'de mutlaka: ID token imzasının doğrulanması (bazı kütüphaneler varsayılan olarak doğrulamaz; openid-client için `enableNonRepudiationChecks`), yalnızca ES256 kabulü, PKCE S256, state/nonce, birebir redirect_uri, rolün yalnızca token'dan alınması.

## Sonraki adımlar (bu sürümün kapsamı dışında)

- Şifre sıfırlama.
- Canlı ortam: kurumsal sertifika ile HTTPS, Nginx (ters vekil; `GUVENILEN_PROXY` = Nginx'in adresi), gerçek alan adı, `__Host-` önekli oturum çerezi.
- AD/LDAP şifre doğrulama modülü (yalnızca şifre modülü değişir).
- OIDC imza anahtarı rotasyonu (JWKS'te eski ve yeni anahtar birlikte yayınlanır).
- **`VERI_SIFRELEME_ANAHTARI` rotasyonu:** Yeni anahtar eklenir, JWE başlığındaki `kid` ile hangi anahtarla şifrelendiği bilinir. Bir bakım betiği tüm şifreli alanları (TOTP sırları, rol API anahtarları) eski anahtarla çözüp yenisiyle yeniden şifreler, sonra eski anahtar kaldırılır.
- **KVKK saklama süresi:** Süresi dolan olay kayıtları arşivlenir veya silinir. İlişiği kesilen pasif kullanıcılar anonimleştirilir (ad, e-posta, numaralar silinir; `id` kalır). Olaylar tablosunun "silinemez" kuralı bozulmaz. Bu işlemler yalnızca ayrı bir bakım veritabanı rolüyle yapılabilir; tetikleyici, bu rol ve belirlenen saklama süresinden eski kayıtlar dışında silmeye izin vermez. Uygulamanın kendi veritabanı kullanıcısının bu yetkisi olmaz.
- **Yük testi:** argon2 bellek ayarının (64 MiB / doğrulama) yoğun giriş anlarında (örneğin ders kayıt dönemi) sunucuyu zorlayıp zorlamadığı ölçülür. Eşzamanlı doğrulama sayısı sınırlanır (kuyruk) ve parametreler ölçüme göre ayarlanır. **Her girişte en az 600 ms bekletme (`asgari_yanit_ms`) ile argon2 bellek kullanımının birlikte etkisi** ölçülmeli: bekletme sırasında bağlantılar ve oturum nesneleri açık kalır, argon2 ise o 600 ms'nin içinde 64 MiB tutar; yoğunlukta eşzamanlı bağlantı sayısı ve toplam bellek birlikte artar.
- **SSO oturumu süresi dolduğunda back-channel logout:** Redis anahtarı sessizce silindiği için şu an bildirim gitmiyor. Redis keyspace bildirimleri ya da düzenli bir süpürücü ile süresi dolan oturumların girilen uygulamalarına bildirim gönderilebilir.
- İzleme ve alarm, yedekleme.

## Tasarım kuralları

- `assets/selcuk-universitesi-logo.png` olduğu gibi kullanılır; değiştirilmez, yeniden çizilmez.
- Renkler: logodaki altın sarısı ve koyu gri tonlar. Sade, ciddi, kurumsal, Türkçe arayüz.
