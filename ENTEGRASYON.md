# Selçuk Üniversitesi Tek Şifre (SSO) — Uygulama Entegrasyon Rehberi

> Bu belge uygulamasını Tek Şifre sistemine bağlayacak ekipler içindir. Tam sürüm (rol sorgulama sözleşmesi,
> uygulama kaydı, adım adım örnekler) sonraki aşamada eklenecek. Aşağıdaki bölümler **şimdiden geçerlidir**.

## 1. Önce okuyun: iki zorunlu güvenlik kuralı

### Kural 1 — HTTPS sertifika doğrulamasını ASLA kapatmayın

Kimlik servisiyle yapılan tüm sunucudan sunucuya istekler (discovery, JWKS, token, userinfo) ve kimlik servisinin size
gönderdiği çıkış bildirimleri HTTPS üzerindedir. **Token'ların güvenliği bu bağlantının doğrulanmasına dayanır.**
Sertifika hatası alırsanız doğrulamayı kapatmayın; sertifika otoritesini (CA) güvenilenlere ekleyin.

| Ortam | ASLA kullanmayın | Bunun yerine |
|---|---|---|
| Node.js | `NODE_TLS_REJECT_UNAUTHORIZED=0`, `rejectUnauthorized: false` | Geliştirme CA'sı için `NODE_EXTRA_CA_CERTS=/yol/gelistirme-ca.crt` |
| Python (requests, httpx) | `verify=False` | `verify="/yol/gelistirme-ca.crt"` ya da `REQUESTS_CA_BUNDLE` / `SSL_CERT_FILE` |
| Java | Her sertifikaya güvenen `TrustManager`, `NoopHostnameVerifier` | CA'yı `keytool -importcert` ile bir truststore'a ekleyip `-Djavax.net.ssl.trustStore=...` |
| .NET | `HttpClientHandler.DangerousAcceptAnyServerCertificateValidator`, `ServerCertificateCustomValidationCallback = (...) => true` | CA'yı işletim sisteminin/konteynerin güven deposuna ekleyin |
| curl | `-k` / `--insecure` | `--cacert /yol/gelistirme-ca.crt` |

Canlı ortamda kurumsal sertifika kullanılır; ek ayar gerekmez.

### Kural 2 — Kütüphaneniz ID token imzasını varsayılan olarak doğrulamıyorsa doğrulamayı AÇIN

Bazı OIDC kütüphaneleri, ID token'ı token uç noktasından TLS ile doğrudan aldıklarında **imzayı doğrulamaz**
(OpenID Connect Core §3.1.3.7 buna izin verir; `iss`, `aud`, `exp`, `nonce` kontrol edilir ama imza edilmez).
Kendi sistemimizin testlerinde Node.js `openid-client` kütüphanesinin bu şekilde davrandığını gördük: **imzası bozulmuş,
`aktif_rol` alanı değiştirilmiş ya da başka bir anahtarla imzalanmış token'lar kabul edildi.** Bu sistemde rol bilgisi
token'dan geldiği için imza doğrulaması zorunludur.

Ayrıca **yalnızca `ES256`** algoritmasını kabul edin (`alg: none`, `HS256` ve diğerleri reddedilmeli).

| Dil / kütüphane | İmza doğrulaması | ES256'yı zorunlu kılmak |
|---|---|---|
| Node.js — `openid-client` (v6) | **Varsayılan olarak KAPALI.** Açın: `client.enableNonRepudiationChecks(config)` | `discovery(..., { id_token_signed_response_alg: 'ES256' }, ...)` |
| Node.js — `jose` (elle doğrulama) | `jwtVerify(token, createRemoteJWKSet(jwksUri), ...)` imzayı doğrular; `decodeJwt` doğrulamaz | `{ algorithms: ['ES256'] }` |
| Python — Authlib (Flask/Django istemcisi) | `authorize_access_token()` ID token'ı discovery'deki `jwks_uri` anahtarlarıyla doğrular; `server_metadata_url` ile discovery kullanın | Sunucu yalnızca ES256 ilan eder; elle `jwt.decode` yazıyorsanız algoritmayı sabitleyin |
| Python — `mozilla-django-oidc` | `OIDC_OP_JWKS_ENDPOINT` tanımlı olmalı (yoksa imza doğrulanamaz); `OIDC_VERIFY_SSL = True` | `OIDC_RP_SIGN_ALGO = "ES256"` |
| Python — PyJWT (elle doğrulama) | `jwt.decode(token, key, algorithms=["ES256"], audience=..., issuer=...)`; **asla** `options={"verify_signature": False}` | `algorithms=["ES256"]` |
| Java — Spring Security OAuth2 Client | İmza varsayılan olarak doğrulanır, **ama varsayılan algoritma RS256'dır**: ES256 ayarlanmazsa giriş başarısız olur. Doğrulamayı atlamak için `JwtDecoder`'ı değiştirmeyin | `OidcIdTokenDecoderFactory` bean'inde `setJwsAlgorithmResolver(r -> SignatureAlgorithm.ES256)` |
| Java — Nimbus OAuth 2.0 SDK | `IDTokenValidator` imzayı JWKS ile doğrular | `new IDTokenValidator(issuer, clientID, JWSAlgorithm.ES256, jwkSetURL)` |
| .NET — ASP.NET Core `AddOpenIdConnect` | İmza varsayılan olarak doğrulanır. **Asla** `TokenValidationParameters.RequireSignedTokens = false`, imzayı atlayan `SignatureValidator`, `ValidateIssuer/ValidateAudience/ValidateLifetime = false` kullanmayın; `RequireHttpsMetadata = true` kalsın | `TokenValidationParameters.ValidAlgorithms = new[] { "ES256" }` |

> **Uyarı:** Ayar adları kütüphane sürümüne göre değişebilir. Bu tablo bilgilendirme amaçlıdır; bu sistemin
> geliştirme ortamında yalnızca Node.js `openid-client` ile sınanmıştır. Kendi sürümünüzün belgelerini doğrulayın ve
> davranışı mutlaka **sahte token denemeleriyle** sınayın: imzası bozulmuş token, `aktif_rol`'ü değiştirilmiş token,
> başka uygulama için üretilmiş (`aud` farklı) token, süresi dolmuş token ve `alg: none` token **reddedilmelidir**.

Diğer zorunlu ayarlar (ayrıntıları tam sürümde): PKCE `S256`, `state` ve `nonce` kontrolü, kayıtlı dönüş adresiyle birebir
eşleşme, rol bilgisinin **yalnızca doğrulanmış ID token'dan** alınması (URL'den, formdan ya da çerezden asla).

## 2. Oturum süreleri

**Kimlik servisi (SSO) oturumu:** 30 dakika hareketsizlik ya da girişten itibaren en fazla 8 saat.

SSO oturumunun süresi dolduğunda ne olur:

- Kimlik servisindeki oturum sessizce silinir. Kullanıcı portalı ya da herhangi bir uygulamanın "Tek Şifre ile giriş"
  bağlantısını açtığında **yeniden şifre** (ve gerekiyorsa TOTP kodu) sorulur.
- Süre dolması bir kullanıcı eylemi olmadığı için uygulamalara **çıkış bildirimi (back-channel logout) gönderilmez**.
  Uygulamadaki yerel oturum, uygulamanın kendi süresi dolana kadar açık kalabilir.
- ID token'ın 5 dakikalık ömrü oturum süresi **değildir**; yalnızca girişin kanıtıdır.

**Öneri — yerel oturumunuz SSO oturumundan UZUN olmasın:**

- Hareketsizlik süresi **en fazla 30 dakika** olsun.
- Mutlak süre, ID token'daki `auth_time` (girişin yapıldığı an, Unix saniyesi) değerinden itibaren **en fazla 8 saat**
  olsun. Örnek: `simdi - auth_time > 8 * 3600` ise yerel oturumu kapatıp kullanıcıyı yeniden Tek Şifre'ye gönderin.
- Yerel oturumu, kullanıcıyı yeniden yetkilendirmeden (yeni bir yetkilendirme akışı olmadan) uzatmayın.
- Back-channel çıkış bildirimi geldiğinde (aşağıda) ilgili `sid`'e ait tüm yerel oturumları hemen kapatın.

Sanal (örnek) uygulamalar bu kurala uyar: 30 dk hareketsizlik, `auth_time` + 8 saat.

## 3. Çıkış

### Uygulamadaki "Çıkış" düğmesi (RP-Initiated Logout)

1. Yerel oturumunuzu kapatın.
2. Kullanıcıyı discovery'deki `end_session_endpoint` adresine yönlendirin:
   `id_token_hint` (girişte aldığınız ID token), `post_logout_redirect_uri` (uygulamanız için **kayıtlı** çıkış dönüş
   adresi, birebir) ve isteğe bağlı `state`.
3. Kimlik servisi SSO oturumunu kapatır, kullanıcının o oturumda girdiği **diğer** uygulamalara çıkış bildirimi gönderir ve
   kullanıcıyı `post_logout_redirect_uri`'ye döndürür. Adres kayıtlı değilse **yönlendirme yapılmaz**.

`id_token_hint` yoksa ya da geçersizse kimlik servisi oturumu kapatmaz; kullanıcıya bir onay sayfası gösterir.

### Back-channel logout (kimlik servisi → uygulamanız)

Kimlik servisi, kayıtlı `backchannel_logout_uri` adresinize `application/x-www-form-urlencoded` gövdesinde
`logout_token=<JWT>` POST eder (OpenID Connect Back-Channel Logout 1.0). Uygulamanız:

- Token'ı **imza (JWKS, yalnızca ES256)**, `iss`, `aud` (sizin client_id'niz), `iat`, `exp` ve başlıkta `typ: logout+jwt` ile doğrulamalı.
- `events` içinde `"http://schemas.openid.net/event/backchannel-logout": {}` olmalı; `sid` ya da `sub` bulunmalı.
- `nonce` İÇEREN token'ı reddetmeli (ID token'ın logout token yerine kullanılmasına karşı).
- Aynı `jti`'yi ikinci kez kabul etmemeli (tekrar saldırısı).
- Geçerliyse `sid`'e (yoksa `sub`'a) ait tüm yerel oturumları kapatıp **200** dönmeli; geçersizse **400** dönmeli.
- Cevabı 2 saniye içinde vermeli; kimlik servisi daha uzun beklemez (çıkış yine tamamlanır, durum kayda geçer).

Bildirim şu durumlarda gelir: kullanıcı portaldan ya da başka bir uygulamadan çıkış yaptığında, **rolünü değiştirdiğinde**
(eski rolle girdiği uygulamalara) ve Bilgi İşlem kullanıcının oturumlarını kapattığında (ör. TOTP sıfırlama).
