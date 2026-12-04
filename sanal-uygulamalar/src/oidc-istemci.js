// Sanal uygulamaların OIDC istemcisi — STANDART KÜTÜPHANE (openid-client) ile.
// Diğer ekipler kendi dillerindeki hazır OIDC kütüphaneleriyle aynı şekilde bağlanabilir;
// burada kimlik servisine özgü hiçbir doğrulama kodu yazılmamıştır.
//
// openid-client'ın yaptıkları: discovery, PKCE (S256), state ve nonce kontrolü, "iss" yanıt parametresi
// kontrolü (RFC 9207), ID token imzasının JWKS ile doğrulanması, iss/aud/exp/iat kontrolü ve
// yalnızca ES256 kabulü (id_token_signed_response_alg).
//
// Testler sahte token denemelerini bu modülün AYNI fonksiyonlarıyla sınar (ozelFetch ile yalnızca
// ağ katmanı değiştirilir).
import * as client from 'openid-client';

export const KAPSAM = 'openid profile rol';

/**
 * @param {object} p
 * @param {string} p.issuer         ör. https://localhost:3000
 * @param {string} p.clientId
 * @param {string} p.clientSecret
 * @param {Function} [p.ozelFetch]  yalnızca testler için: fetch yerine kullanılacak fonksiyon
 */
export async function yapilandirmaOlustur({ issuer, clientId, clientSecret, ozelFetch }) {
  const secenekler = ozelFetch ? { [client.customFetch]: ozelFetch } : undefined;
  const yapilandirma = await client.discovery(
    new URL(issuer),
    clientId,
    { id_token_signed_response_alg: 'ES256' }, // yalnızca ES256 kabul edilir (alg: none dahil diğerleri reddedilir)
    client.ClientSecretBasic(clientSecret),
    secenekler,
  );
  if (ozelFetch) yapilandirma[client.customFetch] = ozelFetch;
  // ÖNEMLİ: openid-client (OIDC Core §3.1.3.7'ye uygun olarak) token uç noktasından TLS ile alınan
  // ID token'ın İMZASINI varsayılan olarak DOĞRULAMAZ; iss/aud/exp/nonce/alg kontrolleri yapılır ama
  // imzası bozulmuş ya da başka anahtarla imzalanmış token kabul edilir (testlerle görüldü, 2026-11-29).
  // Bu çağrı, ID token imzasının JWKS'e karşı doğrulanmasını zorunlu kılar.
  client.enableNonRepudiationChecks(yapilandirma);
  return yapilandirma;
}

/** Yetkilendirme isteği hazırlar. "bekleyen" uygulamanın oturumunda saklanır. */
export async function yetkilendirmeBaslat(yapilandirma, redirectUri) {
  const bekleyen = {
    kodDogrulayici: client.randomPKCECodeVerifier(),
    state: client.randomState(),
    nonce: client.randomNonce(),
    redirectUri,
  };
  const url = client.buildAuthorizationUrl(yapilandirma, {
    redirect_uri: redirectUri,
    scope: KAPSAM,
    code_challenge: await client.calculatePKCECodeChallenge(bekleyen.kodDogrulayici),
    code_challenge_method: 'S256',
    state: bekleyen.state,
    nonce: bekleyen.nonce,
  });
  return { url, bekleyen };
}

/**
 * Dönüş adresine gelen isteği işler: kodu token'larla değiştirir ve ID token'ı doğrular.
 * Rol ve kimlik bilgisi YALNIZCA bu doğrulanmış ID token'dan alınır.
 * Hata durumunda istisna atar (sahte/değiştirilmiş/süresi dolmuş token, state/nonce uyuşmazlığı vb.).
 */
export async function donusuIsle(yapilandirma, gelenUrl, bekleyen) {
  const tokenler = await client.authorizationCodeGrant(yapilandirma, gelenUrl, {
    pkceCodeVerifier: bekleyen.kodDogrulayici,
    expectedState: bekleyen.state,
    expectedNonce: bekleyen.nonce,
    idTokenExpected: true,
  });
  const iddialar = tokenler.claims();
  for (const alan of ['sub', 'name', 'aktif_rol', 'birim']) {
    if (typeof iddialar[alan] !== 'string' || !iddialar[alan]) throw new Error(`ID token'da "${alan}" yok`);
  }
  return { iddialar, erisimToken: tokenler.access_token, idToken: tokenler.id_token };
}

export { client };
