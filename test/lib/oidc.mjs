// OIDC test yardımcıları.
// Uygulama tarafı, sanal uygulamaların KULLANDIĞI AYNI modülle (sanal-uygulamalar/src/oidc-istemci.js,
// openid-client) taklit edilir. Sahte token denemeleri için yalnızca ağ katmanı (ozelFetch) değiştirilir.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { yapilandirmaOlustur, yetkilendirmeBaslat, donusuIsle } from '../../sanal-uygulamalar/src/oidc-istemci.js';
import { Tarayici, KIMLIK } from './tarayici.mjs';
import { envOku, KOK } from './altyapi.mjs';

export { yetkilendirmeBaslat, donusuIsle };
export const ISSUER = KIMLIK;
const ENV = envOku();

export const UYGULAMALAR = Object.fromEntries(
  JSON.parse(readFileSync(join(KOK, 'tohum', 'uygulamalar.json'), 'utf8')).uygulamalar
    .map((u) => [u.kod, { kod: u.kod, ad: u.ad, port: u.port, adres: `https://localhost:${u.port}`, donus: `https://localhost:${u.port}/giris-donus` }]),
);
export const clientSecret = (kod) => ENV[`SANAL_${kod.toUpperCase()}_CLIENT_SECRET`];

export const kodAnahtari = (kod) => `oidc:kod:${createHash('sha256').update(kod).digest('base64url')}`;

/** Uygulamanın OIDC yapılandırması (discovery dahil). ozelFetch: yalnızca sahte token testleri için. */
export function uygulamaYapilandirmasi(kod, ozelFetch) {
  return yapilandirmaOlustur({ issuer: ISSUER, clientId: kod, clientSecret: clientSecret(kod), ozelFetch });
}

/**
 * Giriş yapmış ve (gerekirse) rol seçmiş bir tarayıcı döndürür. Yalnızca TOTP gerektirmeyen test hesaplarıyla.
 * @param {{tur: string, numara: string}} kisi
 * @param {string} [kart]  "rol|birim" (çok rollü kişiler için)
 */
export async function girisliTarayici(kisi, kart) {
  const t = new Tarayici();
  const giris = await t.girisYap({ ...kisi, sifre: ENV.TOHUM_TEST_SIFRESI });
  assert.equal(giris.durum, 303, 'giriş başarısız');
  const roller = await t.istek('/roller');
  if (kart) {
    assert.equal(roller.durum, 200, 'kart ekranı beklenirdi');
    const sec = await t.istek('/roller/sec', { method: 'POST', form: { _csrf: t.sonCsrf, kart } });
    assert.equal(sec.durum, 303, `${kart} seçilemedi`);
  }
  return t;
}

/** Elle yetkilendirme adresi (olumsuz testler için: parametreler istendiği gibi bozulabilir). */
export function yetkilendirmeAdresi(parametreler) {
  const url = new URL('/oidc/authorize', ISSUER);
  for (const [k, v] of Object.entries(parametreler)) {
    if (v === undefined) continue;
    for (const d of [].concat(v)) url.searchParams.append(k, d);
  }
  return url.toString();
}

/**
 * Uygulama gibi yetkilendirme başlatır ve kodu alır.
 * @returns {{ yapilandirma, bekleyen, cevap, gelenUrl: URL|null, kod: string|null }}
 */
export async function kodAl(t, uygulamaKodu, { yapilandirma } = {}) {
  const y = yapilandirma ?? await uygulamaYapilandirmasi(uygulamaKodu);
  const { url, bekleyen } = await yetkilendirmeBaslat(y, UYGULAMALAR[uygulamaKodu].donus);
  const cevap = await t.istek(url.href);
  const gelenUrl = cevap.durum === 303 && cevap.konum?.startsWith(UYGULAMALAR[uygulamaKodu].donus) ? new URL(cevap.konum) : null;
  return { yapilandirma: y, bekleyen, cevap, gelenUrl, kod: gelenUrl?.searchParams.get('code') ?? null };
}

/** Token uç noktasına elle istek (uygulamanın kimlik bilgileriyle, Basic). */
export async function tokenIstegi({ kod, dogrulayici, redirectUri, clientId, secret, yontem = 'basic', ek = {} }) {
  const govde = new URLSearchParams({ grant_type: 'authorization_code', code: kod, redirect_uri: redirectUri, ...(dogrulayici ? { code_verifier: dogrulayici } : {}), ...ek });
  const basliklar = { 'content-type': 'application/x-www-form-urlencoded' };
  if (yontem === 'basic') basliklar.authorization = `Basic ${Buffer.from(`${encodeURIComponent(clientId)}:${encodeURIComponent(secret)}`).toString('base64')}`;
  if (yontem === 'post') { govde.set('client_id', clientId); govde.set('client_secret', secret); }
  const c = await fetch(new URL('/oidc/token', ISSUER), { method: 'POST', headers: basliklar, body: govde });
  return { durum: c.status, basliklar: c.headers, govde: await c.json().catch(() => null) };
}

export async function kisiBilgisiIstegi(erisimToken) {
  const c = await fetch(new URL('/oidc/userinfo', ISSUER), { headers: { authorization: `Bearer ${erisimToken}` } });
  return { durum: c.status, govde: await c.json().catch(() => null), basliklar: c.headers };
}

/**
 * Token uç noktasının cevabındaki id_token'ı "degistir" fonksiyonuyla değiştiren fetch (sahte token testleri).
 * Diğer tüm istekler (discovery, JWKS) gerçek sunucuya gider.
 */
export function tokenDegistirenFetch(degistir) {
  return async (url, secenekler) => {
    const cevap = await fetch(url, secenekler);
    if (!String(url).endsWith('/oidc/token') || cevap.status !== 200) return cevap;
    const govde = await cevap.json();
    govde.id_token = await degistir(govde.id_token);
    return new Response(JSON.stringify(govde), { status: 200, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
  };
}

export const jwtParcala = (jwt) => {
  const [b, y] = jwt.split('.');
  return { baslik: JSON.parse(Buffer.from(b, 'base64url')), yuk: JSON.parse(Buffer.from(y, 'base64url')) };
};
