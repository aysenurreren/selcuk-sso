// OpenID Connect Back-Channel Logout 1.0 — UYGULAMA tarafı: logout token doğrulaması (§2.6).
// Kriptografi standart JOSE kütüphanesiyle (jose) yapılır; openid-client logout token doğrulaması sunmaz.
//
// Kontroller: imza (JWKS, YALNIZCA ES256), typ "logout+jwt", iss, aud (bu uygulamanın client_id'si),
// iat ve exp var ve geçerli, jti var ve DAHA ÖNCE GÖRÜLMEMİŞ (tekrar saldırısı), events içinde
// back-channel logout olayı (nesne), sid ya da sub var, nonce YOK.
import { jwtVerify } from 'jose';

export const CIKIS_OLAYI = 'http://schemas.openid.net/event/backchannel-logout';
const AZAMI_OMUR_SN = 300; // exp - iat bundan uzun olamaz (logout token kısa ömürlüdür)

/** jti tekrar koruması: görülen jti'ler, token'ın süresi dolana kadar hatırlanır. */
export class GorulenJtiler {
  #kayitlar = new Map();
  /** jti ilk kez görülüyorsa kaydeder ve true döner; görülmüşse false. */
  ekle(jti, expSn) {
    const simdi = Date.now();
    for (const [k, son] of this.#kayitlar) if (son < simdi) this.#kayitlar.delete(k);
    if (this.#kayitlar.has(jti)) return false;
    this.#kayitlar.set(jti, (expSn + 60) * 1000);
    return true;
  }
}

export class CikisTokeniHatasi extends Error {}

/**
 * @param {string} token
 * @param {{ issuer: string, clientId: string, jwks: Function, gorulenler: GorulenJtiler }} p
 *        jwks: jose createRemoteJWKSet / createLocalJWKSet sonucu
 * @returns {Promise<{ sid?: string, sub?: string, jti: string }>}
 */
export async function cikisTokeniDogrula(token, { issuer, clientId, jwks, gorulenler }) {
  if (typeof token !== 'string' || token.length > 4096) throw new CikisTokeniHatasi('logout_token yok ya da çok uzun');
  let yuk;
  let baslik;
  try {
    ({ payload: yuk, protectedHeader: baslik } = await jwtVerify(token, jwks, {
      algorithms: ['ES256'],
      issuer,
      audience: clientId,
      typ: 'logout+jwt',
      requiredClaims: ['iat', 'exp', 'jti', 'events'],
      clockTolerance: 30,
    }));
  } catch (hata) {
    throw new CikisTokeniHatasi(`doğrulanamadı: ${hata.code ?? hata.message}`);
  }
  if (baslik.alg !== 'ES256') throw new CikisTokeniHatasi('algoritma');
  if (yuk.exp - yuk.iat > AZAMI_OMUR_SN) throw new CikisTokeniHatasi('ömrü çok uzun');
  if (!yuk.events || typeof yuk.events !== 'object' || typeof yuk.events[CIKIS_OLAYI] !== 'object' || yuk.events[CIKIS_OLAYI] === null) {
    throw new CikisTokeniHatasi('events alanında back-channel logout olayı yok');
  }
  if ('nonce' in yuk) throw new CikisTokeniHatasi('nonce bulunmamalı');
  if (typeof yuk.sid !== 'string' && typeof yuk.sub !== 'string') throw new CikisTokeniHatasi('sid ya da sub yok');
  if (typeof yuk.jti !== 'string' || !yuk.jti) throw new CikisTokeniHatasi('jti yok');
  if (!gorulenler.ekle(yuk.jti, yuk.exp)) throw new CikisTokeniHatasi('jti daha önce kullanılmış (tekrar)');
  return { sid: yuk.sid, sub: yuk.sub, jti: yuk.jti };
}
