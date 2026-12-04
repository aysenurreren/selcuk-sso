// OIDC imza anahtarı (ES256 / P-256). Kriptografi jose kütüphanesiyle yapılır.
// Özel anahtar .env'den (OIDC_IMZA_ANAHTARI_B64) gelir; açık anahtar JWKS olarak yayınlanır.
// İleride anahtar rotasyonunda JWKS'e eski ve yeni anahtar birlikte konur (kid ile ayrılır).
import { createPublicKey } from 'node:crypto';
import { importPKCS8, exportJWK, SignJWT, compactVerify } from 'jose';
import { yapilandirma } from '../yapilandirma.js';

export const ALGORITMA = 'ES256';

const ozelAnahtar = await importPKCS8(yapilandirma.imzaAnahtariPem, ALGORITMA);
const acikAnahtar = createPublicKey(yapilandirma.imzaAnahtariPem);
const acikJwk = {
  ...(await exportJWK(createPublicKey(yapilandirma.imzaAnahtariPem))),
  kid: yapilandirma.imzaAnahtariKid,
  alg: ALGORITMA,
  use: 'sig',
};
if (acikJwk.d) throw new Error('JWKS özel anahtar bileşeni içeremez');

/** /.well-known/jwks.json içeriği (yalnızca AÇIK anahtar). */
export const jwks = Object.freeze({ keys: [Object.freeze(acikJwk)] });

/** Verilen iddiaları ES256 ile imzalar. exp/iat çağıran tarafından verilir. typ: ID token "JWT", logout token "logout+jwt". */
export function imzala(iddialar, { typ = 'JWT' } = {}) {
  return new SignJWT(iddialar)
    .setProtectedHeader({ alg: ALGORITMA, kid: yapilandirma.imzaAnahtariKid, typ })
    .sign(ozelAnahtar);
}

/** Bu sunucunun imzaladığı bir JWT'nin YALNIZCA imzasını ve algoritmasını doğrular; yükü döndürür (süre kontrolü çağırana kalır). */
export async function imzaDogrula(jwt) {
  const { payload } = await compactVerify(jwt, acikAnahtar, { algorithms: [ALGORITMA] });
  return JSON.parse(new TextDecoder().decode(payload));
}
