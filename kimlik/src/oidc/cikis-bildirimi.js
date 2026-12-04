// OpenID Connect Back-Channel Logout 1.0 — kimlik servisi tarafı (gönderen).
//
// Kullanıcının BU OTURUMDA girdiği uygulamalara (oturum.veri.girilenUygulamalar) logout token gönderir.
//  - Logout token: iss, aud (uygulamanın client_id'si), iat, exp (kısa ömürlü), jti, sid, sub ve
//    "events": { "http://schemas.openid.net/event/backchannel-logout": {} }. nonce YOKTUR.
//    ES256 ile imzalanır, başlıkta typ: "logout+jwt".
//  - Bildirimler PARALEL gönderilir, uygulama başına zaman sınırı vardır (config: 2 sn).
//    Bir uygulama cevap vermese de çıkış tamamlanır; her uygulamanın sonucu olay kaydına yazılır.
//  - Token'ın kendisi hiçbir zaman olay kaydına ya da günlüğe yazılmaz.
//
// Tetikleyenler: portaldan çıkış, uygulamanın "Çıkış" düğmesi (end_session), rol değiştirme,
// yönetici işlemleri (ör. TOTP sıfırlama ile kapatılan oturumlar).
import { randomUUID } from 'node:crypto';
import { havuz } from '../veritabani.js';
import { yapilandirma } from '../yapilandirma.js';
import { olayYaz } from '../olay.js';
import { imzala } from './anahtarlar.js';

export const CIKIS_OLAYI = 'http://schemas.openid.net/event/backchannel-logout';

/** Logout token üretir (testler ve gönderim için ortak). */
export async function cikisTokeniUret({ clientId, kullaniciId, oturumNo }) {
  const simdi = Math.floor(Date.now() / 1000);
  return imzala({
    iss: yapilandirma.issuer,
    aud: clientId,
    iat: simdi,
    exp: simdi + yapilandirma.guvenlik.cikisTokenOmruSn,
    jti: randomUUID(),
    sub: kullaniciId,
    sid: oturumNo,
    events: { [CIKIS_OLAYI]: {} },
  }, { typ: 'logout+jwt' });
}

async function gonder(uygulama, token) {
  const baslangic = performance.now();
  const sure = () => Math.round(performance.now() - baslangic);
  try {
    const cevap = await fetch(uygulama.backchannel_logout_uri, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', 'cache-control': 'no-store' },
      body: new URLSearchParams({ logout_token: token }),
      redirect: 'error',
      signal: AbortSignal.timeout(yapilandirma.guvenlik.cikisBildirimiZamanSiniriMs),
    });
    await cevap.body?.cancel();
    const basarili = cevap.status === 200 || cevap.status === 204;
    return { basarili, durum: `http_${cevap.status}`, sure_ms: sure() };
  } catch (hata) {
    const durum = hata.name === 'TimeoutError' || hata.name === 'AbortError' ? 'zaman_asimi' : 'baglanti_hatasi';
    return { basarili: false, durum, kod: hata.cause?.code ?? null, sure_ms: sure() };
  }
}

/**
 * @param {object} p
 * @param {string} p.kullaniciId
 * @param {string} p.oturumNo       sid
 * @param {Array<{uygulamaId: string}>} p.girilenler  bildirim gidecek girişler (aynı uygulama bir kez)
 * @param {'cikis'|'end_session'|'rol_degisimi'|'yonetici_islemi'} p.neden
 * @param {import('express').Request} [p.istek]
 * @returns {Promise<{ gonderilen: number, basarili: number, sonuclar: object[] }>}
 */
export async function cikisBildir({ kullaniciId, oturumNo, girilenler, neden, istek = null }) {
  const idler = [...new Set((girilenler ?? []).map((g) => g.uygulamaId))];
  if (idler.length === 0) return { gonderilen: 0, basarili: 0, sonuclar: [] };
  const { rows: uygulamalar } = await havuz.query(
    'SELECT id, kod, client_id, backchannel_logout_uri FROM uygulamalar WHERE id = ANY($1::uuid[]) AND aktif AND backchannel_logout_uri IS NOT NULL',
    [idler],
  );

  const sonuclar = await Promise.all(uygulamalar.map(async (u) => {
    const token = await cikisTokeniUret({ clientId: u.client_id, kullaniciId, oturumNo });
    return { uygulama: u, ...(await gonder(u, token)) };
  }));

  for (const s of sonuclar) {
    if (!s.basarili) console.warn(`[cikis-bildirimi] ${s.uygulama.kod}: ${s.durum}${s.kod ? ` (${s.kod})` : ''}, ${s.sure_ms} ms`);
    await olayYaz({
      tur: 'cikis_bildirimi', sonuc: s.basarili ? 'basarili' : 'uyari',
      kullaniciId, oturumNo, uygulamaId: s.uygulama.id, istek,
      ayrinti: { uygulama: s.uygulama.kod, neden, durum: s.durum, sure_ms: s.sure_ms },
    });
  }
  return {
    gonderilen: sonuclar.length,
    basarili: sonuclar.filter((s) => s.basarili).length,
    sonuclar: sonuclar.map((s) => ({ uygulama: s.uygulama.kod, durum: s.durum, sure_ms: s.sure_ms })),
  };
}
