// TOTP test yardımcıları: kod üretme (otplib), kayıt sayfasından sır okuma, kullanıcının TOTP
// durumunu sıfırlama ve TOTP gerektiren kullanıcılarla girişi tamamlama.
import assert from 'node:assert/strict';
import otplib from 'otplib';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { psql, KOK, demoyaDokunma } from './altyapi.mjs';

const temel = otplib.authenticator.clone({ step: 30, window: 0, digits: 6 });

/** Verilen kaydırmayla (saniye) kod üretir: 0 = şimdiki adım, 30 = bir sonraki, -30 = bir önceki. */
export const kodUret = (sir, kaydirmaSn = 0) => temel.clone({ epoch: Date.now() + kaydirmaSn * 1000 }).generate(sir);

const htmlCoz = (s) => s.replaceAll('&amp;', '&').replaceAll('&#61;', '=').replaceAll('&#34;', '"').replaceAll('&quot;', '"');
export const sirAl = (html) => html.match(/id="totp-sir">([^<]+)</)?.[1].replace(/\s+/g, '') ?? null;
export const otpauthAl = (html) => { const m = html.match(/href="(otpauth:[^"]+)" id="totp-adres"/); return m ? htmlCoz(m[1]) : null; };
export const kurtarmaKodlariAl = (html) => [...html.matchAll(/<li><code>([A-Z0-9-]+)<\/code><\/li>/g)].map((m) => m[1]);
export const totpHatasi = (html) => html.match(/id="totp-hatasi">([^<]*)</)?.[1] ?? null;

/**
 * Zamana bağlı testlerin 30 sn'lik adım sınırına denk gelmemesi için, adımın içinde
 * en az "pay" ms kalana kadar bekler (gerekirse sonraki adımın başına kadar).
 */
export async function adimSinirindanUzaklas(pay = 8000) {
  const adimIci = Date.now() % 30_000;
  if (30_000 - adimIci < pay) await new Promise((r) => setTimeout(r, 30_000 - adimIci + 1500));
  else if (adimIci < 1500) await new Promise((r) => setTimeout(r, 1500 - adimIci));
}

/** Kullanıcının TOTP kaydını ve kurtarma kodlarını siler (yalnızca test kurulumu için). */
export function totpSifirla(numaraTuru, numara) {
  if (!['ogrenci_no', 'sicil_no'].includes(numaraTuru) || !/^[0-9A-Za-z]+$/.test(numara)) throw new Error('geçersiz argüman');
  demoyaDokunma(numara, 'TOTP sıfırlama');
  psql(`DELETE FROM totp_kurtarma_kodlari WHERE kullanici_id = (SELECT id FROM kullanicilar WHERE ${numaraTuru} = '${numara}')`);
  psql(`UPDATE kullanicilar SET totp_etkin = false, totp_sirri_sifreli = NULL, totp_son_adim = NULL WHERE ${numaraTuru} = '${numara}'`);
}

export function totpEtkinMi(numaraTuru, numara) {
  return psql(`SELECT totp_etkin FROM kullanicilar WHERE ${numaraTuru} = '${numara}'`)[0] === 't';
}

/** /totp/kayit sayfasındaki kayıt akışını doğru kodla tamamlar. { sir, kurtarmaKodlari, cevap } döner. */
export async function totpKaydiTamamla(t, yol = '/totp/kayit') {
  const sayfa = await t.istek(yol);
  assert.equal(sayfa.durum, 200, `${yol} açılmadı (${sayfa.durum})`);
  const sir = sirAl(sayfa.govde);
  assert.ok(sir, 'kayıt sayfasında TOTP sırrı bulunamadı');
  await adimSinirindanUzaklas();
  const cevap = await t.istek(yol, { method: 'POST', form: { _csrf: t.sonCsrf, kod: kodUret(sir) } });
  assert.equal(cevap.durum, 200, `TOTP kaydı tamamlanamadı: ${totpHatasi(cevap.govde) ?? cevap.durum}`);
  const kurtarmaKodlari = kurtarmaKodlariAl(cevap.govde);
  assert.equal(kurtarmaKodlari.length, 10, 'kurtarma kodları gösterilmedi');
  return { sir, kurtarmaKodlari, cevap };
}

/**
 * Aynı kişi için art arda, her biri DAHA ÖNCE KULLANILMAMIŞ bir zaman adımına ait geçerli kod üretir.
 * Sunucu kabul edilen son adımı hatırlar (tekrar koruması) ve yalnızca ±1 adım kabul eder; bu yüzden
 * şimdiki ya da bir sonraki adım kullanılır, ikisi de kullanıldıysa yeni adım beklenir.
 * @param {{ sir: string, sonAdim: number }} durum  sonAdim: bu kişi için kullanılmış en büyük adım
 */
export async function siradakiKod(durum) {
  for (;;) {
    const simdi = Math.floor(Date.now() / 30_000);
    const aday = Math.max(simdi, durum.sonAdim + 1);
    if (aday <= simdi + 1) {
      durum.sonAdim = aday;
      return temel.clone({ epoch: aday * 30_000 + 1000 }).generate(durum.sir);
    }
    await new Promise((r) => setTimeout(r, (simdi + 1) * 30_000 - Date.now() + 1500));
  }
}

/**
 * Test yöneticisinin (ya da TOTP'li herhangi bir test hesabının) TOTP kaydını sıfırlayıp giriş yaparak
 * yeniden kaydeder. { tarayici, durum } döner: tarayıcının oturumu ikinci faktörü tamamlamıştır,
 * durum siradakiKod() içindir.
 */
export async function totpliOturumAc(Tarayici, kisi, numaraTuru = 'sicil_no') {
  totpSifirla(numaraTuru, kisi.numara);
  const tarayici = new Tarayici();
  const giris = await tarayici.girisYap(kisi);
  assert.equal(giris.durum, 303, `kurulum: ${kisi.numara} giriş yapamadı`);
  const roller = await tarayici.istek('/roller');
  assert.equal(roller.konum, '/totp/kayit', `kurulum: ${kisi.numara} TOTP kaydına yönlendirilmedi`);
  const { sir } = await totpKaydiTamamla(tarayici);
  return { tarayici, durum: { sir, sonAdim: Math.floor(Date.now() / 30_000) } };
}

// TOTP gerektiren kişiler: yönetici ya da totp_zorunlu bir rolü olanlar (beklenen rollere göre).
const ZORUNLU_ROLLER = new Set(JSON.parse(readFileSync(join(KOK, 'config', 'roller.json'), 'utf8')).roller.filter((r) => r.totp_zorunlu).map((r) => r.kod));
const YONETICILER = new Set(JSON.parse(readFileSync(join(KOK, 'tohum', 'kullanicilar.json'), 'utf8')).kullanicilar.filter((k) => k.yonetici).map((k) => k.sicil_no));

export function totpGerekirMi(kisi) {
  if (YONETICILER.has(kisi.sicil_no)) return true;
  return Object.values(kisi.roller ?? {}).flat().some((cift) => ZORUNLU_ROLLER.has(cift.split('@')[0]));
}

/**
 * Şifre girişinden sonra /roller'a gider; TOTP kaydı istenirse kaydı tamamlar ve /roller'ı yeniden açar.
 * Kullanıcının TOTP'si önceden sıfırlanmış olmalıdır (totpSifirla).
 */
export async function ikinciFaktorleRollereGit(t) {
  let roller = await t.istek('/roller');
  if (roller.durum === 303 && roller.konum === '/totp/kayit') {
    await totpKaydiTamamla(t);
    roller = await t.istek('/roller');
  }
  assert.ok(!(roller.durum === 303 && roller.konum?.startsWith('/totp')), `TOTP adımı tamamlanamadı (${roller.konum})`);
  return roller;
}
