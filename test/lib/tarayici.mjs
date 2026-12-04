// Testler için basit tarayıcı taklidi: çerezleri saklar, CSRF token'ını formdan okur,
// yönlendirmeleri izlemez (her adım ayrı doğrulanabilsin diye).
//
// IP taklidi: Her tarayıcı kendi IP'sini, yalnızca test ortamında açık olan ayrı bir yolla bildirir
// (X-Test-Istemci-Ip + X-Test-Anahtar; bkz. .env TEST_IP_TAKLIDI). X-Forwarded-For KULLANILMAZ:
// kimlik servisi o başlığa yalnızca GUVENILEN_PROXY'den gelirse güvenir.
//
// Görülen tüm çerez değerleri ve CSRF token'ları "gorulenGizliler" kümesine eklenir;
// gizlilik testi bunların olay kayıtlarına düşmediğini denetler.
import { rastgeleIp, envOku, demoyaDokunma } from './altyapi.mjs';

const TEST_IP_ANAHTARI = envOku().TEST_IP_TAKLIDI_ANAHTARI;

// Kimlik servisi ve uygulamalar, gerçek kullanıcıdaki gibi localhost üzerinden açılır (OIDC adresleri
// localhost'tur). Tarayıcılar localhost çerezlerini port ayırt etmeden paylaşır; buradaki tek çerez
// kavanozu da aynı davranır.
export const KIMLIK = process.env.KIMLIK_TEST_ADRESI ?? 'https://localhost:3000';
const AYNI_SITE = (adres) => { try { return new URL(adres, KIMLIK).hostname === 'localhost'; } catch { return false; } };
const metaYenileme = (html) => html.match(/<meta http-equiv="refresh" content="0;url=([^"]+)">/)?.[1]?.replaceAll('&amp;', '&') ?? null;
export const gorulenGizliler = new Set();

export function csrfAl(html) {
  return html.match(/name="_csrf" value="([^"]+)"/)?.[1] ?? null;
}

export function hataMesaji(html) {
  return html.match(/id="giris-hatasi">([^<]*)</)?.[1] ?? null;
}

export class Tarayici {
  /**
   * @param {object} [o]
   * @param {string|null} [o.ip]  taklit edilecek istemci IP'si (null: taklit yok)
   * @param {boolean} [o.testIpTaklidi]  false ise hiçbir IP başlığı gönderilmez
   */
  constructor({ ip = rastgeleIp(), testIpTaklidi = true } = {}) {
    this.ip = testIpTaklidi ? ip : null;
    this.cerezler = new Map();
    this.sonCsrf = null;
  }

  async istek(yol, { method = 'GET', form = null, basliklar = {} } = {}) {
    const headers = {
      ...(this.ip ? { 'x-test-istemci-ip': this.ip, 'x-test-anahtar': TEST_IP_ANAHTARI } : {}),
      ...basliklar,
    };
    if (this.cerezler.size) headers.cookie = [...this.cerezler].map(([k, v]) => `${k}=${v}`).join('; ');
    if (form) headers['content-type'] = 'application/x-www-form-urlencoded';

    const baslangic = performance.now();
    const cevap = await fetch(new URL(yol, KIMLIK), {
      method, headers, redirect: 'manual', body: form ? new URLSearchParams(form).toString() : undefined,
    });
    const govde = await cevap.text();
    const sure = performance.now() - baslangic;

    const setCookie = cevap.headers.getSetCookie();
    for (const satir of setCookie) {
      const [ciftler] = satir.split(';');
      const esit = ciftler.indexOf('=');
      const ad = ciftler.slice(0, esit).trim();
      const deger = ciftler.slice(esit + 1).trim();
      if (!deger || /expires=Thu, 01 Jan 1970/i.test(satir)) this.cerezler.delete(ad);
      else { this.cerezler.set(ad, deger); gorulenGizliler.add(deger); }
    }
    const csrf = csrfAl(govde);
    if (csrf) { this.sonCsrf = csrf; gorulenGizliler.add(csrf); }

    const adres = new URL(yol, KIMLIK).href; // göreli yönlendirmeler bu adrese göre çözülür
    return { durum: cevap.status, govde, konum: cevap.headers.get('location'), adres, basliklar: cevap.headers, setCookie, sure };
  }

  /**
   * localhost'taki (kimlik servisi ve uygulamalar) yönlendirmeleri GET ile izler; ara sayfadaki
   * meta yenilemeyi de izler. Göreli adresler, cevabı veren adrese göre çözülür (tarayıcı gibi).
   * Son cevabı ve izlenen MUTLAK adresleri ("yollar") döndürür. Başka sitelere gidilmez.
   */
  async takipEt(cevap, sinir = 10) {
    const yollar = [];
    for (;;) {
      let sonraki = null;
      if ([301, 302, 303, 307, 308].includes(cevap.durum)) sonraki = cevap.konum;
      else if (cevap.durum === 200) sonraki = metaYenileme(cevap.govde);
      if (sonraki) sonraki = new URL(sonraki, cevap.adres ?? KIMLIK).href;
      if (!sonraki || !AYNI_SITE(sonraki) || yollar.length >= sinir) break;
      yollar.push(sonraki);
      cevap = await this.istek(sonraki);
    }
    return { ...cevap, yollar };
  }

  /** Giriş sayfasını açar (CSRF token'ı yoksa) ve formu gönderir. */
  async girisYap({ tur, numara, sifre, basliklar }) {
    demoyaDokunma(numara, 'giriş');
    if (!this.sonCsrf) await this.istek('/giris');
    return this.istek('/giris', { method: 'POST', form: { _csrf: this.sonCsrf, tur, numara, sifre }, basliklar });
  }
}
