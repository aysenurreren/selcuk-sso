// Testlerin Redis ve PostgreSQL'e (docker compose exec ile) erişmesi için yardımcılar.
// Bu yardımcılar yalnızca test durumunu hazırlamak ve doğrulamak içindir.
import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { KOK, envOku } from './rol-sorgu.mjs';

export { KOK, envOku };

export const guvenlikAyarlari = () => JSON.parse(readFileSync(join(KOK, 'config', 'guvenlik.json'), 'utf8'));
export const tohumKullanicilari = () => JSON.parse(readFileSync(join(KOK, 'tohum', 'kullanicilar.json'), 'utf8')).kullanicilar;

// ---------------------------------------------------------------- DEMO HESAPLARI KORUMASI
// Testler YALNIZCA "test_hesabi": true olan hesapları kullanır (sicil T9xxxx, öğrenci no 9901xxxxx).
// Demo hesapları (elle deneme için) testlerce hiç kullanılmaz: girişi, TOTP kaydı, kilit sayacı değişmez.
const DEMO_NUMARALARI = new Set(tohumKullanicilari().filter((k) => !k.test_hesabi).flatMap((k) => [k.sicil_no, k.ogrenci_no]).filter(Boolean));
export const demoNumarasiMi = (numara) => DEMO_NUMARALARI.has(String(numara).trim());
export function demoyaDokunma(numara, islem) {
  if (demoNumarasiMi(numara)) {
    throw new Error(`Testler demo kullanıcılarına dokunamaz (${islem}: ${numara}). Test hesabını kullanın (ör. T${numara}).`);
  }
}

// Olay tablosu ve konteyner günlükleri yalnızca büyür; Node'un varsayılan 1 MB çıktı sınırı
// (ENOBUFS) bir süre sonra aşılır ve tarama HİÇ yapılamaz. Sınır yüksek tutulur; yine de aşılırsa
// açık bir hata verilir (sessizce kısmi tarama yapılmaz).
const AZAMI_CIKTI = 512 * 1024 * 1024;

function docker(argumanlar) {
  try {
    return execFileSync('docker', ['compose', ...argumanlar], { cwd: KOK, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: AZAMI_CIKTI }).trim();
  } catch (hata) {
    if (hata.code === 'ENOBUFS') {
      throw new Error(`docker compose çıktısı ${AZAMI_CIKTI / 1024 / 1024} MB sınırını aştı; tarama YAPILAMADI (${argumanlar.slice(0, 3).join(' ')} ...)`);
    }
    throw hata;
  }
}

/** Konteyner içinde redis-cli çalıştırır; parola konteynerin kendi ortam değişkeninden alınır. */
export function redisCli(...argumanlar) {
  return docker(['exec', '-T', 'redis', 'sh', '-c', 'REDISCLI_AUTH="$REDIS_PASSWORD" exec redis-cli "$@"', 'sh', ...argumanlar]);
}

/** Konteyner içinde psql çalıştırır, satırları döndürür (sütunlar "|" ile ayrılı). */
export function psql(sql) {
  const cikti = docker(['exec', '-T', 'postgres', 'sh', '-c', 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tA -v ON_ERROR_STOP=1 -c "$1"', 'sh', sql]);
  return cikti ? cikti.split('\n') : [];
}

/** docker compose komutunu çalıştırır; hata durumunda istisna atmaz, çıkış kodunu döndürür. "girdi" standart girdiye verilir. */
export function dockerCompose(argumanlar, { girdi } = {}) {
  const s = spawnSync('docker', ['compose', ...argumanlar], { cwd: KOK, encoding: 'utf8', maxBuffer: AZAMI_CIKTI, input: girdi });
  if (s.error?.code === 'ENOBUFS') throw new Error(`docker compose çıktısı sınırı aştı (${argumanlar.slice(0, 3).join(' ')} ...)`);
  return { kod: s.status, cikti: `${s.stdout ?? ''}${s.stderr ?? ''}` };
}

export function kimlikGunlukleri() {
  return docker(['logs', '--no-color', 'kimlik']);
}

export function sanalUygulamaGunlukleri() {
  return docker(['logs', '--no-color', 'sanal-uygulamalar']);
}

const SANAL_AYAR = join(KOK, 'sanal-uygulamalar', 'ayarlar', 'uygulamalar.json');

async function sanalDurumuOku(port) {
  try {
    const c = await fetch(`https://127.0.0.1:${port}/saglik`, { signal: AbortSignal.timeout(5000) });
    return (await c.json()).durum;
  } catch {
    return 'kapali';
  }
}

/**
 * Sanal uygulamaların durumunu değiştirir ({ obs: 'yavas', ebys: 'kapali' }); listede olmayanlar 'normal' olur.
 * Sanal sunucu dosyayı yoklayarak okur; bu fonksiyon değişiklik GERÇEKTEN uygulanana kadar bekler.
 */
export async function sanalDurumlariAyarla(durumlar = {}) {
  // Dosyanın biçimi korunur; yalnızca her satırdaki "durum" değeri değiştirilir.
  let metin = readFileSync(SANAL_AYAR, 'utf8');
  const ayar = JSON.parse(metin);
  for (const u of ayar.uygulamalar) {
    u.durum = durumlar[u.kod] ?? 'normal';
    metin = metin.replace(new RegExp(`("kod":\\s*"${u.kod}",[^\\n]*?"durum":\\s*)"[a-z]+"`), `$1"${u.durum}"`);
  }
  if (JSON.stringify(JSON.parse(metin).uygulamalar.map((u) => u.durum)) !== JSON.stringify(ayar.uygulamalar.map((u) => u.durum))) {
    throw new Error('uygulamalar.json içinde durum alanları beklenen biçimde değil');
  }
  writeFileSync(SANAL_AYAR, metin);
  const bitis = Date.now() + 20_000;
  for (;;) {
    const gercek = await Promise.all(ayar.uygulamalar.map((u) => sanalDurumuOku(u.port)));
    if (ayar.uygulamalar.every((u, i) => gercek[i] === u.durum)) return;
    if (Date.now() > bitis) throw new Error(`sanal uygulama durumları uygulanamadı: ${JSON.stringify(gercek)}`);
    await new Promise((r) => setTimeout(r, 500));
  }
}

/** Sanal uygulamanın veri dosyasını geçici olarak değiştirir; geri alma fonksiyonu döndürür. */
export function sanalVeriDegistir(kod, degistir) {
  const yol = join(KOK, 'sanal-uygulamalar', 'ayarlar', 'veri', `${kod}.json`);
  const orijinal = readFileSync(yol, 'utf8');
  const veri = JSON.parse(orijinal);
  degistir(veri);
  writeFileSync(yol, `${JSON.stringify(veri, null, 2)}\n`);
  return () => writeFileSync(yol, orijinal);
}

/** Tüm TEST ikizlerinin numaraları (tohum/kullanicilar.json > "test_hesabi": true). */
export const TEST_HESABI_NUMARALARI = Object.freeze(
  tohumKullanicilari().filter((k) => k.test_hesabi).flatMap((k) => [k.sicil_no, k.ogrenci_no]).filter(Boolean),
);
const TEST_NUMARASI = new Set(TEST_HESABI_NUMARALARI);
const hesapIdleri = new Map(); // numara -> kullanıcı id (önbellek)

/**
 * Bir test dosyasının KENDİ kullandığı test hesaplarının kaba kuvvet sayaçlarını ve kilitlerini siler;
 * ayrıca IP sayaçlarını ve var olmayan numaraların sayaçlarını (bf:hesap:n:*) siler.
 * Başka dosyaların hesaplarına ve DEMO hesaplarına dokunmaz: listede test ikizi olmayan bir numara
 * (demo numarası dahil) varsa hata verir. Hesap kullanmayan dosya boş liste verir.
 * @param {string[]} numaralar  bu dosyanın giriş yaptığı / sayacını değiştirdiği test hesapları
 */
export function kilitleriTemizle(numaralar) {
  if (!Array.isArray(numaralar)) {
    throw new Error('kilitleriTemizle: bu test dosyasının kullandığı test hesaplarının numaralarını liste olarak verin');
  }
  for (const n of numaralar) {
    demoyaDokunma(n, 'kilit temizleme');
    if (!TEST_NUMARASI.has(n)) throw new Error(`kilitleriTemizle: "${n}" bir test hesabı numarası değil (tohum/kullanicilar.json > test_hesabi)`);
  }
  const eksik = numaralar.filter((n) => !hesapIdleri.has(n));
  if (eksik.length) {
    const liste = eksik.map((n) => `'${n}'`).join(',');
    for (const satir of psql(`SELECT id || '|' || coalesce(sicil_no, '') || '|' || coalesce(ogrenci_no, '') FROM kullanicilar WHERE sicil_no IN (${liste}) OR ogrenci_no IN (${liste})`)) {
      const [id, sicil, ogrenci] = satir.split('|');
      if (sicil) hesapIdleri.set(sicil, id);
      if (ogrenci) hesapIdleri.set(ogrenci, id);
    }
  }
  const bulunamayan = numaralar.filter((n) => !hesapIdleri.has(n));
  if (bulunamayan.length) throw new Error(`kilitleriTemizle: veritabanında yok: ${bulunamayan.join(', ')} (tohum yüklendi mi?)`);
  const idler = [...new Set(numaralar.map((n) => hesapIdleri.get(n)))];
  const desenler = ['bf:ip:*', 'bf:hesap:n:*', ...idler.map((id) => `bf:hesap:k:${id}:*`)];
  redisCli('EVAL',
    "local n = 0 for _, d in ipairs(ARGV) do for _, k in ipairs(redis.call('KEYS', d)) do redis.call('DEL', k) n = n + 1 end end return n",
    '0', ...desenler);
}

export function kilitTtl(tur, kimlik) {
  return Number(redisCli('TTL', `bf:${tur}:${kimlik}:kilit`));
}

export function kullaniciId(numaraTuru, numara) {
  demoyaDokunma(numara, 'kullaniciId');
  if (!['ogrenci_no', 'sicil_no'].includes(numaraTuru) || !/^[0-9A-Za-z]+$/.test(numara)) throw new Error('geçersiz argüman');
  return psql(`SELECT id FROM kullanicilar WHERE ${numaraTuru} = '${numara}'`)[0];
}

/** Belgeleme için ayrılmış IPv6 bloğundan (2001:db8::/32) her çağrıda farklı bir adres. */
export function rastgeleIp() {
  const h = randomBytes(12).toString('hex').match(/.{4}/g); // 2 sabit + 6 rastgele = 8 grup
  return `2001:db8:${h.join(':')}`;
}

/** Veritabanında olmayan, ama biçimi geçerli numaralar. */
export function olmayanSicilNo() {
  return `YOK${randomBytes(4).readUInt32BE() % 1_000_000}`;
}
export function olmayanOgrenciNo() {
  return `9980${String(randomBytes(4).readUInt32BE() % 100_000).padStart(5, '0')}`;
}
