// node:test için özet raporcusu: her test DOSYASI ve dosyadaki her üst düzey grup (describe)
// için geçen / başarısız / İPTAL / atlanan test sayısını, çalıştırmanın sonunda bir tablo olarak yazar.
//
// - Yalnızca gerçek testler sayılır; grup (suite) satırları sayılmaz. İSTİSNA: bir grubun before/after
//   kancası hata verirse bu, "başarısız" olarak (kurulum hatası) sayılır; aksi hâlde yalnızca iptal
//   edilen testler görünür ve asıl hata gözden kaçar.
// - İptal edilen test (ör. kurulum kancası hata verdiği için hiç çalışmayan) GEÇMİŞ SAYILMAZ; ayrı sayılır.
// - Son satır her zaman aynı biçimdedir (scripts/hepsi.mjs bunu okur):
//     TOPLAM: <g> geçti, <b> başarısız, <i> iptal, <a> atlandı
// - Node'un kendi sayımı (pass/fail/cancelled/skipped tanı satırları) da okunur; bizim sayımla
//   uyuşmazsa uyarı yazılır.
//
// Kullanım: node --test --test-reporter=spec --test-reporter-destination=stdout \
//                  --test-reporter=./test/lib/ozet-raporcu.mjs --test-reporter-destination=stdout ...
import { relative } from 'node:path';

const IPTAL = new Set(['cancelledByParent']);

/** Hatanın node:test hata türü (failureType); deserialize edilmiş hatalarda "cause" içinde olabilir. */
const hataTuru = (data) => data.details?.error?.failureType ?? data.details?.error?.cause?.failureType ?? null;

export default async function* ozetRaporcu(kaynak) {
  /** dosya -> { sayac, gruplar: Map(grupAdi -> sayac) } */
  const dosyalar = new Map();
  /** dosya -> nesting düzeyine göre açık test/grup adları */
  const yiginlar = new Map();
  /** Node'un çalıştırma sonunda yazdığı tanı satırları: pass, fail, cancelled, skipped, todo */
  const nodeSayimi = {};
  const yeniSayac = () => ({ gecti: 0, basarisiz: 0, iptal: 0, atlandi: 0 });
  const kurulumHatalari = [];

  for await (const { type, data } of kaynak) {
    if (type === 'test:diagnostic' && data?.nesting === 0) {
      const m = /^(pass|fail|cancelled|skipped|todo) (\d+)$/.exec(String(data.message ?? '').trim());
      if (m) nodeSayimi[m[1]] = (nodeSayimi[m[1]] ?? 0) + Number(m[2]);
      continue;
    }
    if (!data?.file) continue;
    const dosya = relative(process.cwd(), data.file).replaceAll('\\', '/');

    if (type === 'test:start') {
      const yigin = yiginlar.get(dosya) ?? [];
      yigin.length = data.nesting;
      yigin[data.nesting] = data.name;
      yiginlar.set(dosya, yigin);
      continue;
    }
    if (type !== 'test:pass' && type !== 'test:fail') continue;

    const suite = data.details?.type === 'suite';
    const tur = hataTuru(data);
    let alan;
    if (suite) {
      if (type !== 'test:fail' || tur !== 'hookFailed') continue; // grubun kendisi sayılmaz
      alan = 'basarisiz';
      kurulumHatalari.push(`${dosya} › ${data.name}`);
    } else if (data.skip || data.todo) alan = 'atlandi';
    else if (type === 'test:pass') alan = 'gecti';
    else alan = IPTAL.has(tur) ? 'iptal' : 'basarisiz';

    if (!dosyalar.has(dosya)) dosyalar.set(dosya, { sayac: yeniSayac(), gruplar: new Map() });
    const kayit = dosyalar.get(dosya);
    const grupAdi = data.nesting > 0 ? (yiginlar.get(dosya)?.[0] ?? '?') : suite ? data.name : '(grupsuz)';
    if (!kayit.gruplar.has(grupAdi)) kayit.gruplar.set(grupAdi, yeniSayac());
    kayit.sayac[alan]++;
    kayit.gruplar.get(grupAdi)[alan]++;
  }

  const satir = (s) => `${s.gecti} geçti, ${s.basarisiz} başarısız${s.iptal ? `, ${s.iptal} İPTAL` : ''}${s.atlandi ? `, ${s.atlandi} atlandı` : ''}`;
  const isaret = (s) => (s.basarisiz || s.iptal ? '✖' : '✔');
  const toplam = yeniSayac();
  let cikti = '\n════════ ÖZET ════════\n';
  for (const [dosya, { sayac, gruplar }] of dosyalar) {
    cikti += `${isaret(sayac)} ${dosya}: ${satir(sayac)}\n`;
    for (const [ad, s] of gruplar) cikti += `    ${isaret(s)} ${ad}: ${satir(s)}\n`;
    for (const k of Object.keys(toplam)) toplam[k] += sayac[k];
  }
  if (kurulumHatalari.length) cikti += `Kurulum (before/after) hatası: ${kurulumHatalari.join('; ')}\n`;
  if (toplam.iptal) cikti += `UYARI: ${toplam.iptal} test İPTAL edildi (hiç çalışmadı); bunlar geçmiş sayılmaz.\n`;

  // Node'un kendi sayımıyla karşılaştırma (kurulum hataları Node'da test sayılmaz).
  if (Object.keys(nodeSayimi).length) {
    const node = { gecti: nodeSayimi.pass ?? 0, basarisiz: nodeSayimi.fail ?? 0, iptal: nodeSayimi.cancelled ?? 0, atlandi: (nodeSayimi.skipped ?? 0) + (nodeSayimi.todo ?? 0) };
    const bizim = { ...toplam, basarisiz: toplam.basarisiz - kurulumHatalari.length };
    const fark = Object.keys(node).filter((k) => node[k] !== bizim[k]);
    if (fark.length) cikti += `UYARI: Node'un sayımı farklı (${fark.map((k) => `${k}: node ${node[k]}, özet ${bizim[k]}`).join('; ')}).\n`;
  }
  cikti += `TOPLAM: ${toplam.gecti} geçti, ${toplam.basarisiz} başarısız, ${toplam.iptal} iptal, ${toplam.atlandi} atlandı\n══════════════════════\n`;
  yield cikti;
}
