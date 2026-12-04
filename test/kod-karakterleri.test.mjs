// Kaynak kodda karakter denetimi (kimlik/, sanal-uygulamalar/, scripts/, test/ altındaki .js ve .mjs).
//
// 1) Değişken, fonksiyon, sınıf ve özellik ADLARI yalnızca ASCII olur
//    (adlar sınanmış bir JS ayrıştırıcısıyla — acorn — bulunur; metin ve yorumlar ad sayılmaz).
// 2) Kiril, Yunan ve görünmez karakterler (sıfır genişlikli boşluk, yön işaretleri, BOM vb.)
//    dosyanın HİÇBİR yerinde olmaz — metinler ve yorumlar dahil.
// Türkçe karakterler metin içinde ve yorumlarda serbesttir.
//
// Not: Yasak karakterler bu dosyada yalnızca SAYISAL kod noktalarıyla tanımlanır (kaçış dizisi bile
// kullanılmaz); böylece dosyanın kendisi denetimden geçer ve araçlar kaçışları gerçek karaktere çeviremez.
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, extname } from 'node:path';
import * as acorn from 'acorn';
import { KOK } from './lib/altyapi.mjs';

const DIZINLER = ['kimlik', 'sanal-uygulamalar', 'scripts', 'test'];
const ATLANAN = new Set(['node_modules']);

const YASAK_ARALIKLAR = [
  { ad: 'Kiril', araliklar: [[0x0400, 0x052F], [0x1C80, 0x1C8F], [0x2DE0, 0x2DFF], [0xA640, 0xA69F]] },
  { ad: 'Yunan', araliklar: [[0x0370, 0x03FF], [0x1F00, 0x1FFF]] },
  {
    ad: 'görünmez/biçim karakteri',
    // yumuşak tire, Moğolca ünlü ayırıcı, sıfır genişlikli boşluk/birleştirici ve yön işaretleri,
    // satır/paragraf ayırıcı ve gömülü yön işaretleri, görünmez işlemler ve yön yalıtıcıları,
    // değişken seçiciler, BOM, etiket karakterleri
    araliklar: [[0x00AD, 0x00AD], [0x180E, 0x180E], [0x200B, 0x200F], [0x2028, 0x202E], [0x2060, 0x2069],
      [0xFE00, 0xFE0F], [0xFEFF, 0xFEFF], [0xE0000, 0xE007F]],
  },
];

const kod = (...noktalar) => String.fromCodePoint(...noktalar);
const asciiMi = (metin) => [...metin].every((c) => c.codePointAt(0) <= 0x7F);

function dosyalar(dizin, sonuc = []) {
  for (const ad of readdirSync(dizin)) {
    if (ATLANAN.has(ad)) continue;
    const yol = join(dizin, ad);
    if (statSync(yol).isDirectory()) dosyalar(yol, sonuc);
    else if (['.js', '.mjs'].includes(extname(ad))) sonuc.push(yol);
  }
  return sonuc;
}

/** Metindeki yasak karakterleri "satır:sütun tür (U+XXXX)" olarak listeler. */
export function yasakKarakterler(metin) {
  const bulunan = [];
  let satir = 1;
  let sutun = 1;
  for (const karakter of metin) {
    const nokta = karakter.codePointAt(0);
    for (const { ad, araliklar } of YASAK_ARALIKLAR) {
      if (araliklar.some(([a, b]) => nokta >= a && nokta <= b)) {
        bulunan.push(`${satir}:${sutun} ${ad} (U+${nokta.toString(16).toUpperCase().padStart(4, '0')})`);
      }
    }
    if (karakter === '\n') { satir++; sutun = 1; } else { sutun++; }
  }
  return bulunan;
}

/** ASCII olmayan ad (identifier) içeren token'ları listeler. */
export function asciiOlmayanAdlar(metin) {
  const bulunan = [];
  const secenekler = { ecmaVersion: 'latest', sourceType: 'module', allowHashBang: true, locations: true, allowAwaitOutsideFunction: true };
  for (const token of acorn.tokenizer(metin, secenekler)) {
    const adMi = token.type.label === 'name' || token.type.label === 'privateId' || token.type.keyword !== undefined;
    if (adMi && !asciiMi(String(token.value))) {
      bulunan.push(`${token.loc.start.line}:${token.loc.start.column + 1} "${token.value}"`);
    }
  }
  return bulunan;
}

const TUM_DOSYALAR = DIZINLER.flatMap((d) => dosyalar(join(KOK, d)));

describe('Kaynak kod karakterleri', () => {
  test('denetim gerçekten çalışıyor (örneklerde yakalıyor, Türkçeye metin/yorumda izin veriyor)', () => {
    const kirilE = kod(0x0435);
    const sifreTurkce = `${kod(0x015F)}ifre`;
    const cikis = `${kod(0x00C7)}${kod(0x0131)}k${kod(0x0131)}${kod(0x015F)}`;
    assert.equal(asciiOlmayanAdlar(`const og${kirilE} = 1;`).length, 1, 'Kiril harfli ad yakalanmadı');
    assert.equal(asciiOlmayanAdlar(`let ${sifreTurkce} = 2;`).length, 1, 'Türkçe harfli ad yakalanmadı');
    assert.deepEqual(asciiOlmayanAdlar(`// ${sifreTurkce} yorumda\nconst m = "${cikis}";`), [], 'yorum/metin ad sayıldı');
    assert.equal(yasakKarakterler(`const a = "x${kod(0x200B)}y";`).length, 1, 'sıfır genişlikli boşluk yakalanmadı');
    assert.equal(yasakKarakterler(`// ${kod(0x0391)}lfa`).length, 1, 'Yunan harfi yakalanmadı');
    assert.equal(yasakKarakterler(`${kod(0xFEFF)}const a = 1;`).length, 1, 'BOM yakalanmadı');
    assert.deepEqual(yasakKarakterler(`// ${cikis} ${kod(0x011F, 0x00FC, 0x00F6, 0x0130)}`), [], 'Türkçe karakterler reddedildi');
  });

  test(`${DIZINLER.join(', ')} altındaki .js/.mjs dosyaları bulundu`, (t) => {
    t.diagnostic(`${TUM_DOSYALAR.length} dosya`);
    assert.ok(TUM_DOSYALAR.length > 20);
  });

  test('değişken/fonksiyon/özellik adlarında ASCII dışı karakter yok', () => {
    const ihlaller = [];
    for (const d of TUM_DOSYALAR) {
      let bulunan;
      try {
        bulunan = asciiOlmayanAdlar(readFileSync(d, 'utf8'));
      } catch (hata) {
        bulunan = [`ayrıştırılamadı: ${hata.message}`];
      }
      bulunan.forEach((b) => ihlaller.push(`${relative(KOK, d)}:${b}`));
    }
    assert.deepEqual(ihlaller, []);
  });

  test('Kiril, Yunan ve görünmez karakter dosyaların hiçbir yerinde yok', () => {
    const ihlaller = [];
    for (const d of TUM_DOSYALAR) {
      yasakKarakterler(readFileSync(d, 'utf8')).forEach((b) => ihlaller.push(`${relative(KOK, d)}:${b}`));
    }
    assert.deepEqual(ihlaller, []);
  });
});
