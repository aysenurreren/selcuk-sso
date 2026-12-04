// Komut satırından TOTP sıfırlama (Bilgi İşlem için).
//
// Kullanım (proje kökünden):
//   npm run totp-sifirla -- --sicil 90003 --yapan 90099
//   npm run totp-sifirla -- --ogrenci 990000001 --yapan 90099
//
//   --sicil / --ogrenci   TOTP kaydı sıfırlanacak kişi
//   --yapan               İşlemi yapan yöneticinin sicil numarası (olay kaydına "kim" olarak yazılır)
//
// Akış:
//   1) --yapan aktif bir yönetici mi?
//   2) Yöneticinin KENDİ güncel TOTP kodu istenir (komut argümanı olarak değil, ekrandan; kabuk geçmişine
//      düşmesin). Kod hatalıysa işlem yapılmaz ve hatalı deneme yöneticinin kilit sayacına girer.
//      Böylece olay kaydındaki "yapan" bilgisi gerçekten doğrulanmış olur.
//   3) Ancak bundan sonra kişinin adı ve durumu gösterilir ve "evet" yazılması istenir.
// Çıkış kodları: 0 = sıfırlandı ya da yapılacak bir şey yok, 1 = hata, 2 = kullanıcı iptal etti.
import { parseArgs } from 'node:util';
import { createInterface } from 'node:readline';
import { havuz } from '../veritabani.js';
import { redis } from '../redis.js';
import { kisiBul, totpDurumu, totpKaydiniSifirla } from '../yonetim/totp-sifirlama.js';
import { yoneticiTotpDogrula } from '../yonetim/yonetici-dogrulama.js';

const { values: arg } = parseArgs({
  options: { sicil: { type: 'string' }, ogrenci: { type: 'string' }, yapan: { type: 'string' } },
});

// Girdi satırları tek bir okuyucudan sırayla alınır (yönlendirilmiş girdide satır kaybolmasın diye).
const okuyucu = createInterface({ input: process.stdin, terminal: false });
const satirlar = okuyucu[Symbol.asyncIterator]();
async function sor(soru) {
  process.stdout.write(soru);
  const { value, done } = await satirlar.next();
  process.stdout.write('\n');
  return done ? '' : String(value).trim();
}

const DOGRULAMA_HATALARI = {
  kayit_yok: 'Bu yöneticinin TOTP kaydı yok. Önce kimlik servisine girip iki adımlı doğrulamayı kurun.',
  kod_yanlis: 'Kod hatalı veya süresi geçmiş. İşlem yapılmadı.',
  tekrar_kullanim: 'Bu kod daha önce kullanıldı; bir sonraki kodu bekleyin. İşlem yapılmadı.',
};

async function calistir() {
  if (!arg.sicil === !arg.ogrenci) throw new Error('Kişiyi belirtin: --sicil <no> YA DA --ogrenci <no>');
  if (!arg.yapan) throw new Error('İşlemi yapan yöneticinin sicil numarasını belirtin: --yapan <sicil>');

  const yapan = await kisiBul({ sicilNo: arg.yapan });
  if (!yapan || !yapan.aktif || !yapan.yonetici) throw new Error(`--yapan ${arg.yapan}: aktif bir yönetici bulunamadı.`);

  // --- Yönetici doğrulaması (kişi bilgisi bundan ÖNCE gösterilmez)
  console.log(`\nYÖNETİCİ DOĞRULAMASI: ${yapan.ad} ${yapan.soyad} (sicil ${yapan.sicil_no})`);
  const kod = await sor('Doğrulama uygulamanızdaki güncel 6 haneli kodu girin: ');
  const dogrulama = await yoneticiTotpDogrula({ yapan, kod, kanal: 'komut_satiri' });
  if (!dogrulama.tamam) {
    if (dogrulama.neden === 'kilitli') throw new Error(`Hesabınız çok sayıda hatalı deneme nedeniyle kilitli. ${dogrulama.kilitSn} sn sonra tekrar deneyin.`);
    const ek = dogrulama.kilitSn ? ` Hesabınız ${dogrulama.kilitSn} sn kilitlendi.` : '';
    throw new Error(`${DOGRULAMA_HATALARI[dogrulama.neden]}${ek}`);
  }

  const kisi = await kisiBul({ sicilNo: arg.sicil, ogrenciNo: arg.ogrenci });
  if (!kisi) throw new Error(`Kişi bulunamadı: ${arg.sicil ? `sicil ${arg.sicil}` : `öğrenci no ${arg.ogrenci}`}`);
  if (kisi.id === yapan.id) throw new Error('Yönetici kendi TOTP kaydını sıfırlayamaz; işlemi başka bir yönetici yapmalı.');

  const durum = await totpDurumu(kisi);
  const numaralar = [kisi.sicil_no && `sicil ${kisi.sicil_no}`, kisi.ogrenci_no && `öğrenci no ${kisi.ogrenci_no}`].filter(Boolean).join(', ');
  console.log('\nTOTP SIFIRLAMA');
  console.log(`  Kişi             : ${kisi.ad} ${kisi.soyad} (${numaralar})${kisi.aktif ? '' : ' [PASİF HESAP]'}`);
  console.log(`  TOTP kaydı       : ${durum.totpEtkin ? 'VAR' : 'yok'}`);
  console.log(`  Kalan kurtarma k.: ${durum.kalanKurtarmaKodu}`);
  console.log(`  Açık oturum      : ${durum.acikOturum}`);
  console.log(`  İşlemi yapan     : ${yapan.ad} ${yapan.soyad} (sicil ${yapan.sicil_no}, TOTP ile doğrulandı)`);

  if (!durum.totpEtkin && durum.kalanKurtarmaKodu === 0) {
    console.log('\nBu kişinin TOTP kaydı yok; yapılacak bir şey yok.');
    return 0;
  }

  console.log('\nSıfırlanınca: TOTP kaydı ve kurtarma kodları silinir, açık oturumları kapatılır;');
  console.log('kişi bir sonraki girişinde QR kodla yeniden kayıt olur.');
  const cevap = (await sor(`\n${kisi.ad} ${kisi.soyad} için sıfırlamayı onaylamak üzere "evet" yazın: `)).toLocaleLowerCase('tr');
  if (cevap !== 'evet') {
    console.log('İptal edildi. Hiçbir değişiklik yapılmadı.');
    return 2;
  }

  const sonuc = await totpKaydiniSifirla({ kullanici: kisi, yapan, kanal: 'komut_satiri', yapanDogrulama: 'totp_kodu' });
  console.log(`\n✔ Sıfırlandı. Silinen kurtarma kodu: ${sonuc.kalanKurtarmaKodu}, kapatılan oturum: ${sonuc.kapatilanOturum}, çıkış bildirimi gönderilen uygulama: ${sonuc.bildirilenUygulama}. İşlem olay kaydına yazıldı.`);
  return 0;
}

let kod = 1;
try {
  await redis.connect();
  kod = await calistir();
} catch (hata) {
  console.error(`HATA: ${hata.message}`);
} finally {
  okuyucu.close();
  await Promise.allSettled([havuz.end(), redis.quit()]);
}
process.exit(kod);
