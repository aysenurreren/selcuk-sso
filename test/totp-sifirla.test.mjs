// Yönetici komutu: npm run totp-sifirla -- --sicil <no> --yapan <yönetici sicil>
// Komut önce --yapan yöneticinin KENDİ güncel TOTP kodunu ister; kişi bilgisi ancak bundan sonra gösterilir.
// (Yalnızca TEST hesaplarıyla: hedef T90004, yapan T90099.)
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { Tarayici } from './lib/tarayici.mjs';
import { envOku, psql, kilitleriTemizle, kullaniciId, dockerCompose, demoNumarasiMi, redisCli } from './lib/altyapi.mjs';
import { totpSifirla, totpKaydiTamamla, totpEtkinMi, totpliOturumAc, siradakiKod, kodUret } from './lib/totp.mjs';

// Bu dosyanın kullandığı test hesapları: her başlangıçta yalnızca bunların kilit sayaçları temizlenir.
const KILIT_HESAPLARI = ['T90002', 'T90004', 'T90099'];

const ENV = envOku();
const HEDEF = { tur: 'personel', numara: 'T90004', sifre: ENV.TOHUM_TEST_SIFRESI, ad: 'Ayla Şahin (Test)' };
// Yönetici hesaplarının şifresi ayrıdır (tohum.js: TOHUM_YONETICI_SIFRESI).
const YAPAN = { tur: 'personel', numara: 'T90099', sifre: ENV.TOHUM_YONETICI_SIFRESI };

function komut(argumanlar, girdi) {
  for (const a of argumanlar) if (demoNumarasiMi(a)) throw new Error('testler demo kullanıcılarına dokunamaz');
  return dockerCompose(['exec', '-T', 'kimlik', 'node', 'src/komutlar/totp-sifirla.js', ...argumanlar], { girdi });
}

describe('TOTP sıfırlama komutu', () => {
  let acikOturum;
  let yapanTotp;
  let yapanId;
  let kullanilanKod;

  before(async () => {
    kilitleriTemizle(KILIT_HESAPLARI);
    totpSifirla('sicil_no', HEDEF.numara);
    acikOturum = new Tarayici();
    await acikOturum.girisYap(HEDEF);
    await acikOturum.istek('/roller');
    await totpKaydiTamamla(acikOturum);
    assert.equal((await acikOturum.istek('/roller')).durum, 200, 'kurulum: oturum açılamadı');
    assert.equal(totpEtkinMi('sicil_no', HEDEF.numara), true);
    ({ durum: yapanTotp } = await totpliOturumAc(Tarayici, YAPAN));
    yapanId = kullaniciId('sicil_no', YAPAN.numara);
  });
  after(() => {
    totpSifirla('sicil_no', HEDEF.numara);
    totpSifirla('sicil_no', YAPAN.numara);
    kilitleriTemizle(KILIT_HESAPLARI);
  });

  const hataSayaci = () => Number(redisCli('GET', `bf:hesap:k:${yapanId}:hata`) || 0);

  test('yöneticinin kendi kodu hatalıysa: işlem yapılmıyor, kişi bilgisi gösterilmiyor, deneme yöneticinin kilit sayacına giriyor', () => {
    const gecerli = new Set([-30, 0, 30].map((k) => kodUret(yapanTotp.sir, k)));
    const yanlis = ['000000', '111111', '222222', '333333'].find((k) => !gecerli.has(k));
    const once = hataSayaci();
    const oncesiOlay = psql('SELECT coalesce(max(id), 0) FROM olaylar')[0];

    const { kod, cikti } = komut(['--sicil', HEDEF.numara, '--yapan', YAPAN.numara], `${yanlis}\nevet\n`);
    assert.equal(kod, 1, cikti);
    assert.match(cikti, /YÖNETİCİ DOĞRULAMASI/);
    assert.match(cikti, /Kod hatalı veya süresi geçmiş\. İşlem yapılmadı/);
    assert.ok(!cikti.includes('Ayla'), 'kod doğrulanmadan kişi bilgisi gösterildi');
    assert.equal(totpEtkinMi('sicil_no', HEDEF.numara), true, 'hatalı yönetici koduyla sıfırlandı');
    assert.equal(hataSayaci(), once + 1, 'hatalı deneme yöneticinin hesap sayacına girmedi');

    const [satir] = psql(`SELECT kullanici_id || '|' || ayrinti::text FROM olaylar WHERE id > ${oncesiOlay} AND tur = 'yonetici_dogrulama' AND sonuc = 'basarisiz'`);
    assert.ok(satir, 'yonetici_dogrulama (basarisiz) olayı yazılmadı');
    const [kimin, ayrinti] = satir.split('|');
    assert.equal(kimin, yapanId);
    assert.deepEqual(JSON.parse(ayrinti), { kanal: 'komut_satiri', neden: 'kod_yanlis' });
    assert.ok(!ayrinti.includes(yanlis), 'girilen kod olay kaydına yazıldı');
  });

  test('doğru kodla kişinin adını ve durumunu gösterip onay istiyor; "evet" yazılmazsa HİÇBİR ŞEY değişmiyor', async () => {
    kullanilanKod = await siradakiKod(yapanTotp);
    const { kod, cikti } = komut(['--sicil', HEDEF.numara, '--yapan', YAPAN.numara], `${kullanilanKod}\nhayır\n`);
    assert.equal(kod, 2, cikti);
    assert.match(cikti, new RegExp(`Kişi\\s+: ${HEDEF.ad.replace(/[()]/g, '\\$&')} \\(sicil ${HEDEF.numara}\\)`));
    assert.match(cikti, /TOTP kaydı\s+: VAR/);
    assert.match(cikti, /Kalan kurtarma k\.: 10/);
    assert.match(cikti, /Açık oturum\s+: [1-9]/);
    assert.match(cikti, /İşlemi yapan\s+: .*TOTP ile doğrulandı/);
    assert.match(cikti, /"evet" yazın/);
    assert.match(cikti, /İptal edildi/);
    assert.equal(totpEtkinMi('sicil_no', HEDEF.numara), true, 'iptal edildiği halde sıfırlandı');
  });

  test('aynı yönetici kodu ikinci kez kullanılamıyor (tekrar koruması)', () => {
    const { kod, cikti } = komut(['--sicil', HEDEF.numara, '--yapan', YAPAN.numara], `${kullanilanKod}\nevet\n`);
    assert.equal(kod, 1, cikti);
    assert.match(cikti, /daha önce kullanıldı/);
    assert.equal(totpEtkinMi('sicil_no', HEDEF.numara), true);
  });

  test('yönetici olmayan biri (--yapan) işlemi yapamıyor', () => {
    const { kod, cikti } = komut(['--sicil', HEDEF.numara, '--yapan', 'T90002'], '000000\nevet\n');
    assert.equal(kod, 1);
    assert.match(cikti, /aktif bir yönetici bulunamadı/);
    assert.equal(totpEtkinMi('sicil_no', HEDEF.numara), true);
  });

  test('bulunamayan kişi için (yönetici doğrulandıktan sonra) hata veriyor', async () => {
    const { kod, cikti } = komut(['--sicil', 'TYOK000', '--yapan', YAPAN.numara], `${await siradakiKod(yapanTotp)}\nevet\n`);
    assert.equal(kod, 1, cikti);
    assert.match(cikti, /Kişi bulunamadı/);
  });

  test('"evet" ile: TOTP ve kurtarma kodları silindi, açık oturumlar kapatıldı, olay kaydına kim/kimin/ne zaman ve doğrulama yöntemi yazıldı', async () => {
    const hedefId = kullaniciId('sicil_no', HEDEF.numara);
    const oncesi = psql('SELECT coalesce(max(id), 0) FROM olaylar')[0];

    const { kod, cikti } = komut(['--sicil', HEDEF.numara, '--yapan', YAPAN.numara], `${await siradakiKod(yapanTotp)}\nevet\n`);
    assert.equal(kod, 0, cikti);
    assert.match(cikti, /Sıfırlandı/);

    assert.equal(totpEtkinMi('sicil_no', HEDEF.numara), false);
    assert.equal(psql(`SELECT count(*) FROM totp_kurtarma_kodlari WHERE kullanici_id = '${hedefId}'`)[0], '0');
    assert.equal(psql(`SELECT count(*) FROM kullanicilar WHERE id = '${hedefId}' AND (totp_sirri_sifreli IS NOT NULL OR totp_son_adim IS NOT NULL)`)[0], '0');

    // Açık oturum kapatıldı: aynı çerezle artık giriş sayfasına yönlendiriliyor
    const sonra = await acikOturum.istek('/roller');
    assert.equal(sonra.durum, 302);
    assert.equal(sonra.konum, '/giris');

    // Önce yöneticinin doğrulaması, sonra işlem
    const turler = psql(`SELECT tur || ':' || sonuc FROM olaylar WHERE id > ${oncesi} AND tur IN ('yonetici_dogrulama', 'totp_sifirlandi') ORDER BY id`);
    assert.deepEqual(turler, ['yonetici_dogrulama:basarili', 'totp_sifirlandi:basarili']);

    // Olay kaydı: kimin (kullanici_id), kim (yapan_id), ne zaman (zaman), nereden (kanal), nasıl doğrulandı
    const [satir] = psql(`SELECT kullanici_id || '|' || yapan_id || '|' || (zaman IS NOT NULL) || '|' || ayrinti::text FROM olaylar WHERE id > ${oncesi} AND tur = 'totp_sifirlandi'`);
    assert.ok(satir, 'totp_sifirlandi olayı yazılmadı');
    const [kimin, kim, zamanVar, ayrinti] = satir.split('|');
    assert.equal(kimin, hedefId);
    assert.equal(kim, yapanId);
    assert.equal(zamanVar, 'true');
    const a = JSON.parse(ayrinti);
    assert.equal(a.kanal, 'komut_satiri');
    assert.equal(a.yapan_sicil, YAPAN.numara);
    assert.equal(a.yapan_dogrulama, 'totp_kodu');
    assert.equal(a.onceki_ikinci_faktor_kaydi, true, 'onceki durum maskelendi ya da yanlış');
    assert.equal(a.silinen_kurtarma_kodu, 10);
    assert.ok(a.kapatilan_oturum >= 1, `kapatılan oturum: ${a.kapatilan_oturum}`);
  });

  test('sıfırlanan kişi bir sonraki girişte QR kod (kayıt) ekranına yönlendiriliyor', async () => {
    const t = new Tarayici();
    await t.girisYap(HEDEF);
    const roller = await t.istek('/roller');
    assert.equal(roller.konum, '/totp/kayit');
    const kayit = await t.istek('/totp/kayit');
    assert.match(kayit.govde, /id="totp-qr"[^>]*><svg/);
  });

  test('TOTP kaydı olmayan kişide "yapılacak bir şey yok" diyor ve onay istemiyor', async () => {
    const { kod, cikti } = komut(['--sicil', 'T90002', '--yapan', YAPAN.numara], `${await siradakiKod(yapanTotp)}\n`);
    assert.equal(kod, 0, cikti);
    assert.match(cikti, /yapılacak bir şey yok/);
    assert.doesNotMatch(cikti, /"evet" yazın/);
  });
});

describe('Testler demo kullanıcılarına dokunmuyor', () => {
  test('test altyapısı demo hesabıyla girişi, TOTP sıfırlamayı ve komutu reddediyor', async () => {
    await assert.rejects(() => new Tarayici().girisYap({ tur: 'personel', numara: '90003', sifre: 'x' }), /demo kullanıcılarına dokunamaz/);
    assert.throws(() => totpSifirla('sicil_no', '90004'), /demo kullanıcılarına dokunamaz/);
    assert.throws(() => komut(['--sicil', '90099', '--yapan', YAPAN.numara], 'hayır\n'), /demo kullanıcılarına dokunamaz/);
  });
});
