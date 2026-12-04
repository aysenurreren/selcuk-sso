-- 002: Numara biçim kuralları veritabanından kaldırıldı.
-- Biçimler artık config/kimlik-bicimleri.json dosyasından gelir ve uygulama katmanında denetlenir.
ALTER TABLE kullanicilar DROP CONSTRAINT kullanicilar_ogrenci_no_bicim;
ALTER TABLE kullanicilar DROP CONSTRAINT kullanicilar_sicil_no_bicim;

-- Yalnızca biçimden bağımsız temel tutarlılık: boş metin numara sayılmaz.
ALTER TABLE kullanicilar ADD CONSTRAINT kullanicilar_ogrenci_no_bos_degil CHECK (ogrenci_no <> '');
ALTER TABLE kullanicilar ADD CONSTRAINT kullanicilar_sicil_no_bos_degil   CHECK (sicil_no <> '');
