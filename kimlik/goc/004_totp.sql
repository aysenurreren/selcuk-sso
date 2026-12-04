-- 004: TOTP (iki adımlı doğrulama) — tekrar saldırısı koruması ve kurtarma kodları

-- Kabul edilen son TOTP zaman adımı (Unix zamanı / 30 sn). Aynı ya da daha eski adımın kodu
-- bir daha kabul edilmez (tekrar saldırısı koruması). Güncelleme tek bir koşullu UPDATE ile yapılır.
ALTER TABLE kullanicilar ADD COLUMN totp_son_adim bigint;

-- Tek kullanımlık kurtarma kodları. Kodun kendisi DEĞİL, HMAC-SHA256 özeti tutulur
-- (KURTARMA_KODU_ANAHTARI ile). Kullanılan kod "kullanildi" zamanı alır ve bir daha kabul edilmez.
CREATE TABLE totp_kurtarma_kodlari (
  id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  kullanici_id  uuid NOT NULL REFERENCES kullanicilar(id),
  kod_ozeti     text NOT NULL UNIQUE,
  olusturma     timestamptz NOT NULL DEFAULT now(),
  kullanildi    timestamptz
);
CREATE INDEX totp_kurtarma_kodlari_kullanici_idx ON totp_kurtarma_kodlari (kullanici_id) WHERE kullanildi IS NULL;
