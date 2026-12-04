-- 001: Başlangıç şeması
-- Kullanıcılar, kayıtlı uygulamalar ve olay kayıtları.

-- =====================================================================
-- KULLANICILAR
-- Bir kişinin hem öğrenci hem sicil numarası olabilir; tek kayıt tutulur.
-- T.C. kimlik numarası bilinçli olarak tutulmaz.
-- =====================================================================
CREATE TABLE kullanicilar (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),  -- token'daki "sub"; asla değişmez
  ogrenci_no          text UNIQUE,
  sicil_no            text UNIQUE,
  ad                  text NOT NULL,
  soyad               text NOT NULL,
  eposta              text UNIQUE,
  -- argon2id özeti. NULL olabilir: ileride şifre AD/LDAP'ta doğrulanırsa burada tutulmaz.
  sifre_ozeti         text,
  -- TOTP sırrı, VERI_SIFRELEME_ANAHTARI ile şifrelenmiş (JWE). Kayıt tamamlanınca totp_etkin = true.
  totp_sirri_sifreli  text,
  totp_etkin          boolean NOT NULL DEFAULT false,
  yonetici            boolean NOT NULL DEFAULT false,
  aktif               boolean NOT NULL DEFAULT true,
  olusturma           timestamptz NOT NULL DEFAULT now(),
  guncelleme          timestamptz NOT NULL DEFAULT now(),

  CONSTRAINT kullanicilar_en_az_bir_numara CHECK (ogrenci_no IS NOT NULL OR sicil_no IS NOT NULL),
  CONSTRAINT kullanicilar_ogrenci_no_bicim CHECK (ogrenci_no ~ '^[0-9]{6,12}$'),
  CONSTRAINT kullanicilar_sicil_no_bicim   CHECK (sicil_no   ~ '^[0-9]{4,10}$'),
  CONSTRAINT kullanicilar_totp_tutarli     CHECK (NOT totp_etkin OR totp_sirri_sifreli IS NOT NULL)
);

-- =====================================================================
-- UYGULAMALAR (OIDC istemcileri)
-- =====================================================================
CREATE TABLE uygulamalar (
  id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  kod                         text NOT NULL UNIQUE,          -- kısa ad, örn. "obs"
  ad                          text NOT NULL,                 -- portalda görünen ad
  aciklama                    text NOT NULL DEFAULT '',
  client_id                   text NOT NULL UNIQUE,
  client_secret_ozeti         text NOT NULL,                 -- argon2id; düz hali yalnızca oluşturulurken bir kez gösterilir
  rol_sorgu_url               text NOT NULL,                 -- POST /sso/roller adresi
  rol_api_anahtari_sifreli    text NOT NULL,                 -- JWE; rol sorgusunda gönderilmek üzere çözülür
  yonlendirme_urileri         text[] NOT NULL,               -- redirect_uri: birebir eşleşme
  cikis_yonlendirme_urileri   text[] NOT NULL DEFAULT '{}',  -- post_logout_redirect_uri: birebir eşleşme
  backchannel_logout_uri      text,                          -- çıkış bildirimi adresi
  baslangic_url               text NOT NULL,                 -- portaldan tıklanınca gidilen adres
  aktif                       boolean NOT NULL DEFAULT true,
  olusturma                   timestamptz NOT NULL DEFAULT now(),
  guncelleme                  timestamptz NOT NULL DEFAULT now(),

  CONSTRAINT uygulamalar_kod_bicim CHECK (kod ~ '^[a-z0-9][a-z0-9_-]{1,40}$'),
  CONSTRAINT uygulamalar_en_az_bir_yonlendirme CHECK (cardinality(yonlendirme_urileri) > 0)
);

-- =====================================================================
-- OLAY KAYITLARI (denetim günlüğü) — yalnızca ekleme yapılabilir
-- =====================================================================
CREATE TABLE olaylar (
  id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  zaman             timestamptz NOT NULL DEFAULT now(),
  tur               text NOT NULL,        -- örn. giris, giris_basarisiz, rol_secimi, uygulama_gecisi, yonetim_uygulama_ekleme
  sonuc             text NOT NULL,        -- basarili | basarisiz | bilgi | uyari
  kullanici_id      uuid REFERENCES kullanicilar(id) ON DELETE SET NULL,  -- olayın ilgili olduğu kişi
  yapan_id          uuid REFERENCES kullanicilar(id) ON DELETE SET NULL,  -- işlemi yapan (yönetim işlemleri)
  uygulama_id       uuid REFERENCES uygulamalar(id)  ON DELETE SET NULL,
  oturum_ozeti      text,                 -- oturum kimliğinin özeti (oturumun kendisi değil)
  ip                inet,
  kullanici_ajani   text,
  ayrinti           jsonb NOT NULL DEFAULT '{}'::jsonb,

  CONSTRAINT olaylar_sonuc_gecerli CHECK (sonuc IN ('basarili', 'basarisiz', 'bilgi', 'uyari'))
);

CREATE INDEX olaylar_zaman_idx      ON olaylar (zaman DESC);
CREATE INDEX olaylar_kullanici_idx  ON olaylar (kullanici_id, zaman DESC);
CREATE INDEX olaylar_tur_idx        ON olaylar (tur, zaman DESC);
CREATE INDEX olaylar_uygulama_idx   ON olaylar (uygulama_id, zaman DESC);

-- Olay kayıtları değiştirilemez ve silinemez.
CREATE FUNCTION olaylar_degistirilemez() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'olaylar tablosu yalnızca ekleme kabul eder (%)', TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER olaylar_guncelleme_yasak
  BEFORE UPDATE OR DELETE ON olaylar
  FOR EACH ROW EXECUTE FUNCTION olaylar_degistirilemez();

-- Kullanıcı silmek yerine aktif = false kullanılır; böylece olay kayıtlarındaki
-- ON DELETE SET NULL (bir UPDATE) tetikleyiciye takılmaz.
CREATE FUNCTION kullanici_silme_yasak() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'Kayıtlar silinmez; aktif = false kullanın';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER kullanicilar_silme_yasak BEFORE DELETE ON kullanicilar
  FOR EACH ROW EXECUTE FUNCTION kullanici_silme_yasak();
CREATE TRIGGER uygulamalar_silme_yasak BEFORE DELETE ON uygulamalar
  FOR EACH ROW EXECUTE FUNCTION kullanici_silme_yasak();

-- guncelleme sütununu otomatik tazele
CREATE FUNCTION guncelleme_zamani() RETURNS trigger AS $$
BEGIN
  NEW.guncelleme = now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER kullanicilar_guncelleme BEFORE UPDATE ON kullanicilar
  FOR EACH ROW EXECUTE FUNCTION guncelleme_zamani();
CREATE TRIGGER uygulamalar_guncelleme BEFORE UPDATE ON uygulamalar
  FOR EACH ROW EXECUTE FUNCTION guncelleme_zamani();
