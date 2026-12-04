-- 003: olaylar.oturum_ozeti -> oturum_no
-- Bu sütunda oturum çerezinin kendisi ya da özeti DEĞİL, ondan bağımsız üretilen
-- herkese açık oturum numarası (OIDC "sid") tutulur. Ad buna göre düzeltildi.
ALTER TABLE olaylar RENAME COLUMN oturum_ozeti TO oturum_no;
CREATE INDEX olaylar_oturum_no_idx ON olaylar (oturum_no) WHERE oturum_no IS NOT NULL;
