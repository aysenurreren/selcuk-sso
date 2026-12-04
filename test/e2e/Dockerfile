# Playwright'ın resmi imajı: Chromium, Firefox ve WebKit kurulu gelir.
# Sürüm package.json'daki "playwright" sürümüyle AYNI olmalıdır.
FROM mcr.microsoft.com/playwright:v1.49.1-noble

# certutil: geliştirme CA'sını Chromium ve Firefox'un NSS güven depolarına eklemek için
RUN apt-get update \
 && apt-get install -y --no-install-recommends libnss3-tools \
 && rm -rf /var/lib/apt/lists/*

ENV PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1
WORKDIR /e2e

# Derleme bağlamı test/ klasörüdür (ortak özet raporcusu test/lib altında).
COPY e2e/package.json e2e/package-lock.json ./
RUN npm ci && npm cache clean --force

COPY e2e/*.mjs e2e/hazirla.sh lib/ozet-raporcu.mjs ./
RUN sed -i 's/\r$//' hazirla.sh && chmod 755 hazirla.sh

# Root olarak başlar (CA'yı sistem güven deposuna eklemek için), testleri pwuser ile çalıştırır.
ENTRYPOINT ["/e2e/hazirla.sh"]
