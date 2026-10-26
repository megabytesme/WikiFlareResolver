FROM python:3.11-slim-bookworm@sha256:f06d01d4ba3f8ad5af45a3ec87df19c1d317d8e8961edc0fabda61811af6f7cf
ARG FLARESOLVERR_COMMIT=cc2224b21e31c09a713eb25690a8e8dcdf50d8d8
ARG EXPECTED_CHROMIUM_VERSION=
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
    && apt-get update -o APT::Update::Error-Mode=any && apt-get install -y --no-install-recommends \
    chromium chromium-common chromium-driver xvfb dumb-init xauth ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --home-dir /app --shell /usr/sbin/nologin flaresolverr
WORKDIR /app
RUN curl --fail --location --proto '=https' --tlsv1.2 \
    "https://github.com/FlareSolverr/FlareSolverr/archive/${FLARESOLVERR_COMMIT}.tar.gz" -o /tmp/source.tgz \
    && tar -xzf /tmp/source.tgz --strip-components=1 -C /app \
    && rm /tmp/source.tgz \
    && pip install --no-cache-dir -r requirements.txt \
    && mv /usr/bin/chromedriver /app/chromedriver
COPY browser/harden.py /tmp/harden.py
RUN python /tmp/harden.py && python -m compileall -q src \
    && if [ -n "$EXPECTED_CHROMIUM_VERSION" ]; then test "$(dpkg-query -W -f='${Version}' chromium)" = "$EXPECTED_CHROMIUM_VERSION"; fi \
    && PYTHONPATH=/app/src python -c "from undetected_chromedriver.patcher import Patcher; p=Patcher(executable_path='/app/chromedriver'); p.patch_exe(); assert p.is_binary_patched()" \
    && chromium --version && /app/chromedriver --version \
    && python -c "import re,subprocess; v=tuple(map(int,re.search(r'[0-9]+(?:[.][0-9]+){3}',subprocess.check_output(['chromium','--version'],text=True))[0].split('.'))); assert v >= (140,0,7339,185),v" \
    && mkdir -p /config /app/.config /app/.local/share/undetected_chromedriver && chown -R 10001:10001 /app /config
USER 10001:10001
ENV HOME=/app
EXPOSE 8191
ENTRYPOINT ["/usr/bin/dumb-init", "--"]
CMD ["python", "-u", "/app/src/flaresolverr.py"]
