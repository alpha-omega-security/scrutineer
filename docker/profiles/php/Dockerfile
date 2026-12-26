# PHP profile.
#
# At runtime the worker builds this on demand (see internal/worker/profile.go:
# EnsureImage), tagging the result scrutineer-profile-php:<dockerfile-sha> and
# passing the configured runner image via --build-arg RUNNER_IMAGE. The FROM
# below is Debian-based (apt + sury), so RUNNER_IMAGE must resolve to the
# Debian runner built from ./Dockerfile.runner, not the legacy Alpine image.
#
# To build it manually the way the project does, from the repo root:
#
#   # 1. Build the base runner image locally (Debian/glibc, ships brief etc.):
#   docker build -t scrutineer-runner:local -f Dockerfile.runner .
#
#   # 2. Build this PHP profile on top of that local runner:
#   docker build -t scrutineer-profile-php \
#       -f docker/profiles/php/Dockerfile \
#       --build-arg RUNNER_IMAGE=scrutineer-runner:local \
#       docker/profiles/php

ARG RUNNER_IMAGE=ghcr.io/alpha-omega-security/scrutineer-runner:latest

FROM composer:2.11.4 AS composer

FROM ${RUNNER_IMAGE}

USER root

# Sury replaces old package builds, so pin only the PHP minor series.
RUN apt-get update && apt-get install -y --no-install-recommends \
        gnupg lsb-release \
 && install -d -m 0755 /etc/apt/keyrings \
 && curl -fsSL --connect-timeout 30 --max-time 300 --retry 3 --retry-all-errors https://packages.sury.org/php/apt.gpg \
        -o /etc/apt/keyrings/sury-php.gpg \
 && chmod go+r /etc/apt/keyrings/sury-php.gpg \
 && echo "deb [signed-by=/etc/apt/keyrings/sury-php.gpg] https://packages.sury.org/php/ $(lsb_release -sc) main" \
        > /etc/apt/sources.list.d/sury-php.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
        php8.6-cli \
        php8.6-common \
        php8.6-dev \
        php8.6-bcmath \
        php8.6-bz2 \
        php8.6-curl \
        php8.6-dba \
        php8.6-gd \
        php8.6-gmp \
        php8.6-intl \
        php8.6-ldap \
        php8.6-mbstring \
        php8.6-mysql \
        php8.6-pgsql \
        php8.6-snmp \
        php8.6-soap \
        php8.6-sqlite3 \
        php8.6-tidy \
        php8.6-xml \
        php8.6-xsl \
        php8.6-zip \
        php8.6-amqp \
        php8.6-apcu \
        php8.6-grpc \
        php8.6-igbinary \
        php8.6-imagick \
        php8.6-imap \
        php8.6-memcached \
        php8.6-mongodb \
        php8.6-msgpack \
        php8.6-protobuf \
        php8.6-rdkafka \
        php8.6-redis \
        php8.6-yaml \
        build-essential autoconf libtool pkg-config re2c \
 && rm -rf /var/lib/apt/lists/*

COPY --from=composer /usr/bin/composer /usr/local/bin/composer

ARG PIE_VERSION=1.6.4
ARG PIE_SHA256=16e87b4e3870dc3045690afaf0b6833dab4af23b418cebd121aedb96ffe1946d
RUN install -d /usr/local/lib/pie && \
    curl -fsSL --connect-timeout 30 --max-time 300 --retry 3 --retry-all-errors -o /usr/local/lib/pie/pie.phar \
        "https://github.com/php/pie/releases/download/${PIE_VERSION}/pie.phar" && \
    echo "${PIE_SHA256}  /usr/local/lib/pie/pie.phar" | sha256sum -c - && \
    chmod +x /usr/local/lib/pie/pie.phar

# pie unpacks tarballs under $HOME/.pie and runs configure/make there. The
# worker sets HOME=/tmp, but /tmp is mounted noexec so unpacked shell helpers
# (shtool, libtool) won't execute. Wrapper redirects HOME to a real
# (exec-capable) image dir; 1777 so any host uid can write.
RUN install -d -m 1777 /opt/pie-home
COPY <<'WRAP' /usr/local/bin/pie
#!/bin/sh
exec env HOME=/opt/pie-home /usr/local/lib/pie/pie.phar "$@"
WRAP
RUN chmod +x /usr/local/bin/pie

# memory_limit: Avoid OOMs from default limits
# date.timezone: otherwise every CLI run prints an implicit-tz warning that leaks into findings.
# phar.readonly: lets a PoC build a hostile phar to confirm a deserialization sink, not just read one.
COPY <<'INI' /etc/php/8.6/cli/conf.d/99-scrutineer.ini
zend.assertions=0
phar.readonly=0
memory_limit=-1
date.timezone=UTC
INI

# pie writes the built .so into the extension dir and an enable-ini into conf.d.
# The runtime user is the host's uid (docker --user $(id -u):$(id -g)), not the
# image's runner, so make both paths writable by any uid. Container is ephemeral
# and --rm'd after the scan, so the blast radius of a malicious write is zero.
RUN chmod 1777 "$(php-config --extension-dir)" /etc/php/8.6/cli/conf.d

RUN php -v && composer --version && pie --version

USER runner
