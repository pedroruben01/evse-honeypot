# syntax=docker/dockerfile:1
FROM ubuntu:24.04

# Snort 2.9 from the Ubuntu archive. The package asks for an interface and a
# home network at install time; the answers are irrelevant because the
# configuration below replaces the packaged one.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends snort \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /var/log/snort /etc/snort/evse \
 && chown root:root /var/log/snort \
 && chmod 0755 /var/log/snort

COPY snort.conf /etc/snort/evse/snort.conf
COPY rules/ /etc/snort/evse/rules/
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh \
 && snort -T -q -c /etc/snort/evse/snort.conf

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
