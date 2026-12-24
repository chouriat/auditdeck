# syntax=docker/dockerfile:1
# ZAP for website scans (SCANNING-SPEC 11.5), with only the add-ons that a scan plan uses. Leaving
# out the rest removes the browser, the callback servers and the add-on market.
FROM zaproxy/zap-stable:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
USER root
COPY keep-addons.sh /tmp/keep-addons.sh
RUN sh /tmp/keep-addons.sh /zap/plugin && rm /tmp/keep-addons.sh \
 && install -d -o 10001 -g 10001 -m 0700 /session
USER 10001:10001
WORKDIR /zap
