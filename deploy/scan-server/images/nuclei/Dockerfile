# syntax=docker/dockerfile:1
# nuclei with its templates baked in (SCANNING-SPEC 11.3). A new version is a pull request: what a
# client signed for does not change by itself.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS templates
ADD --checksum=sha256:403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2 \
  https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/tags/v10.5.4 /templates.tar.gz
COPY prepare-templates.sh /prepare-templates.sh
RUN sh /prepare-templates.sh /templates.tar.gz /templates

FROM projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb
COPY --from=templates /templates /templates
