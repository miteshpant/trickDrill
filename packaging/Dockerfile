# The company page, trickdrill-server, as an image. scripts/image.sh fills the
# folder with the programs of a release: nothing is compiled here, so the image
# holds the same file as the download.
# The base has no shell and no package manager: only certificates, time zones and
# a user who is not root (65532).
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG TARGETARCH
COPY doc/ /usr/share/doc/trickdrill/
COPY ${TARGETARCH}/trickdrill-server /usr/local/bin/trickdrill-server
COPY --chown=65532:65532 --chmod=700 data/ /data/
VOLUME /data
WORKDIR /data
EXPOSE 8088 8443
ENTRYPOINT ["/usr/local/bin/trickdrill-server", "--data", "/data"]
