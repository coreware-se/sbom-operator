FROM scratch

COPY --chmod=0555 sbom-node-agent /usr/local/bin/sbom-node-agent
COPY --chmod=0555 sbom-node-proxy /usr/local/bin/sbom-node-proxy

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/sbom-node-agent"]
