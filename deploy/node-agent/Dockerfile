FROM scratch

COPY --chmod=0555 sbom-node-agent /usr/local/bin/sbom-node-agent

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/sbom-node-agent"]
