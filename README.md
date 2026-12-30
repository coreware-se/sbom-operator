
# sbom-operator

> Catalogue all images of a Kubernetes cluster to multiple targets with Syft.

[![test](https://github.com/ckotzbauer/sbom-operator/actions/workflows/test.yml/badge.svg)](https://github.com/ckotzbauer/sbom-operator/actions/workflows/test.yml)

## Overview

This operator maintains a central place to track all packages and software used in all those images in a Kubernetes cluster. For this a Software Bill of 
Materials (SBOM) is generated from each image with Syft. They are all stored in one or more targets. Currently Git, Dependency Track, OCI-Registry and ConfigMaps are supported. 
With this it is possible to do further analysis, [vulnerability scans](https://github.com/ckotzbauer/vulnerability-operator) and much more in a single place. 
To prevent scans of images that have already been analyzed pods are annotated with the imageID of the already processed image.

## Kubernetes Compatibility

The image contains versions of `k8s.io/client-go`. Kubernetes aims to provide forwards & backwards compatibility of one minor version between client and server:

| sbom-operator   | k8s.io/{api,apimachinery,client-go} | expected kubernetes compatibility |
|-----------------|-------------------------------------|-----------------------------------|
| main            | v0.34.1                             | 1.33.x, 1.34.x, 1.35.x            |
| 0.38.0          | v0.34.1                             | 1.33.x, 1.34.x, 1.35.x            |
| 0.33.0          | v0.30.0                             | 1.29.x, 1.30.x, 1.31.x            |
| 0.31.0          | v0.29.3                             | 1.28.x, 1.29.x, 1.30.x            |
| 0.30.0          | v0.28.4                             | 1.27.x, 1.28.x, 1.29.x            |
| 0.28.0          | v0.27.4                             | 1.26.x, 1.27.x, 1.28.x            |
| 0.26.0          | v0.26.3                             | 1.25.x, 1.26.x, 1.27.x            |
| 0.22.0          | v0.25.4                             | 1.24.x, 1.25.x, 1.26.x            |
| 0.15.0          | v0.24.4                             | 1.23.x, 1.24.x, 1.25.x            |
| 0.10.0          | v0.23.6                             | 1.22.x, 1.23.x, 1.24.x            |

However, the operator will work with more versions of Kubernetes in general.

## Container Registry Support

The operator relies on the syft-internal mechanism to download images from OCI-compliant registries.

## Installation

#### Manifests

```
kubectl apply -f deploy/standard/
```

#### Helm-Chart

Create a YAML file first with the required configurations or use helm-flags instead.

```
helm repo add ckotzbauer https://ckotzbauer.github.io/helm-charts
helm install ckotzbauer/sbom-operator -f your-values.yaml
```


## Configuration

All parameters are cli-flags. The flags can be configured as args or as environment-variables prefixed with `SBOM_` to inject sensitive configs as secret values.

### Common parameters

| Parameter | Required | Default | Description |
|-----------|----------|---------|-------------|
| `verbosity` | `false` | `info` | Log-level (debug, info, warn, error, fatal, panic) |
| `cron` | `false` | `""` | Backround-Service interval (CRON). See [Trigger](#analysis-trigger) for details. |
| `ignore-annotations` | `false` | `false` | Force analyzing of all images, including those from annotated pods. |
| `format` | `false` | `json` | SBOM-Format. (One of `json`, `syftjson`, `cyclonedxjson`, `spdxjson`, `github`, `githubjson`, `cyclonedx`, `cyclone`, `cyclonedxxml`, `spdx`, `spdxtv`, `spdxtagvalue`, `text`, `table`) |
| `format-version` | `false` | *(see below)* | SBOM-Format-Version. Overrides the Syft encoder specification version for version-aware families (`cyclonedxjson`, `cyclonedxxml`, `spdxjson`, `spdxtagvalue`). Flag can be set via `SBOM_FORMAT_VERSION` env var or `formatVersion` in YAML. See [Format Versions](#format-versions) for the complete supported-matrix. |
| `targets` | `false` | `git` | Comma-delimited list of targets to send generated SBOMs to: `git`, `dtrack`, `oci`, `configmap`. |
| `pod-label-selector` | `false` | `""` | Kubernetes Label-Selector for pods. |
| `namespace-label-selector` | `false` | `""` | Kubernetes Label-Selector for namespaces. |
| `namespaces` | `false` | `[]` | Kubernetes namespaces to scan (comma-delimited or flag used multiple times, env `SBOM_NAMESPACES`). Namespaced permissions are restricted to these namespaces; node `get` remains cluster-scoped. See [Restrict to namespaces](#restrict-to-namespaces). Cannot be combined with `namespace-label-selector`. |
| `fallback-pull-secret` | `false` | `""` | Kubernetes Pull-Secret Name to load as a fallback when all others fail (must be in the same namespace as the sbom-operator) |
| `registry-proxy` | `false` | `[]` | Proxy-Registry-Hosts to use. Flag can be used multiple times. Value-Mapping e.g. `docker.io=ghcr.io` |
| `delete-orphan-images` | `false` | `false` | Delete orphan images automatically. Enable only after verifying inventory completeness and ownership. |
| `strip-cpes` | `false` | `false` | Strip CPE attributes from all components in generated SBOMs (Syft-JSON `cpes`, CycloneDX `cpe`). Disables Syft CPE generation and removes cataloger-sourced CPEs. Flag can be set via `SBOM_STRIP_CPES` env var or `stripCpes` in YAML. |
| `fetch-oci-attestations` | `false` | `false` | Fetch SBOMs from OCI attestations via cosign (Main SBOM of image & optional configured additional SBOMs). In case main SBOM from image can't be found, falls back to syft generation. Flag can be set via `FETCH_OCI_ATTESTATIONS` env var or `fetchOciAttestations` in YAML. |
| `insecure-http-registry` | `false` | `false` | Use HTTP instead of HTTPS for any connection to registry (downloading of attestation/image). Useful for development purposes. Flag can be set via `INSECURE_HTTP_REGISTRY` env var or `insecureHttpRegistry` in YAML. |
| `anonymous-registries` | `false` | `[]` | Registry hosts (e.g. `gitlab.example.com`) scanned anonymously — pull-secret credentials are ignored for these hosts, so no Authorization header is sent to the registry's auth realm. Useful for anonymous-readable GitLab projects. Flag can be set via `SBOM_ANONYMOUS_REGISTRIES` env var or `anonymousRegistries` in YAML. |
| `retry-interval` | `false` | `5m` | Interval at which pods with failed scans/uploads are retried in informer mode. When annotations are ignored, successful image/platform/namespace combinations are tracked in memory, but running containers still require registry verification on retries. `0s` disables retries. Flag can be set via `SBOM_RETRY_INTERVAL` env var or `retryInterval` in YAML. |
| `node-evidence-ssh-user` | `false` | `""` | SSH user for optional node evidence. Requires all three SSH settings below. |
| `node-evidence-ssh-key-file` | `false` | `""` | Path to an unencrypted SSH private key file for node evidence. |
| `node-evidence-ssh-known-hosts-file` | `false` | `""` | Path to a trusted known-hosts file used to verify node SSH host keys. |
| `node-evidence-ssh-hosts` | `false` | `[]` | Explicit `node-name=host:port` mappings for node evidence. Unlisted nodes are never contacted. |
| `node-evidence-agent-cert-file` | `false` | `""` | Operator client certificate for the experimental node agent. Requires the agent key, CA and namespace below. |
| `node-evidence-agent-key-file` | `false` | `""` | Operator client private key for the experimental node agent. |
| `node-evidence-agent-ca-file` | `false` | `""` | CA used to verify node agent certificates. |
| `node-evidence-agent-namespace` | `false` | `""` | Namespace in which to discover ready node agent pods. |
| `node-evidence-agent-service-account` | `false` | `""` | Service account for experimental pod-bound agent identity; requires all three identity settings. |
| `node-evidence-agent-daemonset` | `false` | `""` | DaemonSet name for experimental pod-bound agent identity. |
| `node-evidence-agent-cluster-domain` | `false` | `""` | Cluster DNS domain used by the pod certificate signer for experimental pod-bound agent identity. |
| `reconcile-interval` | `false` | `0s` | Interval at which running pods are reconciled against configured targets to heal external drift (e.g. externally deactivated or deleted projects) in informer mode. `0s` disables periodic reconciliation. Flag can be set via `SBOM_RECONCILE_INTERVAL` env var or `reconcileInterval` in YAML. |
| `syft-catalogers` | `false` | `[]` | Configure Syft cataloger selection expressions (comma-separated). Supports exact selection (`golang,javascript`), adding (`+sbom-cataloger`), and removing (`-java-archive-cataloger`) catalogers. |
| `syft-catalogers-scope-rules` | `false` | `[]` | Mapping rules to select Syft catalogers based on OCI attestation scopes using contains logic (format: `scope-substring:cataloger1,cataloger2`). |


### Fetching SBOM from OCI

Platform-aware scans always use Syft. Existing whole-image OCI attestations are not used because their applicability to the pod's platform cannot be established.

The following describes the upstream attestation discovery behavior; it is not used for platform-aware pod scans.
If a target can't If a target does not support the format of a fetched SBOM (e.g. Dependency-Track only accepts CycloneDX), `sbom-operator` first tries to convert it into a format accepted by that target. If conversion fails for a whole-image (`all`-scope) SBOM, it falls back to generating an SBOM with Syft in the format configured via `--format`.

#### Supported Formats & Discovery Mechanisms

The operator automatically detects and unwraps SBOM payloads (`CycloneDX` and `SPDX`) across the following OCI attachment mechanisms:

1. **OCI 1.1 Referrers (`oras attach`)**:
   * **Direct SBOM artifacts**: Layers with sbom media type (e.g. `application/vnd.cyclonedx+json` or `application/spdx+json`).
   * **in-toto statements & DSSE envelopes**: Layers with media type `application/vnd.in-toto+json` or `application/vnd.dsse.envelope.v1+json` (both signed DSSE envelopes and unsigned in-toto v0.1/v1 statements).
   * **Hybrid SBOM/in-toto artifacts**: in-toto statements attached with a direct SBOM media type (`application/vnd.cyclonedx+json` or `application/spdx+json`) for compatibility.
2. **Cosign Attestations & Attachments (`cosign attest` / `cosign attach sbom`)**:
   * Classic `.att` DSSE attestations (`application/vnd.dsse.envelope.v1+json`), Sigstore Bundles v0.3+ (`application/vnd.dev.sigstore.bundle.v0.3+json`), and `.sbom` attachments.
3. **Docker BuildKit / `docker buildx` Index Attestations**:
   * Multi-arch / OCI Image Indexes (`application/vnd.oci.image.index.v1+json`) containing `vnd.docker.reference.type=attestation-manifest` descriptors generated via `docker buildx build --sbom=true`.
   * Non-SBOM attestation layers (such as SLSA provenance `https://slsa.dev/provenance/*`) are automatically filtered out.

#### Distinguishing Multiple SBOMs per Image (Scope Annotation)

Multiple SBOMs can be attached to the same image (e.g., an application SBOM generated by `cyclonedx-maven-plugin` and a container/OS SBOM) and differentiated using the `dev.sigstore.sbom.scope` (or `scope`) annotation on either the OCI referrer manifest or the layer descriptor:

* Common scope values: `application`, `container`, `os`, `all`.
* If `dev.sigstore.sbom.scope` is omitted (for example on standard `docker buildx --sbom=true` attestations), the scope defaults to `all`.

---

#### Usage Examples

**1. Attach a CycloneDX SBOM via `oras attach` (OCI 1.1 Referrer)**

Simple attachment with manifest annotation:
```bash
oras attach "registry.example.com/my-app@sha256:<digest>" \
  --artifact-type "application/vnd.cyclonedx+json" \
  --annotation "dev.sigstore.sbom.scope=application" \
  bom.json:application/vnd.cyclonedx+json
```

Currently only the Dependency-Track target supports additional (scoped) SBOMs to be uploaded. How to map the `sbom.scope` to the project name can be found in the Dependency-Track section.

### Format Versions

The `--format-version` flag (env: `SBOM_FORMAT_VERSION`, YAML: `formatVersion`) pins the CycloneDX or SPDX specification version used by the embedded Syft encoder. It only applies when `--format` selects a **version-aware family**; for non-version-aware formats (`json`, `syftjson`, `text`, `table`, `github`) the flag is silently accepted and Syft defaults are used.

### Configuring Syft Catalogers

By default, the operator runs Syft's standard image cataloger set. You can customize which catalogers are executed during image scanning via `--syft-catalogers` (or `SBOM_SYFT_CATALOGERS`).

The option accepts a comma-separated list of Syft cataloger names or tags using three expression types:

* **`<name-or-tag>` (Select):** Restricts scanning exclusively to the specified catalogers or language/OS tags.
* **`+<name>` (Add):** Keeps the default catalogers and enables additional catalogers that are disabled by default.
* **`-<name-or-tag>` (Remove):** Keeps the default catalogers except for the excluded catalogers or tags.

#### Scope-Based Cataloger Rules (`--fetch-oci-attestations`)

When `--fetch-oci-attestations` is enabled and an image does not provide a full `all`-scope attestation, the operator runs Syft to generate the `all`-scope SBOM. You can customize which catalogers Syft uses based on the scopes of the OCI attestations already found on that image via `--syft-catalogers-scope-rules` (`SBOM_SYFT_CATALOGERS_SCOPE_RULES` / YAML `syftCatalogersScopeRules`) using the format `<scope-pattern>:<catalogers>`:

* **Matching semantics:** `<scope-pattern>` is matched using case-insensitive substring matching (`strings.Contains`) against each attestation scope on the image (so avoid overly short patterns like `a`, which would match both `application` and `infra`).
* **Precedence & evaluation order:** Rules are evaluated in the order they are configured. The **first matching rule wins** for the entire image and **fully overrides** `--syft-catalogers` (no merge).
* **Fallback:** Apply `--syft-catalogers` if set or do a full default Syft scan.
* **Partial `all`-scope SBOMs:** Note that when catalogers are restricted (via `--syft-catalogers` or a matching scope rule), the resulting `all`-scope SBOM generated by Syft is intentionally partial (containing only components discovered by the selected catalogers, such as OS packages).

#### Configuration Examples

##### 1. Excluding Slow or Unwanted Catalogers from Defaults
To use all default catalogers while skipping deep Java archive inspection and binary classification:

```yaml
# Environment variable
SBOM_SYFT_CATALOGERS: "-java-archive-cataloger,-binary-classifier-cataloger"

# Or via CLI flag
--syft-catalogers="-java-archive-cataloger,-binary-classifier-cataloger"
```

##### 2. Restricting Scans to OS Packages and Go Binaries Only
To speed up scans in clusters running only Go microservices on Alpine/Debian base images:

```yaml
SBOM_SYFT_CATALOGERS: "alpine,debian,golang"
```

##### 3. Enabling Optional Catalogers Alongside Defaults
To keep all default catalogers and additionally discover nested SBOM files inside container images:

```yaml
SBOM_SYFT_CATALOGERS: "+sbom-cataloger"
```

##### 4. Selecting OS Catalogers When an `application` Attestation Scope Is Present
To scan only OS packages (`os,alpine`) when an image already provides an `application`-scoped OCI attestation, and `golang` when an `infra` attestation is present:

```yaml
# In YAML config file (recommended for multiple rules)
syftCatalogersScopeRules:
  - "application:os,alpine"
  - "infra:golang"

# Or via Environment Variable / CLI flag
SBOM_SYFT_CATALOGERS_SCOPE_RULES: "application:os,alpine,infra:golang"
```

#### Family / Alias Matrix

| Family | Canonical alias | Aliases | Version-aware? | Default source |
|--------|----------------|---------|----------------|----------------|
| CycloneDX JSON | `cyclonedxjson` | — | Yes | Bundled Syft |
| CycloneDX XML | `cyclonedxxml` | `cyclonedx`, `cyclone` | Yes | Bundled Syft |
| SPDX JSON | `spdxjson` | — | Yes | Bundled Syft |
| SPDX Tag-Value | `spdxtagvalue` | `spdx`, `spdxtv` | Yes | Bundled Syft |
| Syft JSON | `json`, `syftjson` | — | No | — |
| Plain output | `text`, `table` | — | No | — |
| GitHub | `github`, `githubjson` | — | No | — |

Exact supported revisions and defaults come from the Syft version bundled in each operator release. Run `sbom-operator --help` to see the authoritative values for the installed binary.

#### Usage Examples

**CLI flag (explicit CycloneDX 1.3 JSON):**
```bash
sbom-operator --format=cyclonedxjson --format-version=1.3
```

**Environment variable (SPDX 2.3):**
```bash
export SBOM_FORMAT_VERSION=2.3
sbom-operator --format=spdxjson
```

**Helm YAML:**
```yaml
args:
  format: cyclonedxxml
  formatVersion: "1.5"
```

#### Invalid Combinations

Starting the operator with a version not supported by the selected family produces a hard `Fatal` error **before** any Kubernetes runtime initialization. The error includes the requested family, rejected version, and the versions supported by the bundled Syft release.

#### Unknown Format Fallback

An unknown format name (not in the alias matrix) with an omitted or whitespace-only `format-version` delegates to Syft's default JSON encoder, preserving backward compatibility with custom format strings:
```bash
sbom-operator --format=custom-format --format-version=""
```

When an unknown format is paired with a version-like string (e.g. `--format-version=1.2`), the version is resolved to its family (CycloneDX 1.2 → `cyclonedxjson`) and the operator logs the concrete effective version at startup.


### Example Helm-Config

```yaml
args:
  targets: git
  git-author-email: XXX
  git-author-name: XXX
  git-repository: https://github.com/XXX/XXX
  git-path: dev-cluster/sboms
  verbosity: debug
  cron: "0 30 * * * *"

envVars:
  - name: SBOM_GIT_ACCESS_TOKEN
    valueFrom:
      secretKeyRef:
        name: "sbom-operator"
        key: "accessToken"
```

## Analysis-Trigger

### Cron

With the `cron` flag set, the operator runs with a specified interval and checks for changed images in your cluster.
All options from [github.com/robfig/cron](https://github.com/robfig/cron) are allowed as cron-syntax.

### Real-Time

When you omit the `cron` flag, the operator uses a Cache-Informer to process changed pods immediately. In this mode there's also
a one-time analysis at startup to sync the targets with the actual cluster-state.

### Restrict to namespaces

By default the operator needs cluster-wide permissions: the informer lists and watches pods in all namespaces, and with
`namespace-label-selector` it also lists namespaces. If you only have access to specific namespaces, set `namespaces`:

```yaml
namespaces:
  - team-a
  - team-b
```

The operator starts one pod informer per namespace (informer mode) or lists the pods of these namespaces (cron mode).
It does not call the namespaces API. A `Role` and `RoleBinding` in each namespace are needed for namespaced resources:

| Resource | Verbs | Needed for |
| --- | --- | --- |
| `pods` | `get`, `list`, `watch`, `update` | Image discovery and the processed-annotation (`watch` only in informer mode) |
| `secrets` | `get` | Image-Pull-Secrets (also in the operator namespace for `fallback-pull-secret`) |
| `replicasets` (`apps`) | `get` | Release timestamp of the Dependency-Track target (optional, falls back to the pod time) |

In addition, a cluster-scoped `ClusterRole` and `ClusterRoleBinding` must allow `get` on `nodes`; the operator reads the assigned node's OS and architecture before scanning each pod. Pods with an unknown platform are not scanned, and incomplete inventories prevent orphan cleanup.

At startup the operator checks every configured namespace and exits with a clear error otherwise, instead of retrying
forbidden requests: pods must be listable, and in informer mode watchable; the `update` permission on pods is verified with a
`SelfSubjectAccessReview` (skipped with a warning if the operator may not create reviews). If the operator can also read
namespaces, a namespace that does not exist (typo) is reported, too. In cron mode the check runs at startup and before every
run; if it fails, the run is skipped, so that a namespace that can not be listed does not look like a namespace without pods.
The `configmap` target lists ConfigMaps cluster-wide and cannot be used with namespace-only permissions.

Pull secrets are read from the pods' `imagePullSecrets`. Secrets of a `ServiceAccount` are already copied into the pod spec
by Kubernetes, so no permission on `serviceaccounts` is needed.

> **Empty inventory:** The orphan cleanup works on what the operator sees. If it sees no pods in a configured namespace (wrong
> name together with cluster-wide permissions, revoked permissions after the start, a namespace that was deleted), everything
> in the target that belongs to it is removed or deactivated. Check the namespace names, and disable the cleanup
> (`delete-orphan-images=false`, without `dtrack-manage-project-active-status`) if the target must never lose data.

> **Several operators with a shared target:** The orphan cleanup (`delete-orphan-images` and
> `dtrack-manage-project-active-status`) removes or deactivates everything in the target that is not running in the
> namespaces of the operator. If several operator instances, each with its own `namespaces`, write into the same
> Dependency-Track instance or Git path with the same `kubernetes-cluster-id`, they remove each other's projects and
> files. Use a different `kubernetes-cluster-id` (or target path) per instance, or disable the cleanup.


### AWS ECR (IRSA / Pod Identity)

When images are hosted in private AWS Elastic Container Registry
(`*.dkr.ecr.*.amazonaws.com`) and no pull secrets are configured on the
pod, sbom-operator automatically obtains a registry token via the AWS
SDK default credentials chain. IRSA, EKS Pod Identity, and EC2 instance
roles are all supported transparently. The required IAM permission for
the operator's role is `ecr:GetAuthorizationToken`. For successful image
layer pulls, the role also needs `ecr:BatchGetImage` and
`ecr:GetDownloadUrlForLayer` on the relevant repositories.

ECR Public (`public.ecr.aws/*`) and cross-account ECR via assume-role are
not supported by this auto-detection. Use `--fallback-pull-secret` for
those scenarios.

## Targets

It is possible to store the generated SBOMs to multiple targets. All targets use Syft. Images no longer present in the cluster are removed only if orphan deletion is enabled (the OCI target does not remove them).

SBOMs are keyed by image ID and the verified platform of each running container, which can differ from its node's architecture. Existing pod annotations without a platform are rescanned. Git stores variants below `_platform/<os>/<arch>[/<variant>]`, OCI uses a platform-specific tag, and ConfigMaps record a platform annotation. Legacy Git files and ConfigMaps without a platform are not automatically removed.

Only currently running containers, including running init and ephemeral containers, are counted as active; waiting and terminated containers are not. Missing status for a scheduled pod or a running container without an image ID makes the inventory incomplete and prevents orphan cleanup.
In informer mode, a container stopping triggers reconciliation even when another container in the same pod uses the same image ID. Cleanup still requires a complete, verified inventory and the relevant cleanup setting.

Every running container requires verified runtime config evidence, including when its image ID identifies a platform-specific manifest. Node architecture alone is not used to select a running manifest. Missing evidence, unknown platform metadata or nested indexes leave the container unprocessed and prevent orphan cleanup.

Runtime config evidence is currently accepted only for kubelet `v1.37.1+k3s1` with `containerd://2.3.4-k3s1`, where a canonical config digest was observed in the running container's `status.image` and checked against node-local runtime metadata. The operator validates it against every manifest in the pinned index using the image's registry credentials; it must uniquely identify a manifest with the node's OS. The verified image architecture may differ from the node's, including when emulation is used. Nested indexes, unknown platform descriptors, duplicate config matches and ambiguous manifests for the same platform are rejected. An index with multiple variants of one architecture is rejected if any of those variants is unspecified. A unique variant is represented without its variant suffix when the node does not specify one; otherwise distinct verified variants remain separate. Missing evidence or other runtime versions leave affected images unprocessed rather than inheriting another pod's result. Runtime upgrades require revalidation before this evidence can be trusted again. Processed annotations include the observed config digest, so older annotations are rescanned. This behavior has local test coverage but has not been validated end-to-end in the cluster.

An optional **experimental** node-agent evidence path is disabled by default. With all four `node-evidence-agent-*` settings supplied, the operator discovers the one ready pod labelled `app.kubernetes.io/name=sbom-node-agent` on the workload's node and connects on port 9443 using mutual TLS. The agent's server certificate must be valid for that exact Kubernetes node name; the agent requires a CA-verified operator certificate with its configured URI identity. The operator rechecks the pod UID, node, running container ID and image ID before using the response and before writing an annotation. The returned digest must still pass the registry verification described above. Missing agents or evidence leave affected images unprocessed and prevent orphan cleanup.

The experimental `cmd/sbom-node-proxy` reads the local containerd Unix socket in the `k8s.io` namespace and exposes only a bounded HTTP endpoint over a pod-private Unix socket. The agent container mounts that shared socket directory read-only and never mounts the host containerd socket. The proxy runs as UID 65532 with primary GID 0 to connect to the observed `root:root` mode-0660 socket; it drops all capabilities, forbids privilege escalation and has a read-only root filesystem. It uses the pod's `fsGroup` to assign the private evidence socket to the agent's GID and fails startup if that group or mode cannot be verified. This reduces which component is exposed to the host socket, but it does **not** make the proxy low privilege: a compromised proxy process can still issue arbitrary containerd API calls over its socket, which is effectively node-level control. Do not deploy it without an independent review of that residual risk and hostPath access. A production DaemonSet must include every intended node, including nodes with scheduling restrictions, and requires independently reviewed isolation, network controls, least-privilege certificate issuance and a unique node-bound server key per node. A shared node certificate/key would allow one node to impersonate another. Agent discovery requires pod-list permission in the agent namespace. Both sides reload credentials and CA files for new TLS connections; if using Kubernetes `podCertificate` projections, configure the same credential bundle path for the certificate and key so each is read atomically. No DaemonSet, certificate provisioner or component has been deployed.

For local packaging experiments, `make node-agent-build` cross-compiles the agent and proxy as static Linux binaries for AMD64 and ARM64. Build one local image per platform using the corresponding binary-only context, for example:

```sh
docker build --platform linux/arm64 -f deploy/node-agent/Dockerfile -t sbom-node-agent:local-arm64 .tmp/node-agent/linux_arm64
```

The scratch image runs as UID/GID 65532 by default and contains no CA bundle: the API and mTLS trust roots must be mounted explicitly. The DaemonSet template gives GID 0 only to the proxy container so it can connect to the host socket's observed `root:root` mode `0660`; the agent container has neither this group nor the host socket mount. The proxy's group-0 socket access still enables node-level control if the proxy is compromised. The image is not published, signed or independently reviewed; neither this build nor its tag is suitable for deployment.

By default the agent client verifies a node-name DNS SAN. An alternative **experimental, not deployment-ready** pod identity mode is selected only when all three `node-evidence-agent-service-account`, `node-evidence-agent-daemonset` and `node-evidence-agent-cluster-domain` settings are supplied, in addition to the agent TLS settings. The agent must also be started with `--identity-namespace`, `--identity-service-account`, `--identity-pod` and `--identity-pod-uid`. It uses its in-cluster credentials to request a short-lived token bound to its pod, with an audience derived from its server certificate public key. The operator verifies the pod-name DNS SAN and reviews the token for that connection's public-key audience, then checks the live pod, node, service account and DaemonSet identities. Rotation between certificate loading and token creation fails closed and is retried later. Local tests exercise certificate and CA rotation and a mismatched token audience using a simulated Kubernetes API; actual certificate projection and rotation in the cluster remain unverified.

This mode is unsafe without separately enforced controls, which are **not installed or verified here**. `deploy/node-agent/tokenrequest-policy.yaml` is an optional, unapplied example for the `security/sbom-node-agent` service account: it requires that account's token requests to target that account and the authenticated requesting pod, with a single key-derived audience and a 600-second lifetime. It also denies other callers requesting an evidence audience for that account, while leaving ordinary kubelet-projected API tokens outside its scope. Adapt its explicit identity if necessary. A server-side dry run validates the manifest shape but does not establish that the policy is enforced or that its CEL expressions work for real requests. Test allowed, cross-pod, other-caller, kubelet-projected, missing-claim and wrong-audience requests in isolation before enabling it.

Restrict all `serviceaccounts/token` grants for the dedicated service account and enforce the admission policy; otherwise agents or other authorized callers can obtain tokens for another pod using the same account. `deploy/node-agent/tokenrequest-rbac.yaml` is an unapplied example for the same identity; **do not grant it before the policy and other controls are enforced**. It disables automatic token mounting, so the agent workload must explicitly project an API token, API CA and namespace at the paths used by in-cluster configuration. Restrict who can create or modify agent pods, their service account, DaemonSet, certificate requests and the signer; an owner reference alone does not prove controller creation. The signer and its CA must enforce the pod DNS identity and authorized operator client URI. Kubernetes audit policy must exclude both TokenReview request bodies and TokenRequest response bodies, and any proxies or debugging tools must not log them. TokenReview and TokenRequest are made for each evidence request, so API load and availability also require evaluation. The token exchange uses per-request private client-go logging and fails closed if that cannot be established.

`deploy/node-agent/operator-identity-rbac.yaml` is an unapplied example of the operator permissions needed for this identity mode: pod discovery, reads of the named agent service account and DaemonSet, and TokenReview creation. It assumes the standard deployment's `default/sbom-operator` service account, a `security` agent namespace and `sbom-node-agent` resource names. Adapt the binding subjects and names for the actual deployment; the operator additionally needs node `get`, already present in `deploy/standard/rbac.yaml`. TokenReview is cluster-scoped and can validate other bearer tokens, so limit access to the operator and protect audit logs. Server-side dry runs do not establish effective RBAC or safe deployment.

`deploy/node-agent/daemonset.yaml.tmpl` is an incomplete design template, not an installable manifest. Its placeholders require a reviewed image index digest, pod certificate signer, client trust root and URI, namespace, and actual node socket path. The identity policy and RBAC examples hard-code `security`; an isolated test namespace needs corresponding separately reviewed policy and binding changes. The example tolerations cover the observed control-plane, media and arc-runner taints, but node coverage must be verified against the actual cluster, including worker3. Only the proxy mounts the host containerd socket. The proxy container uses GID 0 to connect to the observed socket permissions, while the agent receives only a pod-local read-only evidence socket; compromise of the proxy still grants broad containerd control. Replacing a bind-mounted socket may require a proxy restart. The readiness probes check that the containerd API and proxy/listener respond; the agent probe also checks that the current TLS files load and the server certificate is within its validity period. They do not verify certificate trust or identity, Kubernetes identity or token issuance. Certificate volume permissions, rotation, resource limits and network restrictions must also be tested before deployment.

If considering `RafPe/pod-certificate-signer` v3.2.1, its default DNS SANs include a Service-form name based on the pod name, without verifying Service membership. `deploy/node-agent/signer-admission.yaml.tmpl` is an **unapplied design** that requires pod-only DNS SANs for every request to a dedicated signer and restricts requests to the configured agent and operator accounts. The corresponding agent template requests that SAN; the operator projection must request the client EKU and service-account URI required by the policy. Configure the signer to reject unverified identities, require namespaced identities and disable fallback to pod annotations; protect these settings, the policy, bindings, signer and service accounts from modification. Restrict which workloads can use those accounts: their names alone do not prove controller ownership. Test actual admission, issuance, denial, trust distribution and rotation before considering this mitigation effective.

`deploy/node-agent/operator-projection.yaml.tmpl` sketches the matching operator Pod volumes; it is not an installable resource. Mount the identity bundle and selected trust bundle into the operator, and configure its node-evidence client flags with those paths. The agent's required client URI must be the operator service-account SPIFFE URI produced by the signer, using the same cluster domain and namespace. Only independently authorized controllers should be able to modify the selected trust bundle and its labels; verify CA rotation and volume permissions in staging.

The signer's v3.2.1 release workflow also allows a privileged workflow dispatcher to select a ref without the guarded release workflow's main-branch check. A signature alone does not establish that an image was built from the intended source. This upstream issue is **not fixed here**: do not deploy the signer unless its exact image and source provenance can be independently verified and the remaining release-chain risk is addressed. No signer image or chart has been approved for deployment.

For the v3.2.1 index digest `sha256:760cb12de93752e44a7eab0f837a33aeede25d7c664530bafe328deefa46fcea`, cosign v3.1.3 verified the signature against the exact `RafPe/pod-certificate-signer/.github/workflows/release-image.yml@refs/heads/main` identity, GitHub Actions OIDC issuer and workflow commit claim `c9cedbe0cfcc183db2214cadc44dac00c60b950d`. Its transparency log timestamp was 2026-12-10 08:17:36 UTC. A GitHub attestation lookup returned HTTP 404 and an OCI bundle lookup found no SLSA bundle, but the signed index itself includes BuildKit SLSA v1 provenance statements for both platforms. The index, attestation manifests and provenance blobs were checked against their SHA-256 digests; the statements name the respective platform manifests and claim the above source revision and release run. The build used a local context, so those claims and the signature do not independently prove its contents matched that revision.

The public [release image job log](https://github.com/RafPe/pod-certificate-signer/actions/runs/48497517606/job/148992774472) records a checkout of tag `v3.2.1` at commit `c9cedbe0cfcc183db2214cadc44dac00c60b950d`, a build using the local checkout as context, and the same index digest being pushed and passed to cosign. This is corroborating log evidence for that particular release, not independently authenticated build provenance or proof that the build inputs were unchanged.

Looking up an issued `PodCertificateRequest` on each connection is not a durable substitute: upstream Kubernetes 1.37.1 cleans requests after 15 minutes, potentially before the certificate expires. Do not disable certificate identity verification or enable unverified signer identities as a workaround. No DaemonSet, issuer configuration, enforced admission controls, independent review of the complete deployment, or end-to-end staging verification is included yet.

An alternative **experimental** SSH evidence path is disabled by default and cannot be configured together with the agent. When all four `node-evidence-ssh-*` settings are supplied, it can request a container config digest from a restricted, root-owned node helper (`cmd/sbom-node-evidence`) if `status.image` does not contain one. It verifies the SSH host key against the supplied known-hosts file, connects only to explicitly mapped nodes, and rechecks the pod UID, node, running container ID and image ID before using the response and before writing an annotation. The returned digest must still pass the registry verification described above. If SSH fails or runtime metadata is missing, only images whose platform can otherwise be verified are processed; any unverified running image prevents orphan cleanup.

The helper is invoked per request, not as a persistent node agent, but it runs with privileged access to containerd and receives runtime metadata that can include secrets. It returns only a validated digest and does not print the metadata. Before any deployment, independently review and install the helper and its dependencies as root-owned, non-writable files; restrict a dedicated SSH identity to this forced command with forwarding, interactive shells and environment injection disabled; restrict sudo to that helper; pin node host keys; limit network access; and protect and rotate the key. Access to an unrestricted `sudo k3s ctr` or the containerd socket is effectively node-root access and must not be granted to the operator. This experimental path has only been tested locally, not deployed or independently security-reviewed.

### Dependency Track

#### Dependency Track Parameter

| Parameter | Required | Default | Description |
|-----------|----------|---------|-------------|
| `dtrack-base-url` | `true` when `dtrack` target is used | `""` | Dependency-Track base URL, e.g. 'https://dtrack.example.com' |
| `dtrack-api-key` | `true` when `dtrack` target is used, unless `dtrack-wif-token-file` is set | `""` | Dependency-Track API key |
| `dtrack-wif-token-file` | `false` | `""` | Path of a projected service account token. Enables [workload identity federation](#dependency-track-workload-identity-federation) instead of an API key |
| `dtrack-wif-provider` | `true` when `dtrack-wif-token-file` is provided | `""` | Name of the workload identity provider in Dependency-Track |
| `dtrack-wif-service-account` | `true` when `dtrack-wif-token-file` is provided | `""` | Name of the Dependency-Track service account the token is exchanged for |
| `dtrack-wif-jwt-header` | `false` | `""` | Also send the workload identity token in this request header on every request, e.g. `x-workload-token` for a proxy in front of Dependency-Track that validates it |
| `dtrack-label-tag-matcher` | `false` | `""` | Dependency-Track Pod-Label-Tag matcher regex |
| `dtrack-ca-cert-file` | `false` | `""` | CA-Certificate filepath when using mTLS to connect to dtrack |
| `dtrack-client-cert-file` | `true` when `dtrack-ca-cert-file` is provided | `""` | Client-Certificate filepath when using mTLS to connect to dtrack |
| `dtrack-client-key-file` | `true` when `dtrack-ca-cert-file` is provided | `""` | Client-Key filepath when using mTLS to connect to dtrack |
| `dtrack-default-parent-project` | `false` | `""` | The default parent project that should be used, as UUID, `name` or `name:version` (see [below](#default-parent-project)). This is overwritten in case a parent project annotation is set and found |
| `dtrack-use-short-name` | `false` | `""` | Use short image name (without registry) for project names |
| `dtrack-templated-project-name` | `false` | `""` | The (default) project name using a go template. |
| `dtrack-templated-tags` | `false` | `[]` | Additional project tags using go templates, see [Templated tags](#templated-tags). |
| `dtrack-kubernetes-cluster-id-mode`| `false`| `"tag"` | Mode for using the kubernetes-cluster-id. Options: `"tag"` (adds cluster ID as a project tag) or `"prefix"` (prefixes the project name with the cluster ID). `"tag-namespace"` (Adds cluster ID and namespace as project tag, like `<kubernetes-cluster-id>/<cluster-namespace>`. Needed for a multi-namespace, multi-cluster setup, where the namespace in different clusters are same) |
| `dtrack-parent-project-annotation-key` | `false` | `""` | Kubernetes pod annotation key to set parent project automatically, e.g. "my.pod.annotation" |
| `dtrack-project-name-annotation-key` | `false` | `""` | Kubernetes pod annotation key to set custom dtrack project name automatically, e.g. "my.pod.annotation" |
| `dtrack-manage-project-active-status` | `true` when enabled without parent config | `false` | Manage project active status based on running pods. Orphans are deactivated instead of deleted (takes precedence over `delete-orphan-images`). Requires a parent project. |
| `kubernetes-cluster-id` | `false` | `"default"` | Kubernetes Cluster ID (to be used in Dependency-Track or Job-Images) |
| `dtrack-deployment-gap-tolerance` | `false` | `"2m"` | Maximum gap between the end of a closed deployment interval and the start of a new pod for the project to *continue* that interval instead of recording a redeployment (pod restarts, Recreate rollouts, node drains). `0s` disables merging. A different image for the same project version always starts a new interval, regardless of this value. Only relevant with `dtrack-deployment-history`. |
| `dtrack-deployment-history` | `false` | `false` | Track deployment timestamps as ISO-8601-1:2019 intervals in Dependency-Track project properties and retain a persistent `deployed-stage=<stage>` tag on projects to record which stages were active at any point in time (useful for quick API v2 retrieval). |

Each image in the cluster is created as project with the full-image name (registry and image-path without tag) and the image-tag as project-version.
When there's no image-tag, but a digest, the digest is used as project-version.
The operator creates a project with ownership and platform tags before uploading a BOM to its UUID; it refuses to overwrite an existing project without matching ownership, image, platform, cluster and parent. It marks the project as uploaded only after the Dependency-Track event reports `COMPLETED`; pending, failed and unknown statuses leave the pod eligible for retry. This requires an event-token API that returns workflow status, as verified with Dependency-Track 5.2.3; servers returning only a processing boolean cannot confirm an upload. A failed event may reflect a subsequent analysis workflow rather than the import itself; retries use exponential backoff capped at six hours and can therefore re-upload an already imported BOM. Pending tokens and backoff are held in memory and are lost on restart; tokens are discarded after 24 hours. Existing legacy projects without platform tags are not adopted or automatically deleted. Dependency-Track only accepts CycloneDX, so `--format` must be `cyclonedx` (or `cyclone`, `cyclonedxxml`, `cyclonedxjson`, or a CycloneDX `--format-version`).

Each project version includes the original version, a SHA-256 hash of the image ID and the platform. This keeps simultaneous digests and architectures separate, including when a project-name template or annotation is configured. A non-empty cluster ID and a `tag`, `tag-namespace` or `prefix` mode are required. The API key must be permitted to create, read and update projects and upload BOMs.

For platform-specific projects, pod labels and templated tags cannot use the reserved keys `kubernetes-cluster`, `sbom-operator`, `sbom-operator-uploaded`, `raw-image-id`, `platform`, `sbom-scope`, `namespace` or `deployed-stage`; conflicting tags are skipped with a warning. Existing uploaded projects with missing, invalid or conflicting image and platform tags cause inventory loading to fail rather than risk incorrect cleanup. Inspect and correct such tags explicitly; the operator does not guess which value is authoritative.

The project name and version do not include the cluster or parent. If another cluster or parent already owns the same name and version, the ownership check rejects the upload rather than sharing or changing that project. Use distinct project names for those scopes.

> **Upgrade note:** earlier versions started with any `--format` and then failed every upload of a non-CycloneDX SBOM to Dependency-Track, retrying forever. They now refuse to start instead. `--format` applies to all targets, so when `git`, `oci` or `configmap` run next to `dtrack`, they get CycloneDX as well.

#### Dependency-Track workload identity federation

Instead of a long-lived API key, the operator can authenticate with its Kubernetes service account token
([workload identity federation](https://dependencytrack.github.io/docs/next/guides/administration/configuring-workload-identity-federation/),
Dependency-Track 5.2.0 or newer). The operator reads a projected service account token and exchanges it at
`/api/v2/oauth/token` for a Dependency-Track session, which it sends as `Authorization: Bearer`. The session is reused
for all operations (uploading SBOMs, loading projects, removing orphans) until shortly before it expires (`expires_in` of
the token response); then the operator reads the token file again and exchanges a new one. If Dependency-Track rejects
the session with `401`, the next operation exchanges a new one.

The session lifetime is configured in Dependency-Track and is a trade-off: a shorter lifetime means removing the
binding takes effect sooner, at the cost of more exchanges. To cut off the operator immediately, suspend its
Dependency-Track service account; this ends its existing sessions.

In Dependency-Track, create:

- a workload identity provider for the cluster's service account issuer, with a dedicated audience such as `dependency-track`
(use discovery or a JWKS URL if the issuer is publicly reachable, otherwise paste the cluster's JWK Set from `kubectl get --raw /openid/v1/jwks`),
- a service account with the permissions the operator needs (the same ones an API-key team would get),
- a binding of that service account to the subject `system:serviceaccount:<operator-namespace>:<operator-service-account>`.

Then configure the operator with a projected token for that audience, for example with the Helm chart:

```yaml
args:
  dtrack-base-url: https://dtrack.example.com
  dtrack-wif-token-file: /var/run/secrets/dependency-track/token
  dtrack-wif-provider: kubernetes
  dtrack-wif-service-account: sbom-operator
extraVolumes:
  - name: dependency-track-token
    projected:
      sources:
        - serviceAccountToken:
            audience: dependency-track
            expirationSeconds: 600
            path: token
extraVolumeMounts:
  - name: dependency-track-token
    mountPath: /var/run/secrets/dependency-track
    readOnly: true
```

---
### Project Name & Version Resolution (Templating & Annotations)

Project naming supports [GO templates](https://pkg.go.dev/text/template), including [Sprig functions](https://coveooss.github.io/gotemplate/docs/functions_reference/sprig-regex/).

For the Dependency-Track target, the operator resolves the project name and version (`<name>:<version>`) using a **4-stage enrichment pipeline**. Each stage has access to the resolved name and version from the previous stage via `{{.PredefinedName}}` and `{{.PredefinedVersion}}`.

#### Resolution Hierarchy (Lowest to Highest Priority)

1. **Image Fallback (Default):**
   Extracts the repository name (or short name if `--dtrack-use-short-name` is enabled) and image tag/digest.
2. **Global Cluster Template (`--dtrack-templated-project-name` / `SBOM_DTRACK_TEMPLATED_PROJECT_NAME`):**
   If configured, evaluates a Go `text/template` across all images in the cluster.
3. **Pod-Wide Annotation (`--dtrack-project-name-annotation-key`):**
   Evaluates the annotation `<annotation-key>` on the Pod. Applies to all containers in the Pod unless overridden by a container-specific annotation.
4. **Container-Specific Annotation (`<annotation-key>/<container-name>`):**
   Evaluates the annotation targeting a specific container within the Pod. **Always takes precedence** over the pod-wide annotation.

> **Note:** Both the global cluster configuration and the pod annotations support Go [`text/template`](https://pkg.go.dev/text/template) syntax and expect the rendered output in the format `<project-name>:<project-version>`. If a stage fails to parse or evaluates to an empty string, the operator safely falls back to the result of the previous stage.

> **Note:** In case no `version` is defined at all, it falls back to version `latest`

---
 
#### Available Template Fields (`TemplateData`)

The following fields are available in `--dtrack-templated-project-name`, `--dtrack-templated-tags` and pod annotations:

| Field | Type | Description | Example |
| :--- | :--- | :--- | :--- |
| `.PredefinedName` | `string` | The project name resolved by the preceding stage in the hierarchy. | `eu-prod-order-service` |
| `.PredefinedVersion` | `string` | The project version resolved by the preceding stage in the hierarchy. | `1.4.2` |
| `.Namespace` | `string` | The Kubernetes namespace of the scanned Pod. | `production` |
| `.ShortName` | `string` | The short image name without registry or repository path. | `order-service` |
| `.Repository` | `string` | The full image repository path (excluding tag/digest). | `ghcr.io/my-org/order-service` |
| `.ImageName` | `string` | The full image reference as specified in the Pod spec. | `ghcr.io/my-org/order-service:1.4.2` |
| `.ImageId` | `string` | The resolved image digest reference. | `ghcr.io/my-org/order-service@sha256:...` |
| `.Tag` | `string` | The image tag (or digest if deployed purely by digest). | `1.4.2` |
| `.Digest` | `string` | The image digest (empty if not present). | `sha256:...` |
| `.ContainerNames` | `[]string` | Slice of container names sharing the image in the Pod. | `["order-api", "migrations"]` |
| `.SbomScope` | `string` | The scope of the processed SBOM attestation. | `all` |

---

#### Configuration Examples

##### 1. Enforcing a Cluster-Wide Naming Convention
To prefix every project in Dependency-Track with its Kubernetes namespace while keeping the original image version:

```yaml
# Operator configuration (CLI flag or Environment Variable)
SBOM_DTRACK_USE_SHORT_NAME: "true"
SBOM_DTRACK_TEMPLATE_PROJECT_NAME: "{{.Namespace}}-{{.ShortName}}:{{.PredefinedVersion}}"
```
*Result for `ghcr.io/my-org/order-service:1.4.2` in namespace `payment`:*
`payment-order-service` (Version: `1.4.2`)

##### 2. Overriding Only the Version via Pod Annotation (Chaining)
Because `.PredefinedName` holds the result of the global cluster template, a Pod can override **only** the version via annotation while preserving the global naming convention:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: order-service
  namespace: payment
  annotations:
    # Keeps "payment-order-service" from the global template, but overrides version
    dtrack.project.name: "{{.PredefinedName}}:2026.10-release"
```
*Result:* `payment-order-service` (Version: `2026.10-release`)

##### 3. Pod-Wide Default with Container-Specific Override
In multi-container Pods, you can combine a pod-wide annotation with a container-specific annotation (`<key>/<container-name>`). The container-specific annotation always takes precedence for that container:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: checkout-pod
  namespace: shop
  annotations:
    # Default for all containers in this Pod
    dtrack.project.name: "shop-checkout-default:{{.Tag}}"
    # Override specifically for the "checkout-api" container
    dtrack.project.name/checkout-api: "shop-checkout-backend:2.1.0"
spec:
  containers:
    - name: checkout-api
      image: ghcr.io/my-org/checkout:2.1.0
    - name: envoy-sidecar
      image: envoyproxy/envoy:v1.29.0
```
*Result for `checkout-api`:* `shop-checkout-backend` (Version: `2.1.0`)
*Result for `envoy-sidecar`:* `shop-checkout-default` (Version: `v1.29.0`)
---

#### Templated tags

`dtrack-templated-tags` adds a tag to the project for each template, rendered with the [template fields](#available-template-fields-templatedata). Empty results are skipped. Tags are only added, never removed: with one project per digest (`--dtrack-templated-project-name "{{.ImageId}}"`), the project collects every image tag the digest was deployed with. Templates are comma-separated: use backquotes for string literals (``{{trimPrefix `v` .Tag}}``).

```yaml
SBOM_DTRACK_TEMPLATED_TAGS: "image-tag={{.Tag}}"
```
*Result for `ghcr.io/my-org/order-service:1.4.2`:* tag `image-tag=1.4.2`

#### Default parent project

`dtrack-default-parent-project` accepts a UUID, a project `name`, or `name:version`. 

- The name is looked up in the whole hierarchy. For a project `my-cluster` below `clusters`, set `my-cluster` (not `clusters/my-cluster`).
- If the project is missing, not accessible or ambiguous, nothing is uploaded and the image is retried later.
- The name lookup needs the `VIEW_PORTFOLIO` permission, and access to the project if portfolio access control is enabled.

#### Setting parent project at Dependency Track automatically:

The key at kubernetes has to be suffixed with the container name the parent project is for. e.g. `my.parent.project/my-nginx`.
The value for the parent project annotation at the specific Pod is written in the format of `project:version` or just `project`. The version is optional: collection projects (parents that only aggregate children) usually do not carry a version, so a bare name like `MyParentProject` is sufficient. If a version is provided, e.g. `MyParentProject:1.0`, the parent project is matched by name and version.

> [!IMPORTANT]
> The suffix regarding container name must not be added to the config value and must not include `/`. e.g. `my.parent.project`

---

#### Project active/inactive lifecycle management

When `--dtrack-manage-project-active-status` is enabled, the operator manages project active state in Dependency Track:

- **Running version**: set `Active=true`; the operator does not change `IsLatest` because other platform or digest versions can run concurrently.
- **Sibling versions** are not automatically deactivated when another version is scanned.
- **Orphaned projects** (no longer running in any cluster): deactivated instead of deleted, preserving version history. The global `--delete-orphan-images` flag is bypassed for dtrack when this is active; if both flags are set, the operator logs a warning at startup.
- **Rollback**: when a pod rolls back to a previously deployed image with a matching digest, the inactive project is reactivated without re-uploading the BOM.

A parent project is required — either `--dtrack-parent-project-annotation-key` or `--dtrack-default-parent-project`. In multi-cluster tag mode, the current cluster's tag is removed first and the project is only deactivated if no other clusters are still using it.

> **Note:** Project deactivation and tag cleanup use the `PATCH /api/v1/project/{uuid}` endpoint, which requires **Dependency-Track 4.8 or newer**. `--dtrack-deployment-history` is opt-in (`false` by default).

---

#### Example Pod Annotation:
```yaml
apiVersion: v1
kind: Pod
metadata:
  annotations:
    my.parent.project/my-nginx: MyParentProject
    my.project.name/my-nginx: MyNginxProject:1.0
    my.parent.project/my-sidecar: MyOtherParentProject
    my.project.name/my-sidecar: MySidecarProject:1.0.1
spec:
  containers:
    - image: nginx:latest
      name: my-nginx
    ...
    - image: some-other-image:latest
      name: my-sidecar
    ...
...
```
---

#### sbom-operator config:
```bash
--dtrack-parent-project-annotation-key=my.parent.project
--dtrack-project-name-annotation-key=my.project.name
```
---

### Deployment Timestamp Tracking

When `--dtrack-deployment-history` (`SBOM_DTRACK_DEPLOYMENT_HISTORY=true`) is enabled, the SBOM Operator automatically tracks deployment intervals for projects in Dependency-Track by maintaining ISO-8601-1:2019 time intervals as **Project Properties** inside the `deployment-timestamp` property group and retaining a persistent `deployed-stage=<stage>` tag on the project.

#### Purpose

KPI calculations like Mean Time to Remediation (MTTR) or SLA compliance can be done using that data.
 
#### How It Works

1. **Active Deployments (`start/..`) & Persistent Stage Tag:**
   When an SBOM is processed for an active image in a Kubernetes cluster (or namespace), the operator attaches a persistent `deployed-stage=<stage>` tag and ensures a deployment property exists. If a deployment is newly seen (or re-deployed after a previous interval was closed), an open-ended ISO-8601 time interval (e.g., `2026-10-30T18:00:00Z/..`) is created or appended.
2. **Orphan Cleanup & Deactivation (`start/end`):**
   When pods or namespaces scale down and an image is no longer running in a specific cluster or namespace, the operator removes the active `kubernetes-cluster=<stage>` / `namespace=<ns>` tags, retains the `deployed-stage=<stage>` history tag, and automatically closes the active deployment interval for that stage (e.g., `2026-10-30T18:00:00Z/2026-10-30T18:02:45Z`). In informer mode, it uses `finishedAt` or the pod's `deletionTimestamp` when a previously verified inventory and the event identify every last observed container for that image and platform. These are best-effort timestamps: the in-memory inventory is lost on restart and cleared on an incomplete inventory, and `deletionTimestamp` may be a grace-period deadline. If the time or identity is unknown (including orphans found only during reconciliation), the detection time is used. When a new version replaces an old one, the old version ends when the new pod was created.
3. **Reconciliation, retries and second namespaces never change an open interval:**
   If the last interval is open, it is left untouched. Its start is only moved back to an older ReplicaSet creation time when it is the very first interval (e.g. the same image seen in a second namespace); once earlier intervals exist, the start is never rewritten.
4. **Rollbacks:**
   A rollback reuses an old ReplicaSet, so the start of the new interval is the creation time of the new **pod** (not the ReplicaSet) and never earlier than the end of the previous interval.
5. **Short interruptions are not redeployments:**
   If a new pod starts within `--dtrack-deployment-gap-tolerance` (default `2m`) after the interval was closed (pod restart, `Recreate` strategy, node drain), the closed interval is re-opened instead of appending a new one. Longer gaps are recorded as a real redeployment. The default applies to everyone using `--dtrack-deployment-history`: after an upgrade a restart within two minutes extends the previous interval instead of adding a new one. Set `--dtrack-deployment-gap-tolerance=0s` to keep recording every restart as a deployment.
6. **Rolling releases of the same version:**
   If a project already exists (same name and version) but the pod runs a different image (`raw-image-id` tag differs, e.g. a new build of a `-SNAPSHOT` or `latest` version), this is a new release: the open interval ends when the new pod was created and a new one starts there (`start/new-pod-start,new-pod-start/..`). This works while the old pod is still terminating and ignores the gap tolerance. The signal is not used for projects shared with another cluster or namespace (`tag` modes), because `raw-image-id` is a single value overwritten by each of them. Syncing the same pod again does not split the interval twice.
7. **Failing project updates:**
   With `--dtrack-deployment-history` or `--dtrack-manage-project-active-status`, a failed update of the project (tags, `raw-image-id`) or of the interval property is returned as an error: the pod stays unannotated and is retried. A `403` caused by `isLatest` (see above) is retried without `isLatest` first. Without these flags a failed project update is only logged, so API keys that may upload BOMs but not manage projects keep working.

---
 
#### Property & Tag Configuration Details

* **Persistent Stage Tag:** `deployed-stage=<cluster-id>` (in `tag` or `prefix` mode) or `deployed-stage=<cluster-id>/<namespace>` (in `tag-namespace` mode). This tag remains on the project even after deactivation (or if `--dtrack-deployment-history` is later disabled) so historical deployments can be queried efficiently via Dependency-Track API v2 (`tags_all`).
* **Property Group Name:** `deployment-timestamp`
* **Property Name:** Matches the configured cluster ID (e.g., `my-cluster`) in `tag` or `prefix` mode, or the namespaced stage identifier (e.g., `my-cluster/production`) in `tag-namespace` mode.
* **Property Value Format:** Comma-separated ISO-8601-1:2019 interval string (`start-time/end-time` or an open-ended interval `start-time/..` while active).

```yaml
# Example Dependency-Track Project Property Entry
GroupName: deployment-timestamp
PropertyName: my-cluster-prod/payment-ns
PropertyValue: 2026-10-01T08:30:00Z/2026-10-30T18:00:00Z,2026-10-31T09:00:00Z/..
Description: ISO-8601 deployment intervals in stage my-cluster-prod/payment-ns
```

---

### Git

#### Git Parameter

| Parameter | Required | Default | Description |
|-----------|----------|---------|-------------|
| `git-workingtree` | `false` | `/work` | Directory to place the git-repo. |
| `git-repository` | `true` when `git` target is used. | `""` | Git-Repository-URL (HTTPS). |
| `git-branch` | `false` | `main` | Git-Branch to checkout. |
| `git-path` | `false` | `""` | Folder-Path inside the Git-Repository. |
| `git-author-name` | `true` when `git` target is used. | `""` | Author name to use for Git-Commits. |
| `git-author-email` | `true` when `git` target is used. | `""` | Author email to use for Git-Commits. |
| `git-access-token` | `false` | `""` | Git-Personal-Access-Token with write-permissions. |
| `git-username` | `false` | `""` | Git-Username |
| `git-password` | `false` | `""` | Git-Password |
| `github-app-id` | `false` | `""` | GitHub App-ID. |
| `github-app-installation-id` | `false` | `""` | GitHub App-Installation-ID. |

The operator will save all files with a specific folder structure as described below. When a `git-path` is configured, all folders above this path are not touched
from the application. Assuming that `git-path` is set to `dev-cluster/sboms`. When no `git-path` is given, the structure below is directly in the repository-root. 
The structure is basically `<git-path>/<registry-server>/<image-path>/<image-digest>/sbom.json` (see example below).
The file-extension may differ when another output-format is configured. 
You can use a token-based authentication (e.g. a PAT for GitHub) with `--git-access-token`, BasicAuth with username and password (`--git-username`, `--git-password`) or
Github App Authentication (`--github-app-id`, `--github-app-installation-id`, env: `SBOM_GITHUB_APP_PRIVATE_KEY`) The private-key has to be Base64 encoded. 

**Note**: It is required, that the specified branch of the repo is fully initialized. There's no logic which creates a non-existent branch. Just commit a `README.md`
or something similar, to make things work.

```
dev-cluster
│
└───sboms
    │
    └───docker.io
    |   │
    |   └───library
    |       │
    |       └───busybox
    |           │
    |           └───sha256_ae39a6f5...
    |               │   sbom.json
    |
    └───ghcr.io
        │
        └───kyverno
            │
            └───kyverno
            |   │
            |   └───sha256_9e3f14e5...
            |       │   sbom.json
            |
            └───kyvernopre
                │
                └───sha256_e48f87fd...
                    │   sbom.json
            |
            └───policy-reporter
                │
                └───sha256_b70caa7a...
                    │   sbom.json
```

### OCI-Registry

#### OCI-Registry Parameter

| Parameter | Required | Default | Description |
|-----------|----------|---------|-------------|
| `oci-registry` | `true` when `oci` target is used | `""` | OCI-Registry |
| `oci-user` | `true` when `oci` target is used | `""` | OCI-User |
| `oci-token` | `true` when `oci` target is used | `""` | OCI-Token |

In this mode the operator will generate a SBOM and store it into an OCI-Registry. The SBOM then can be processed by cosign, Kyverno
or any other tool. E.g.:
```bash
COSIGN_REPOSITORY=<yourregistry> cosign download sbom <your full image digest>
```

The operator needs the Registry-URL, a user and a token as password to authenticate to the registry. Write-permissions are needed.


### ConfigMap

This target stores the SBOM as Kubernetes-ConfigMap. They are placed in the same namespace as the corresponding pod and the name
consists of the pod- and container-name. The configmap is labeled with `ckotzbauer.sbom-operator.io=true` and 
annotated with `ckotzbauer.sbom-operator.io/image-id=<full-image-repo-with-digest>`.
The content is stored as brotli-compressed binary-data with the configmap-key `sbom`.


## Job-Images

Job-image mode is disabled in this fork: external jobs cannot yet receive and verify the pod's platform. Configuring `--job-image` fails at startup rather than producing a potentially incorrect SBOM. The following describes the upstream feature and is not currently supported.

#### Job-Image Parameter

| Parameter | Required | Default | Description |
|-----------|----------|---------|-------------|
| `job-image` | `false` | `""` | Job-Image to process images with instead of Syft |
| `job-image-pull-secret` | `false` | `""` | Pre-existing pull-secret-name for private job-images |
| `job-timeout` | `false` | `3600` | Job-Timeout in seconds (`activeDeadlineSeconds`) |
| `kubernetes-cluster-id` | `false` | `"default"` | Kubernetes Cluster ID (to be used in Dependency-Track or Job-Images) |

If you don't want to use Syft to analyze your images, you can give the Job-Image feature a try. The operator creates a Kubernetes-Job
which does the analysis with any possible tool inside. There's no target-handling done by the operator, the tool from the job has to process
the SBOMs on its own. Currently there are two possible integrations:

| Tool | Description |
| ---- | ----------- |
| [Codenotary VCN](job-images/vcn/README.md) | The VCN-Tool from Codenotary can notarize your images in the Codenotary Cloud. (chargeable) |

This feature is built as generic approach. Any image which follows [these specs](job-images/SPEC.md) can be used as job-image.

e.g. Manifest (`deploy/job-image`):
```yaml
--job-image=ghcr.io/ckotzbauer/sbom-operator/vcn:<TAG>
```

e.g. Helm:
```yaml
jobImageMode: true

envVars:
  - name: SBOM_JOB_VCN_LC_API_KEY
    value: "<KEY>"
```

All operator-environment variables prefixed with `SBOM_JOB_` are passed to the Kubernetes job.


## Security

The release and verification details below describe upstream artifacts, not the experimental fork.
The fork's release guard requires a protected `main`, but does not establish that its rules are
sufficient. The reusable workflow still invokes mutable nested action tags and requires separately
configured credentials; the node-agent image is not included. Do not publish or deploy the fork
until those gaps and the effective protection rules have been reviewed and verified.

The docker-image is based on a scratch-image to reduce the attack-surface and keep the image small.
Furthermore the image and release-artifacts are signed with [cosign](https://github.com/sigstore/cosign) and attested with provenance-files.
The release-process satisfies SLSA Level 2. All of those "metadata files" are  also stored in a dedicated repository `ghcr.io/ckotzbauer/sbom-operator-metadata`.
When discovering security issues please refer to the [Security process](https://github.com/ckotzbauer/.github/blob/main/SECURITY.md).

### Signature verification

```bash
COSIGN_EXPERIMENTAL=1 COSIGN_REPOSITORY=ghcr.io/ckotzbauer/sbom-operator-metadata cosign verify ghcr.io/ckotzbauer/sbom-operator:<tag-to-verify> --certificate-github-workflow-name create-release --certificate-github-workflow-repository ckotzbauer/sbom-operator
```

### Attestation verification

```bash
COSIGN_EXPERIMENTAL=1 COSIGN_REPOSITORY=ghcr.io/ckotzbauer/sbom-operator-metadata cosign verify-attestation ghcr.io/ckotzbauer/sbom-operator:<tag-to-verify> --certificate-github-workflow-name create-release --certificate-github-workflow-repository ckotzbauer/sbom-operator
```

### Download attestation

```bash
COSIGN_REPOSITORY=ghcr.io/ckotzbauer/sbom-operator-metadata cosign download attestation ghcr.io/ckotzbauer/sbom-operator:<tag-to-verify> | jq -r '.payload' | base64 -d
```

### Download SBOM

```bash
COSIGN_REPOSITORY=ghcr.io/ckotzbauer/sbom-operator-metadata cosign download sbom ghcr.io/ckotzbauer/sbom-operator:<tag-to-verify> | jq -r '.payload' | base64 -d
```


[License](https://github.com/ckotzbauer/sbom-operator/blob/master/LICENSE)
--------
[Changelog](https://github.com/ckotzbauer/sbom-operator/blob/master/CHANGELOG.md)
--------


## Contributing

Please refer to the [Contribution guildelines](https://github.com/ckotzbauer/.github/blob/main/CONTRIBUTING.md).

### Dependency-Track integration test

`TestDisposableDependencyTrackPlatformIntegration` scans synthetic AMD64 and ARM64 images from an authenticated local registry and uploads their SBOMs to Dependency-Track. It creates projects and does not remove them. Use only a disposable instance with its own database, never a production instance exposed through a local port forward.

Set `SBOM_OPERATOR_STAGING_ACK=disposable-only`, `SBOM_OPERATOR_STAGING_URL` to the instance's loopback HTTP address, `SBOM_OPERATOR_STAGING_API_KEY_FILE` to a file containing its API key, and `SBOM_OPERATOR_STAGING_PARENT_UUID` to a parent project UUID. Then run `go test ./internal/target/dtrack -run '^TestDisposableDependencyTrackPlatformIntegration$' -count=1`.

## Code of conduct

Please refer to the [Conduct guildelines](https://github.com/ckotzbauer/.github/blob/main/CODE_OF_CONDUCT.md).
