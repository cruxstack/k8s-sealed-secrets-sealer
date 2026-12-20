# k8s-sealed-secrets-sealer

A web app for sealing Kubernetes secrets with
[Sealed Secrets](https://github.com/bitnami-labs/sealed-secrets) across many
clusters, regions and AWS accounts, where people pick a repository and a file,
type a value, and get a pull request, without ever picking a cluster, a region
or a certificate.

## Features

- Seal a value into a repository's SealedSecrets and get a pull request
- Sign in with GitHub and see only the repositories you can read
- Every cluster in an env holds the same keys, so one seal works in all of them
- Seal a value that differs by region into some regions' documents only
- Serve several envs, such as dev and prod, on one URL with per-env teams
- Delete keys nothing uses, and reseal values onto the env key on a schedule
- Optional annotations that say what a secret is for and which keys it holds
- No inbound access to clusters: agents only make outbound calls

## How it works

```mermaid
flowchart TB
  user(["Browser"])
  github["GitHub App<br/>read files, open PRs"]

  subgraph env["Control plane: sealer.example.com"]
    cp["Control plane<br/>Lambda or container"]
    ddb[("DynamoDB<br/>agents, keys, commands, sessions")]
    kms["KMS keys<br/>transit, escrow"]
  end

  subgraph c1["Cluster use1/blue"]
    a1["agent"] -->|Kubernetes API| s1["sealed-secrets controller"]
  end
  subgraph c2["Cluster use1/green"]
    a2["agent"] -->|Kubernetes API| s2["sealed-secrets controller"]
  end
  subgraph c3["Cluster use2/blue"]
    a3["agent"] -->|Kubernetes API| s3["sealed-secrets controller"]
  end

  user -->|HTTPS| cp
  cp --> ddb
  cp --> kms
  cp --> github
  a1 & a2 & a3 -->|"HTTPS, outbound only"| cp
```

Agents always open the connection; nothing calls into a cluster, and the
controllers never talk to the control plane.

- The control plane serves the UI and API for one env, or several on one URL.
  Its clusters may be in any AWS account and region. It runs on AWS Lambda
  behind API Gateway, or as a container, and has no Kubernetes client.
- An agent runs in each cluster, beside the sealed-secrets controller. It
  reports the controller's keys, seals values, keeps every cluster in the env
  holding the same keys, and can reseal values onto the env key without
  decrypting them.
- Values travel to agents encrypted with a KMS key the control plane can only
  encrypt with. Sealing keys are escrowed under a KMS key the control plane
  cannot use at all. Agents run with namespaced RBAC (the `cleanup`
  capability adds listing SealedSecrets cluster-wide), and what each agent may
  do is set in its Helm values, never by the control plane.

Resealing moves values onto the env key; it does not rotate them. Read
[docs/design.md](docs/design.md) for the full design and security model.

## Usage

[terraform-aws-k8s-sealed-secrets-sealer](https://github.com/cruxstack/terraform-aws-k8s-sealed-secrets-sealer)
deploys the control plane on AWS Lambda behind API Gateway, with a DynamoDB
table per env:

```hcl
module "sealer" {
  source = "github.com/cruxstack/terraform-aws-k8s-sealed-secrets-sealer?ref=v0.x.x"

  name = "sealer"

  envs = {
    prod = {
      kms_transit_key_arn = "arn:aws:kms:us-east-2:333333333333:key/mrk-0123456789abcdef0123456789abcdef"
      registry            = file("${path.module}/registries/prod.yaml")
    }
  }

  # the control plane creates its GitHub App from its setup page
  github_app_config = {
    org = "acme"
  }
}
```

Then install the agent in each cluster, beside its sealed-secrets controller:

```sh
helm install sealer-agent oci://ghcr.io/cruxstack/charts/k8s-sealed-secrets-sealer-agent \
  --version <version> --namespace sealer --create-namespace -f values.yaml
```

Each env needs its own KMS transit and escrow keys, and a registry listing its
agents. [docs/deployment.md](docs/deployment.md) lays out the keys, agents and
control plane across envs, accounts and regions, and
[docs/operations.md](docs/operations.md) covers the admin API, size limits
and cost, upgrades, backups and troubleshooting.

Each [release](https://github.com/cruxstack/k8s-sealed-secrets-sealer/releases)
publishes:

| Artifact                 | Where                                                                                    |
| ------------------------ | ---------------------------------------------------------------------------------------- |
| Control plane for Lambda | `k8s-sealed-secrets-sealer-lambda_arm64.zip` and `_amd64.zip` on the release             |
| Control plane image      | `ghcr.io/cruxstack/k8s-sealed-secrets-sealer-control-plane:<version>`                    |
| Agent image              | `ghcr.io/cruxstack/k8s-sealed-secrets-sealer-agent:<version>`                            |
| Agent chart              | `oci://ghcr.io/cruxstack/charts/k8s-sealed-secrets-sealer-agent`                         |
| Control plane chart      | `oci://ghcr.io/cruxstack/charts/k8s-sealed-secrets-sealer-control-plane`, for containers |

Every file, image and chart has a build provenance attestation:

```sh
gh attestation verify k8s-sealed-secrets-sealer-lambda_arm64.zip --repo cruxstack/k8s-sealed-secrets-sealer
gh attestation verify oci://ghcr.io/cruxstack/k8s-sealed-secrets-sealer-agent:<version> \
  --repo cruxstack/k8s-sealed-secrets-sealer
```

## Configuration

Both binaries read `APP_` environment variables. Any control plane setting
may instead hold an SSM Parameter Store ARN, read at start. See
[docs/development.md](docs/development.md#configuration) for every variable.

### Environments

An env is a set of clusters that hold the same sealing keys. Dev and prod are
separate envs, so dev's clusters never hold prod's keys. An annotation in the
files says which documents belong to an env, so one repository, and one file,
can hold documents for several envs:

```yaml
metadata:
  name: billing
  namespace: billing
  annotations:
    k8s-sealed-secrets-sealer/env: prod
    k8s-sealed-secrets-sealer/region: use2
```

The control plane lists its envs in `APP_ENVS`, or the control plane chart's
`envs`, each with its own agent registry, DynamoDB table, KMS transit key and
teams:

```yaml
envs:
  - name: dev
    dynamodbTable: sealer-dev
    kmsTransitKeyId: arn:aws:kms:us-east-2:222222222222:key/mrk-dev-transit
    registry: arn:aws:ssm:us-east-2:111111111111:parameter/sealer/dev/registry
  - name: prod
    dynamodbTable: sealer-prod
    kmsTransitKeyId: arn:aws:kms:us-east-2:333333333333:key/mrk-prod-transit
    registry: arn:aws:ssm:us-east-2:111111111111:parameter/sealer/prod/registry
    allowedTeams: [prod-sealers]
```

Each agent names its env in its chart values, and that env's registry must
list the agent's IAM role:

```yaml
env: prod
controlPlane:
  url: https://sealer.example.com
identity:
  mode: aws-sts
kms:
  transitKeyId: arn:aws:kms:us-east-2:333333333333:key/mrk-prod-transit
```

People sign in once, and each env admits the members of its own teams and has
its own admins. Pages carry their env (`/prod/secrets/example-org/apps`).
Each env's KMS keys can live in its own account; the control plane may only
encrypt with them, and only for its own env.

Serving several envs from one control plane shares one IAM role between
them, so whoever can deploy it controls prod too. To isolate prod down to the
role, deploy one control plane per env instead, each on its own URL.

## Development

Requires Docker and [Atmos](https://atmos.tools) 1.233 or later. Atmos
installs every other tool (Go, k3d, Tilt, Helm, kubectl) into `.tools/`.

```sh
atmos dev up        # k3d cluster + Tilt dashboard at http://localhost:10350
open http://localhost:4100   # sign in as alice (a GitHub mock)
atmos dev status    # pods, each env's fleet and keys, endpoints
atmos test unit     # Go unit tests with the race detector
atmos test e2e      # the end-to-end suite in a throwaway cluster
atmos verify pr     # everything CI runs
```

| Path                       | Contents                                        |
| -------------------------- | ----------------------------------------------- |
| `cmd/server`, `cmd/lambda` | Control plane as an HTTP server and on Lambda   |
| `cmd/agent`                | The agent                                       |
| `web/`                     | The web UI, built into the control plane        |
| `internal/`                | Application packages                            |
| `deploy/helm/`             | Helm charts for the agent and the control plane |
| `dev/`, `Tiltfile`         | The local k3d stack                             |
| `.atmos/`, `atmos.yaml`    | Developer and CI commands                       |
| `docs/`                    | Design, deployment, operations, development     |

See [docs/development.md](docs/development.md) for the local stack and every
command.

## License

Apache-2.0. See [LICENSE](LICENSE).
