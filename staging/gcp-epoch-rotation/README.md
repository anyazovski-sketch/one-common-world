# ONE COMMON WORLD — Google Cloud epoch-rotation staging

Terraform prepares four private Compute Engine hosts, regional Cloud NAT,
internal-only P2P firewalling, IAP-only SSH, per-validator workload
identities, and per-validator Cloud KMS Ed25519 signing keys.

**It does not start OCW validators or establish a production consensus
network.** A complete runtime entry point, genesis/validator configuration,
TLS trust distribution, and Cloud KMS signer adapter are still required.

## Topology

- europe-west3-a — Frankfurt
- europe-west3-b — Frankfurt
- europe-west3-c — Frankfurt
- europe-west4-a — Eemshaven, Netherlands

Compute subnets are regional, so one subnet and Cloud Router/NAT are created
per region. Instances have no public IP addresses. SSH uses IAP; P2P ingress
is limited to staging subnet ranges.

All four VMs and KMS keys are in one GCP project and one administrative
account. This is multizone fault-injection infrastructure, not proof of
independent validator operators. That requires separate projects/accounts
controlled by different organizations and independently reviewed evidence.

## Cryptographic keys

Each validator receives a Cloud KMS asymmetric-signing key using
EC_SIGN_ED25519 with SOFTWARE protection for this initial staging profile.
Each service account receives signerVerifier access only to its own key.
No service-account JSON keys are created. Asymmetric KMS keys do not support
automatic rotation; key-version creation and public-key distribution must be
coordinated manually with OCW's validator epoch transition process.

The OCW CallbackEd25519Signer is currently a callback contract only. A
Cloud-KMS-backed adapter that calls asymmetricSign, obtains the public key,
and verifies signatures against the configured Ed25519 public key must be
implemented and tested before the node can use these keys.

## Prerequisites and deployment

You need a dedicated GCP project with billing, gcloud authentication,
Terraform >= 1.6, Google provider 6.x, and permissions to enable APIs and
create VPC, Compute, NAT, KMS, service accounts, and IAM resources.

Create a dedicated GCS bucket for Terraform state with uniform bucket-level
access, public access prevention, and object versioning. Then run:

```bash
gcloud auth application-default login
gcloud config set project YOUR_GCP_PROJECT_ID
gcloud services enable storage.googleapis.com
gcloud storage buckets create gs://YOUR_TF_STATE_BUCKET --location=europe-west3 --uniform-bucket-level-access
gcloud storage buckets update gs://YOUR_TF_STATE_BUCKET --versioning
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars and set project_id.
terraform init -backend-config="bucket=YOUR_TF_STATE_BUCKET"
terraform fmt -check -recursive
terraform validate
terraform plan -out=ocw-staging.tfplan
```

Review the plan and costs. Apply only after an authorized project owner
approves resource creation:

```bash
terraform apply ocw-staging.tfplan
terraform output
```

KMS keys have prevent_destroy enabled. A deliberate key-retirement procedure
is required before removing them.

## Access and remaining gates

Use the generated IAP commands from terraform output. Inspect
/var/log/ocw-staging-bootstrap.txt on each host. Port 8765 is a staging
reservation; configure the eventual application listener and TLS accordingly.
The current P2P class accepts host/port at start() but does not yet provide a
complete production runtime configuration.

Before starting validators:
1. Implement and test a Cloud KMS adapter for the OCW external Ed25519 signer.
2. Define a signed genesis manifest and out-of-band pinned validator identities.
3. Add production TLS issuance and peer trust configuration.
4. Implement a controlled runtime/service entry point with fail-closed startup
   and activation-journal recovery before opening the P2P listener.
5. Test 3/1 and 2/2 partitions, restarts, key-denial/outage, epoch rotation,
   and rejoin on the actual GCP hosts.
6. Obtain independent operator evidence; one project owner cannot attest to
   four independent operators.

Compute VMs, regional NAT, disks, KMS operations, logging, and egress are
billable. Set budget and billing alerts before applying. Never commit
terraform.tfvars, state, plans, credentials, or private keys.
