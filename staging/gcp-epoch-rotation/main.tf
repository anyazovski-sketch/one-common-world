locals {
  validator_regions = { for zone in var.validator_zones : zone => join("-", slice(split("-", zone), 0, 2)) }
  regions           = toset(values(local.validator_regions))
  subnet_cidrs      = { for index, region in sort(tolist(local.regions)) : region => cidrsubnet("10.80.0.0/16", 8, index) }
  all_subnet_cidrs  = [for region in sort(tolist(local.regions)) : local.subnet_cidrs[region]]
}
resource "google_project_service" "required" {
  for_each           = toset(["compute.googleapis.com", "cloudkms.googleapis.com", "iam.googleapis.com", "logging.googleapis.com", "monitoring.googleapis.com", "iap.googleapis.com"])
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}
resource "google_compute_network" "staging" {
  name                    = "${var.name_prefix}-vpc"
  auto_create_subnetworks = false
  routing_mode            = "GLOBAL"
  depends_on              = [google_project_service.required]
}
resource "google_compute_subnetwork" "regional" {
  for_each                 = local.regions
  name                     = "${var.name_prefix}-${replace(each.key, "-", "")}-subnet"
  region                   = each.key
  network                  = google_compute_network.staging.id
  ip_cidr_range            = local.subnet_cidrs[each.key]
  private_ip_google_access = true
}
resource "google_compute_router" "regional" {
  for_each = local.regions
  name     = "${var.name_prefix}-${replace(each.key, "-", "")}-router"
  region   = each.key
  network  = google_compute_network.staging.id
}
resource "google_compute_router_nat" "regional" {
  for_each                           = local.regions
  name                               = "${var.name_prefix}-${replace(each.key, "-", "")}-nat"
  router                             = google_compute_router.regional[each.key].name
  region                             = each.key
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "ALL_SUBNETWORKS_ALL_IP_RANGES"
  log_config {
    enable = true
    filter = "ERRORS_ONLY"
  }
}
resource "google_compute_firewall" "iap_ssh" {
  name          = "${var.name_prefix}-iap-ssh"
  network       = google_compute_network.staging.name
  direction     = "INGRESS"
  source_ranges = ["35.235.240.0/20"]
  target_tags   = ["ocw-validator"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
resource "google_compute_firewall" "validator_p2p" {
  name          = "${var.name_prefix}-private-p2p"
  network       = google_compute_network.staging.name
  direction     = "INGRESS"
  source_ranges = local.all_subnet_cidrs
  target_tags   = ["ocw-validator"]
  allow {
    protocol = "tcp"
    ports    = [tostring(var.p2p_port)]
  }
}
resource "google_kms_key_ring" "regional" {
  for_each   = local.regions
  name       = "${var.name_prefix}-${replace(each.key, "-", "")}-keyring"
  location   = each.key
  depends_on = [google_project_service.required]
}
resource "google_service_account" "validator" {
  for_each     = toset(var.validator_zones)
  account_id   = "${var.name_prefix}-${replace(each.key, "-", "")}"
  display_name = "OCW staging validator ${each.key}"
}
resource "google_kms_crypto_key" "validator_signing" {
  for_each        = toset(var.validator_zones)
  name            = "validator-${replace(each.key, "-", "")}-ed25519"
  key_ring        = google_kms_key_ring.regional[local.validator_regions[each.key]].id
  purpose         = "ASYMMETRIC_SIGN"
  rotation_period = "7776000s"
  version_template {
    algorithm        = "EC_SIGN_ED25519"
    protection_level = "SOFTWARE"
  }
  lifecycle {
    prevent_destroy = true
  }
}
resource "google_kms_crypto_key_iam_member" "validator_signer" {
  for_each      = toset(var.validator_zones)
  crypto_key_id = google_kms_crypto_key.validator_signing[each.key].id
  role          = "roles/cloudkms.signerVerifier"
  member        = "serviceAccount:${google_service_account.validator[each.key].email}"
}
resource "google_project_iam_member" "logging_writer" {
  for_each = toset(var.validator_zones)
  project  = var.project_id
  role     = "roles/logging.logWriter"
  member   = "serviceAccount:${google_service_account.validator[each.key].email}"
}
resource "google_project_iam_member" "monitoring_writer" {
  for_each = toset(var.validator_zones)
  project  = var.project_id
  role     = "roles/monitoring.metricWriter"
  member   = "serviceAccount:${google_service_account.validator[each.key].email}"
}
resource "google_compute_instance" "validator" {
  for_each                  = toset(var.validator_zones)
  name                      = "${var.name_prefix}-${replace(each.key, "-", "")}"
  zone                      = each.key
  machine_type              = var.machine_type
  can_ip_forward            = false
  deletion_protection       = false
  allow_stopping_for_update = true
  tags                      = ["ocw-validator"]
  boot_disk {
    auto_delete = true
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2404-lts-amd64"
      size  = var.boot_disk_size_gb
      type  = "pd-balanced"
    }
  }
  network_interface {
    subnetwork = google_compute_subnetwork.regional[local.validator_regions[each.key]].id
  }
  service_account {
    email  = google_service_account.validator[each.key].email
    scopes = ["https://www.googleapis.com/auth/cloud-platform"]
  }
  metadata = {
    enable-oslogin         = "TRUE"
    block-project-ssh-keys = "TRUE"
    serial-port-enable     = "FALSE"
    startup-script         = <<-SCRIPT
      #!/bin/bash
      set -euxo pipefail
      apt-get update
      DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl git jq python3 python3-venv python3-pip sqlite3
      if [ ! -d /opt/one-common-world/.git ]; then
        git clone --depth 1 --branch '${var.repository_ref}' https://github.com/anyazovski-sketch/one-common-world.git /opt/one-common-world
      else
        git -C /opt/one-common-world fetch --depth 1 origin '${var.repository_ref}'
        git -C /opt/one-common-world checkout FETCH_HEAD
      fi
      python3 -m venv /opt/ocw-venv
      /opt/ocw-venv/bin/pip install --upgrade pip
      /opt/ocw-venv/bin/pip install -e /opt/one-common-world/node
      install -d -o root -g root -m 0700 /etc/ocw /var/lib/ocw
      echo 'OCW staging host prepared; validator runtime intentionally not started.' > /var/log/ocw-staging-bootstrap.txt
    SCRIPT
  }
  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }
  labels = {
    application = "one-common-world"
    environment = "staging"
    role        = "validator"
  }
  depends_on = [
    google_project_service.required,
    google_compute_router_nat.regional,
    google_kms_crypto_key_iam_member.validator_signer,
    google_project_iam_member.logging_writer,
    google_project_iam_member.monitoring_writer,
  ]
}
