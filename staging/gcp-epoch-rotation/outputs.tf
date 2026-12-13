output "validator_internal_ips" {
  value = { for zone, instance in google_compute_instance.validator : zone => instance.network_interface[0].network_ip }
}
output "validator_service_accounts" {
  value = { for zone, account in google_service_account.validator : zone => account.email }
}
output "validator_kms_key_names" {
  value = { for zone, key in google_kms_crypto_key.validator_signing : zone => key.id }
}
output "iap_ssh_command_examples" {
  value = { for zone, instance in google_compute_instance.validator : zone => "gcloud compute ssh ${instance.name} --zone ${zone} --tunnel-through-iap --project ${var.project_id}" }
}
