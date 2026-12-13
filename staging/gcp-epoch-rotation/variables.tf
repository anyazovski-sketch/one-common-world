variable "project_id" { type = string }
variable "validator_zones" {
  type    = list(string)
  default = ["europe-west3-a", "europe-west3-b", "europe-west3-c", "europe-west4-a"]
  validation {
    condition     = length(var.validator_zones) == 4 && length(distinct(var.validator_zones)) == 4
    error_message = "Exactly four unique validator zones are required."
  }
}
variable "machine_type" {
  type    = string
  default = "e2-standard-2"
}
variable "boot_disk_size_gb" {
  type    = number
  default = 50
}
variable "p2p_port" {
  type    = number
  default = 8765
}
variable "repository_ref" {
  type    = string
  default = "main"
}
variable "name_prefix" {
  type    = string
  default = "ocw-epoch-staging"
}
