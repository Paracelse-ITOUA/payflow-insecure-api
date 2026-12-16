# infra/main.tf — PayFlow GCP Infrastructure

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.35.0"
    }
  }
}

provider "google" {
  project = "payflow-fintech-prod"
  region  = "europe-west1"
}

# =============================================================================
# VARIABLES
# =============================================================================

variable "invoice_logs_bucket" {
  description = "Existing private GCS bucket dedicated to access logs"
  type        = string
  nullable    = false
}

# =============================================================================
# 1. GCS BUCKET — MERCHANT INVOICES & PAYMENT EXPORTS
# =============================================================================

resource "google_storage_bucket" "payflow_invoices" {
  name                        = "payflow-fintech-invoices-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  logging {
    log_bucket        = var.invoice_logs_bucket
    log_object_prefix = "payflow-invoices/"
  }
}

# =============================================================================
# PRIVATE VPC & SERVICE NETWORKING
# =============================================================================

resource "google_compute_network" "payflow_vpc" {
  name                    = "payflow-vpc"
  auto_create_subnetworks = false
}

resource "google_compute_global_address" "private_ip_range" {
  name          = "payflow-private-services"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 16
  network       = google_compute_network.payflow_vpc.id
}

resource "google_service_networking_connection" "private_vpc_connection" {
  network                 = google_compute_network.payflow_vpc.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.private_ip_range.name]
}

# =============================================================================
# 2. VPC FIREWALL — RESTRICTED SSH ACCESS VIA IAP
# =============================================================================

resource "google_compute_firewall" "allow_ssh_and_db_world" {
  name          = "payflow-allow-admin-world"
  network       = google_compute_network.payflow_vpc.id
  direction     = "INGRESS"
  source_ranges = ["35.235.240.0/20"]
  target_tags   = ["iap-ssh"]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}
# =============================================================================
# 3. CLOUD SQL POSTGRESQL — HARDENED DATABASE
# =============================================================================

resource "google_sql_database_instance" "payflow_db" {
  name                = "payflow-postgres-prod"
  database_version    = "POSTGRES_18"
  region              = "europe-west1"
  deletion_protection = true

  depends_on = [
    google_service_networking_connection.private_vpc_connection
  ]

  settings {
    tier                        = "db-custom-2-7680"
    edition                     = "ENTERPRISE"
    availability_type           = "REGIONAL"
    deletion_protection_enabled = true
    disk_autoresize             = true

    # Private network and mandatory TLS
    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.payflow_vpc.id
      ssl_mode        = "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"
    }

    # Backup and point-in-time recovery
    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
      start_time                     = "02:00"
    }

    # Connection logging
    database_flags {
      name  = "log_connections"
      value = "on"
    }

    database_flags {
      name  = "log_disconnections"
      value = "on"
    }

    database_flags {
      name  = "log_hostname"
      value = "on"
    }

    # Database activity logging
    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }

    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }

    database_flags {
      name  = "log_duration"
      value = "on"
    }

    database_flags {
      name  = "log_statement"
      value = "ddl"
    }

    # Error logging
    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }

    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }

    database_flags {
      name  = "log_min_messages"
      value = "error"
    }

    # Limit sensitive parameter exposure in logs
    database_flags {
      name  = "log_parameter_max_length"
      value = "0"
    }

    database_flags {
      name  = "log_parameter_max_length_on_error"
      value = "0"
    }

    # PostgreSQL audit extension
    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }

    database_flags {
      name  = "pgaudit.log"
      value = "ddl"
    }
  }
}