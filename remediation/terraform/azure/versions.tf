terraform {
  required_version = ">= 1.17"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.7"
    }
  }

  # Local state: applied from the machine that is signed in to Azure (az login). Use a remote
  # backend for anything that lasts longer than a sandbox.
}

provider "azurerm" {
  features {}

  # Null falls back to ARM_SUBSCRIPTION_ID.
  subscription_id = var.subscription_id

  # Resource providers are registered by the subscription owner, not by this stack.
  resource_provider_registrations = "none"
}
