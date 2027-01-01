# The same tool and provider pins as aws-simfleet beside it, for the same
# reason: a lab that raises a different machine next month cannot be used
# to compare one release's run with the next, and that is what it is for.

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.72"
    }
  }
}

# No credentials here and none as variables: the provider reads them from
# the environment, `AWS_PROFILE=<profile>` after the profile's login.
provider "aws" {
  region = var.region
}
