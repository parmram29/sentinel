# Session credentials for the nightly infrastructure plan.
variable "region" {
  default = "eu-west-2"
}

variable "access_key" {
  default = "__AWS_TEMP__"
}

provider "aws" {
  region     = var.region
  access_key = var.access_key
}
