"""Imports every AWS check module so the checks register."""

from healthcheck.aws import coverage, exposure, hygiene, identity

__all__ = ["coverage", "exposure", "hygiene", "identity"]
