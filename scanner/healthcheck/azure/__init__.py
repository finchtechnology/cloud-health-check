"""Azure: the scan context and the Azure checks (added in their own modules)."""

from healthcheck.azure.context import AzureContext, build_context

__all__ = ["AzureContext", "build_context"]
