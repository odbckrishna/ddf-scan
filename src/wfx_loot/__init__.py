"""wfx-loot - read-only detection and IOC scanner for the "wfx" CI-secret-stealer campaign in Azure DevOps.

Defensive by construction: the scanner only reads (Azure Repos git objects, Azure DevOps REST GET
endpoints on dev.azure.com / auditservice.dev.azure.com, exported logs). It never exfiltrates, never
contacts Telegram or any IOC endpoint, never uses a discovered secret, and masks every secret-like
value in every output.
"""

__version__ = "0.1.0"
