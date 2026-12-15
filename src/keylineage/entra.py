"""Microsoft Entra ID (Azure AD) endpoints, OAuth scopes, well-known resource IDs, and permission helpers.

Used across static readers (`python`, `javascript`, `terraform`), live Entra probing
(`azure_entra_probe`), graph linking (`link`), and rotation preflight checks (`rotate/azure`).
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

# Azure CLI cloud name -> (Entra authority host, Microsoft Graph host, ARM management host).
CLOUD_ENDPOINTS: dict[str, tuple[str, str, str]] = {
    "AzureCloud": ("login.microsoftonline.com", "graph.microsoft.com", "management.azure.com"),
    "AzureUSGovernment": (
        "login.microsoftonline.us",
        "graph.microsoft.us",
        "management.usgovcloudapi.net",
    ),
    "AzureChinaCloud": (
        "login.chinacloudapi.cn",
        "microsoftgraph.chinacloudapi.cn",
        "management.chinacloudapi.cn",
    ),
    "AzureGermanCloud": (
        "login.microsoftonline.de",
        "graph.microsoft.de",
        "management.microsoftazure.de",
    ),
}

# Authority hosts recognized by Azure Identity SDKs (`AZURE_AUTHORITY_HOST` / `authority=`).
AUTHORITY_HOSTS: frozenset[str] = frozenset(host for host, _, _ in CLOUD_ENDPOINTS.values())

# Entra / Azure management hosts whose HTTP Bearer traffic maps to `azure-entra`.
ENTRA_HOST_PROVIDERS: tuple[tuple[str, str], ...] = (
    ("login.microsoftonline.com", "azure-entra"),
    ("login.microsoftonline.us", "azure-entra"),
    ("login.partner.microsoftonline.cn", "azure-entra"),
    ("login.chinacloudapi.cn", "azure-entra"),
    ("login.microsoftonline.de", "azure-entra"),
    ("graph.microsoft.com", "azure-entra"),
    ("graph.microsoft.us", "azure-entra"),
    ("microsoftgraph.chinacloudapi.cn", "azure-entra"),
    ("management.azure.com", "azure-entra"),
    ("management.usgovcloudapi.net", "azure-entra"),
    ("management.chinacloudapi.cn", "azure-entra"),
)

# Well-known first-party Microsoft resource App IDs -> (Display Name, primary API host).
KNOWN_RESOURCE_APPS: dict[str, tuple[str, str]] = {
    "00000003-0000-0000-c000-000000000000": ("Microsoft Graph", "graph.microsoft.com"),
    "00000002-0000-0000-c000-000000000000": ("Azure AD Graph", "graph.windows.net"),
    "797f4846-ba00-4fd7-ba43-dac1f8f63013": ("Azure Service Management", "management.azure.com"),
    "cfa8b339-82a2-471a-a3c9-0fc0be7a4093": ("Azure Key Vault", "vault.azure.net"),
    "e406a681-f3d4-42a8-90b6-c2b029497af1": ("Azure Storage", "storage.azure.com"),
    "499b84ac-1321-427f-aa17-267ca6975798": ("Azure DevOps", "dev.azure.com"),
    "2ff814a6-3304-4ab8-85cb-cd0e6f879c1d": ("Azure Databricks", "azuredatabricks.net"),
    "022907d3-0f1b-48f7-badc-1ba6abab6d66": (
        "Azure Cognitive Services",
        "cognitiveservices.azure.com",
    ),
}

# Well-known Microsoft Graph application role IDs -> (Role Value, is_privileged).
KNOWN_GRAPH_ROLES: dict[str, tuple[str, bool]] = {
    "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9": ("Application.ReadWrite.All", True),
    "18a4783c-866b-4cc7-a460-3d5e5662c884": ("Application.ReadWrite.OwnedBy", False),
    "9a5d68dd-52b0-4cc2-bd40-abcf44ac3a30": ("Application.Read.All", False),
    "19dbc75e-c2e2-444c-a770-ec69d8559fc7": ("Directory.ReadWrite.All", True),
    "7ab1d382-f21e-4acd-a863-ba3e13f7da61": ("Directory.Read.All", False),
    "df021288-bdef-4463-88db-98f22de89214": ("User.Read.All", False),
    "741f803b-c850-494e-b5df-cde7c675a1ca": ("User.ReadWrite.All", True),
    "5b567255-7703-4780-807c-7be8301ae99b": ("Group.Read.All", False),
    "62a82d76-70ea-41e2-9197-370581804d09": ("Group.ReadWrite.All", True),
    "e2a3a72e-5f79-4c64-b1b1-878b674786c9": ("Mail.ReadWrite", True),
    "b633e1c5-b582-4048-a93e-9f11b44c7e96": ("Mail.Send", False),
    "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8": ("RoleManagement.ReadWrite.Directory", True),
    "06b708a9-e830-4db3-a914-8e69da51d44f": ("AppRoleAssignment.ReadWrite.All", True),
}

# Built-in Azure RBAC role definition IDs -> role display name (where Terraform uses role_definition_id).
KNOWN_RBAC_ROLE_IDS: dict[str, str] = {
    "8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
    "b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
    "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator",
    "f58310d9-a9f6-439a-9e8d-f62e7b41a168": "Role Based Access Control Administrator",
    "acdd72a7-3385-48ef-bd42-f606fba81ae7": "Reader",
    "4633458b-17de-408a-b874-0445c86b69e6": "Key Vault Secrets User",
    "b86a8fe4-44ce-4948-aee5-eccb2c155cd7": "Key Vault Secrets Officer",
    "00482a5a-887f-4fb3-b363-3b7fe8e74483": "Key Vault Administrator",
    "ba92f5b4-2d11-453d-a403-e96b0029c9fe": "Storage Blob Data Contributor",
    "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1": "Storage Blob Data Reader",
    "5e0bd9bd-7b93-4f28-af87-19fc36ad61bd": "Cognitive Services OpenAI User",
    "a001fd3d-188f-4b5d-821b-7da978bf7442": "Cognitive Services OpenAI Contributor",
    "090c5cfd-751d-490a-894a-3ce6f1109419": "Azure Service Bus Data Owner",
    "69a216fc-b8fb-44d8-bc22-1f3c2cd27a39": "Azure Service Bus Data Sender",
    "4f6d3b9b-027b-4f4c-9142-0e5a2a2247e0": "Azure Service Bus Data Receiver",
}

BROAD_RBAC_ROLES: frozenset[str] = frozenset(
    {
        "Owner",
        "Contributor",
        "User Access Administrator",
        "Role Based Access Control Administrator",
    }
)

PRIVILEGED_GRAPH_ROLES: frozenset[str] = frozenset(
    name for name, priv in KNOWN_GRAPH_ROLES.values() if priv
)

# Permissions that allow managing an Entra ID application's client credentials.
APP_CREDENTIAL_ROLES: frozenset[str] = frozenset(
    {
        "Application.ReadWrite.All",
        "Application.ReadWrite.OwnedBy",
        "Directory.ReadWrite.All",
    }
)

_SCOPE_TOKEN = re.compile(r"^[A-Za-z0-9._~!$&'()*+,;=:@%/{}-]{2,256}$")
_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_ARM_VAULT = re.compile(r"/providers/Microsoft\.KeyVault/vaults/([A-Za-z0-9-]+)", re.I)
_ARM_STORAGE = re.compile(r"/providers/Microsoft\.Storage/storageAccounts/([a-z0-9]{3,24})", re.I)
_ARM_COG = re.compile(r"/providers/Microsoft\.CognitiveServices/accounts/([A-Za-z0-9_.-]+)", re.I)
_ARM_SB = re.compile(r"/providers/Microsoft\.ServiceBus/namespaces/([A-Za-z0-9-]+)", re.I)
_SUBSCRIPTION_OR_MG = re.compile(
    r"^(?:/subscriptions/[0-9a-fA-F-]+(?:/resourceGroups/[^/]+)?|/providers/Microsoft\.Management/managementGroups/[^/]+|/)$",
    re.I,
)


def parse_scope(raw: str) -> tuple[str, str, str] | None:
    """Parse an Entra ID OAuth scope string into `(scope, resource, host)`.

    Accepts `https://...` / `api://...` resource scopes as well as Graph/AppRole shorthand
    like `User.Read`, `Directory.Read.All`, or `<guid>/.default`. Returns None for empty or
    malformed strings.

    Args:
        raw: Raw scope string from a `get_token` or `acquire_token_for_client` call.

    Returns:
        `(normalized_scope, resource, host)` or None if not a valid Entra scope.
    """
    text = raw.strip()
    if not text or not _SCOPE_TOKEN.fullmatch(text):
        return None
    lower = text.lower()
    if lower.startswith(("https://", "http://", "api://")):
        parsed = urlparse(text)
        netloc = (parsed.hostname or "").lower()
        if not netloc:
            return None
        resource = f"{parsed.scheme.lower()}://{netloc}"
        host = "" if parsed.scheme.lower() == "api" else netloc
        return text, resource, host
    if "/" in text:
        prefix = text.split("/", 1)[0]
        if _GUID.fullmatch(prefix):
            known = KNOWN_RESOURCE_APPS.get(prefix.lower())
            if known:
                return text, known[0], known[1]
            return text, f"api://{prefix.lower()}", ""
        return None
    # Shorthand permission scopes (e.g., `.default`, `User.Read`, `offline_access` ignored).
    if "." in text and not text.startswith(".") and not text.endswith("."):
        return text, "Microsoft Graph", "graph.microsoft.com"
    return None


def resolve_resource_app(app_id: str) -> tuple[str, str]:
    """Return `(display_name, host)` for a known Entra resource app ID, or `(app_id, '')`.

    Args:
        app_id: Entra resource application GUID.

    Returns:
        `(display_name, primary_host)` tuple.
    """
    clean = app_id.strip().lower()
    return KNOWN_RESOURCE_APPS.get(clean, (clean, ""))


def resolve_graph_role(role_id_or_name: str) -> tuple[str, bool]:
    """Return `(role_name, is_privileged)` for a Microsoft Graph app role GUID or name.

    Args:
        role_id_or_name: Microsoft Graph app role GUID or role value name.

    Returns:
        `(role_name, is_privileged)` tuple.
    """
    clean = role_id_or_name.strip()
    known = KNOWN_GRAPH_ROLES.get(clean.lower())
    if known is not None:
        return known
    return clean, clean in PRIVILEGED_GRAPH_ROLES


def resolve_rbac_role(role_name_or_id: str) -> str:
    """Resolve a role definition name or GUID/resource-id suffix to its canonical role name.

    Args:
        role_name_or_id: Azure RBAC role definition name, GUID, or full ARM resource ID.

    Returns:
        Canonical Azure RBAC role name.
    """
    clean = role_name_or_id.strip()
    tail = clean.rsplit("/", 1)[-1].lower()
    if tail in KNOWN_RBAC_ROLE_IDS:
        return KNOWN_RBAC_ROLE_IDS[tail]
    return clean


def host_for_arm_scope(scope: str) -> str:
    """Infer the primary Azure data/control-plane endpoint host for an ARM RBAC scope.

    Args:
        scope: ARM resource ID or subscription/management-group scope string.

    Returns:
        Inferred Azure endpoint hostname, or empty string if unknown.
    """
    if m := _ARM_VAULT.search(scope):
        return f"{m.group(1).lower()}.vault.azure.net"
    if m := _ARM_STORAGE.search(scope):
        return f"{m.group(1).lower()}.blob.core.windows.net"
    if _ARM_COG.search(scope):
        return "cognitiveservices.azure.com"
    if m := _ARM_SB.search(scope):
        return f"{m.group(1).lower()}.servicebus.windows.net"
    if scope.startswith("/") or "management.azure.com" in scope.lower():
        return "management.azure.com"
    return ""


def is_broad_permission(auth_kind: str, permission: str, scope: str = "") -> bool:
    """Return whether an Entra/RBAC permission grant is over-broad or high-privilege.

    Args:
        auth_kind: Permission category (`rbac`, `app-role`, `api-access`, `graph`, `keyvault-policy`).
        permission: Role name, Graph permission value, or comma-separated Key Vault actions.
        scope: Optional ARM scope string for RBAC broadness checks.

    Returns:
        True when the grant is considered over-broad or high-privilege.
    """
    kind = auth_kind.strip().lower()
    perm = permission.strip()
    if kind == "rbac":
        if perm in BROAD_RBAC_ROLES:
            return True
        return bool(
            perm == "Key Vault Administrator" and _SUBSCRIPTION_OR_MG.fullmatch(scope.strip())
        )
    if kind in ("app-role", "api-access", "graph"):
        return perm in PRIVILEGED_GRAPH_ROLES
    if kind == "keyvault-policy":
        parts = {p.strip().lower() for p in perm.split(",") if p.strip()}
        return "all" in parts or {"get", "list", "set", "delete"} <= parts
    return False


def cloud_endpoints(cloud_name: str) -> tuple[str, str, str]:
    """Return `(authority_host, graph_host, management_host)` for an Azure CLI cloud name.

    Args:
        cloud_name: Azure CLI cloud name (e.g. `AzureCloud`, `AzureUSGovernment`).

    Returns:
        `(authority_host, graph_host, management_host)` tuple.
    """
    return CLOUD_ENDPOINTS.get(cloud_name, CLOUD_ENDPOINTS["AzureCloud"])
