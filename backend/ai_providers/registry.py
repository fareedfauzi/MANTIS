"""Single source of truth for MANTIS AI provider metadata, categories, auth methods, and capabilities.

This module separates three orthogonal concepts:
  1. Provider identity (`id`, `label`, `omni_id`, `aliases`)
  2. Authentication method (`auth_method`: api_key | optional_api_key | cli_session | oauth_pkce)
  3. Execution transport (`transport`: openai_compatible | anthropic | gemini | azure_openai | ollama | chatgpt_oauth | cli_subprocess)

Direct OAuth (`chatgpt_oauth`) is NEVER modeled as CLI execution; OpenAI Codex CLI (`codex_cli`)
is a distinct CLI tool provider in the `cli` category.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import deployment_config

CATEGORY_API_KEY = "api_key"
CATEGORY_LOCAL = "local"
CATEGORY_CLI = "cli"
CATEGORY_ACCOUNT = "account"

CATEGORIES: Tuple[Dict[str, str], ...] = (
    {"id": CATEGORY_API_KEY, "label": "API Key Based"},
    {"id": CATEGORY_LOCAL, "label": "Local-Hosted LLM"},
    {"id": CATEGORY_CLI, "label": "CLI Tools"},
    {"id": CATEGORY_ACCOUNT, "label": "Account / OAuth"},
)
CATEGORY_IDS = frozenset(c["id"] for c in CATEGORIES)

AUTH_API_KEY = "api_key"
AUTH_OPTIONAL_API_KEY = "optional_api_key"
AUTH_CLI_SESSION = "cli_session"
AUTH_OAUTH_PKCE = "oauth_pkce"

TRANSPORT_OPENAI = "openai_compatible"
TRANSPORT_ANTHROPIC = "anthropic"
TRANSPORT_GEMINI = "gemini"
TRANSPORT_AZURE_OPENAI = "azure_openai"
TRANSPORT_OLLAMA = "ollama"
TRANSPORT_CHATGPT_OAUTH = "chatgpt_oauth"
TRANSPORT_CLI = "cli_subprocess"

DEFAULT_PROVIDER_ID = "openai"
DEFAULT_TIMEOUT_SECONDS = 30
DEFAULT_MAX_OUTPUT_TOKENS = 2200
MIN_TIMEOUT_SECONDS = 5
MAX_TIMEOUT_SECONDS = 300
MIN_OUTPUT_TOKENS = 128
MAX_OUTPUT_TOKENS = 32768


@dataclass(frozen=True)
class CLISpec:
    """Platform-aware executable discovery and invocation spec for CLI providers."""

    default_binary: str
    windows_candidates: Tuple[str, ...]
    posix_candidates: Tuple[str, ...]
    version_args: Tuple[str, ...] = ("--version",)
    model_flag: str = "--model"
    supports_model_flag: bool = True
    stdin_prompt: bool = True
    requires_gh_copilot_check: bool = False


@dataclass(frozen=True)
class ProviderSpec:
    """Canonical specification for an AI provider across MANTIS AI, Binary Lab, Omni IDB, and Genesect."""

    id: str
    label: str
    category: str
    auth_method: str
    transport: str
    omni_id: str
    default_endpoint: str = ""
    models_url: str = ""
    supports_model_discovery: bool = False
    supports_streaming: bool = False
    supports_structured_output: bool = False
    supports_custom_endpoint: bool = True
    aliases: Tuple[str, ...] = ()
    env_key_names: Tuple[str, ...] = ()
    cli_spec: Optional[CLISpec] = None
    serial_only: bool = False
    description: str = ""

    @property
    def requires_endpoint(self) -> bool:
        return self.category in (CATEGORY_API_KEY, CATEGORY_LOCAL)

    @property
    def requires_api_key(self) -> bool:
        return self.auth_method == AUTH_API_KEY

    @property
    def accepts_api_key(self) -> bool:
        return self.auth_method in (AUTH_API_KEY, AUTH_OPTIONAL_API_KEY)

    @property
    def requires_executable(self) -> bool:
        return self.transport == TRANSPORT_CLI

    @property
    def requires_oauth(self) -> bool:
        return self.auth_method == AUTH_OAUTH_PKCE

    def fields(self) -> Dict[str, bool]:
        return {
            "endpoint": self.requires_endpoint,
            "api_key": self.accepts_api_key,
            "api_key_required": self.requires_api_key,
            "executable_path": self.requires_executable,
            "oauth_account": self.requires_oauth,
            "model": True,
            "timeout_seconds": True,
            "max_output_tokens": True,
        }

    def to_public_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "omni_id": self.omni_id,
            "label": self.label,
            "category": self.category,
            "auth_method": self.auth_method,
            "transport": self.transport,
            "adapter": self.transport,
            "default_endpoint": self.default_endpoint,
            "endpoint": self.default_endpoint,
            "models_url": self.models_url,
            "api_key_required": self.requires_api_key,
            "accepts_api_key": self.accepts_api_key,
            "requires_endpoint": self.requires_endpoint,
            "requires_executable": self.requires_executable,
            "requires_oauth": self.requires_oauth,
            "supports_model_discovery": self.supports_model_discovery,
            "supports_streaming": self.supports_streaming,
            "supports_structured_output": self.supports_structured_output,
            "supports_custom_endpoint": self.supports_custom_endpoint,
            "serial_only": self.serial_only,
            "fields": self.fields(),
            "description": self.description,
        }


PROVIDERS_ORDERED: Tuple[ProviderSpec, ...] = (
    # --- Category 1: API Key Based ---
    ProviderSpec(
        id="openai",
        label="OpenAI",
        category=CATEGORY_API_KEY,
        auth_method=AUTH_API_KEY,
        transport=TRANSPORT_OPENAI,
        omni_id="OpenAI",
        default_endpoint="https://api.openai.com/v1/chat/completions",
        models_url="https://developers.openai.com/api/docs/models",
        supports_model_discovery=True,
        supports_streaming=True,
        supports_structured_output=True,
        aliases=("OpenAI", "openai_api"),
        env_key_names=("OPENAI_API_KEY",),
        description="Official OpenAI API (GPT and o-series models).",
    ),
    ProviderSpec(
        id="anthropic",
        label="Anthropic Claude",
        category=CATEGORY_API_KEY,
        auth_method=AUTH_API_KEY,
        transport=TRANSPORT_ANTHROPIC,
        omni_id="Anthropic",
        default_endpoint="https://api.anthropic.com/v1/messages",
        models_url="https://docs.anthropic.com/en/docs/about-claude/models/overview",
        supports_model_discovery=True,
        supports_streaming=True,
        supports_structured_output=True,
        aliases=("Anthropic", "claude", "claude_api"),
        env_key_names=("ANTHROPIC_API_KEY",),
        description="Official Anthropic Messages API.",
    ),
    ProviderSpec(
        id="gemini",
        label="Google Gemini",
        category=CATEGORY_API_KEY,
        auth_method=AUTH_API_KEY,
        transport=TRANSPORT_GEMINI,
        omni_id="GoogleGemini",
        default_endpoint="https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
        models_url="https://ai.google.dev/gemini-api/docs/models",
        supports_model_discovery=True,
        supports_streaming=True,
        supports_structured_output=True,
        aliases=("GoogleGemini", "Gemini", "google_gemini", "google"),
        env_key_names=("GEMINI_API_KEY", "GOOGLE_API_KEY"),
        description="Official Google Gemini Generative Language API.",
    ),
    ProviderSpec(
        id="deepseek",
        label="DeepSeek",
        category=CATEGORY_API_KEY,
        auth_method=AUTH_API_KEY,
        transport=TRANSPORT_OPENAI,
        omni_id="DeepSeek",
        default_endpoint="https://api.deepseek.com/chat/completions",
        models_url="https://api-docs.deepseek.com/quick_start/pricing",
        supports_model_discovery=True,
        supports_streaming=True,
        supports_structured_output=True,
        aliases=("DeepSeek",),
        env_key_names=("DEEPSEEK_API_KEY",),
        description="Official DeepSeek API.",
    ),
    ProviderSpec(
        id="openrouter",
        label="OpenRouter",
        category=CATEGORY_API_KEY,
        auth_method=AUTH_API_KEY,
        transport=TRANSPORT_OPENAI,
        omni_id="OpenRouter",
        default_endpoint="https://openrouter.ai/api/v1/chat/completions",
        models_url="https://openrouter.ai/models",
        supports_model_discovery=True,
        supports_streaming=True,
        supports_structured_output=True,
        aliases=("OpenRouter",),
        env_key_names=("OPENROUTER_API_KEY",),
        description="OpenRouter unified model gateway.",
    ),
    ProviderSpec(
        id="groq",
        label="Groq",
        category=CATEGORY_API_KEY,
        auth_method=AUTH_API_KEY,
        transport=TRANSPORT_OPENAI,
        omni_id="Groq",
        default_endpoint="https://api.groq.com/openai/v1/chat/completions",
        models_url="https://console.groq.com/docs/models",
        supports_model_discovery=True,
        supports_streaming=True,
        supports_structured_output=True,
        aliases=("Groq",),
        env_key_names=("GROQ_API_KEY",),
        description="Groq LPU inference API.",
    ),
    ProviderSpec(
        id="together",
        label="Together AI",
        category=CATEGORY_API_KEY,
        auth_method=AUTH_API_KEY,
        transport=TRANSPORT_OPENAI,
        omni_id="Together",
        default_endpoint="https://api.together.xyz/v1/chat/completions",
        models_url="https://docs.together.ai/docs/serverless-models",
        supports_model_discovery=True,
        supports_streaming=True,
        supports_structured_output=True,
        aliases=("Together", "together_ai"),
        env_key_names=("TOGETHER_API_KEY",),
        description="Together AI serverless inference API.",
    ),
    ProviderSpec(
        id="mistral",
        label="Mistral AI",
        category=CATEGORY_API_KEY,
        auth_method=AUTH_API_KEY,
        transport=TRANSPORT_OPENAI,
        omni_id="Mistral",
        default_endpoint="https://api.mistral.ai/v1/chat/completions",
        models_url="https://docs.mistral.ai/getting-started/models/models_overview/",
        supports_model_discovery=True,
        supports_streaming=True,
        supports_structured_output=True,
        aliases=("Mistral", "mistral_ai"),
        env_key_names=("MISTRAL_API_KEY",),
        description="Official Mistral AI API.",
    ),
    ProviderSpec(
        id="xai",
        label="xAI (Grok)",
        category=CATEGORY_API_KEY,
        auth_method=AUTH_API_KEY,
        transport=TRANSPORT_OPENAI,
        omni_id="xAI",
        default_endpoint="https://api.x.ai/v1/chat/completions",
        models_url="https://docs.x.ai/docs/models",
        supports_model_discovery=True,
        supports_streaming=True,
        supports_structured_output=True,
        aliases=("xAI", "grok"),
        env_key_names=("XAI_API_KEY",),
        description="Official xAI Grok API.",
    ),
    ProviderSpec(
        id="azure_openai",
        label="Azure OpenAI",
        category=CATEGORY_API_KEY,
        auth_method=AUTH_API_KEY,
        transport=TRANSPORT_AZURE_OPENAI,
        omni_id="AzureOpenAI",
        default_endpoint="https://YOUR-RESOURCE.openai.azure.com/openai/deployments/YOUR-DEPLOYMENT/chat/completions?api-version=2024-10-21",
        models_url="https://learn.microsoft.com/en-us/azure/ai-foundry/foundry-models/concepts/models-sold-directly-by-azure",
        supports_model_discovery=False,
        supports_streaming=True,
        supports_structured_output=True,
        aliases=("AzureOpenAI", "azure"),
        env_key_names=("AZURE_OPENAI_API_KEY",),
        description="Azure OpenAI Service deployment endpoint (api-key header).",
    ),
    ProviderSpec(
        id="openai_compatible",
        label="Custom OpenAI-Compatible",
        category=CATEGORY_API_KEY,
        auth_method=AUTH_OPTIONAL_API_KEY,
        transport=TRANSPORT_OPENAI,
        omni_id="OpenAICompatible",
        default_endpoint="http://localhost:8000/v1/chat/completions",
        models_url="",
        supports_model_discovery=True,
        supports_streaming=True,
        supports_structured_output=True,
        aliases=("OpenAICompatible", "custom", "custom_openai"),
        env_key_names=(),
        description="Any OpenAI-compatible HTTP endpoint (vLLM, DashScope, MiniMax, Qwen, corporate gateway).",
    ),
    # --- Category 2: Local-Hosted LLM ---
    ProviderSpec(
        id="ollama",
        label="Ollama",
        category=CATEGORY_LOCAL,
        auth_method=AUTH_OPTIONAL_API_KEY,
        transport=TRANSPORT_OLLAMA,
        omni_id="Ollama",
        default_endpoint="http://localhost:11434/api/chat",
        models_url="https://ollama.com/library",
        supports_model_discovery=True,
        supports_streaming=True,
        supports_structured_output=True,
        aliases=("Ollama",),
        env_key_names=(),
        serial_only=True,
        description="Local or self-hosted Ollama server.",
    ),
    ProviderSpec(
        id="lmstudio",
        label="LM Studio",
        category=CATEGORY_LOCAL,
        auth_method=AUTH_OPTIONAL_API_KEY,
        transport=TRANSPORT_OPENAI,
        omni_id="LMStudio",
        default_endpoint="http://localhost:1234/v1/chat/completions",
        models_url="https://lmstudio.ai/models",
        supports_model_discovery=True,
        supports_streaming=True,
        supports_structured_output=True,
        aliases=("LMStudio", "lm_studio"),
        env_key_names=(),
        serial_only=True,
        description="Local LM Studio OpenAI-compatible server.",
    ),
    ProviderSpec(
        id="litellm",
        label="LiteLLM Proxy",
        category=CATEGORY_LOCAL,
        auth_method=AUTH_OPTIONAL_API_KEY,
        transport=TRANSPORT_OPENAI,
        omni_id="LiteLLM",
        default_endpoint="http://localhost:4000/v1/chat/completions",
        models_url="https://docs.litellm.ai/docs/providers",
        supports_model_discovery=True,
        supports_streaming=True,
        supports_structured_output=True,
        aliases=("LiteLLM", "litellm_proxy"),
        env_key_names=(),
        description="Self-hosted LiteLLM OpenAI-compatible proxy.",
    ),
    # --- Category 3: CLI Tools ---
    ProviderSpec(
        id="claude_code",
        label="Claude Code CLI",
        category=CATEGORY_CLI,
        auth_method=AUTH_CLI_SESSION,
        transport=TRANSPORT_CLI,
        omni_id="ClaudeCode",
        default_endpoint="",
        models_url="https://code.claude.com/docs/en/model-config",
        supports_model_discovery=False,
        supports_streaming=False,
        supports_structured_output=False,
        supports_custom_endpoint=False,
        aliases=("claude_desktop", "ClaudeCode", "claude-code", "claude_cli"),
        cli_spec=CLISpec(
            default_binary="claude",
            windows_candidates=(
                "claude.exe",
                "claude.cmd",
                "claude",
                "~\\AppData\\Roaming\\npm\\claude.cmd",
                "~\\AppData\\Local\\Programs\\claude\\claude.exe",
                "~/.local/bin/claude.exe",
            ),
            posix_candidates=(
                "claude",
                "~/.local/bin/claude",
                "~/.npm-global/bin/claude",
                "/usr/local/bin/claude",
                "/opt/homebrew/bin/claude",
            ),
            version_args=("--version",),
            model_flag="--model",
            supports_model_flag=True,
            stdin_prompt=True,
        ),
        serial_only=True,
        description="Anthropic Claude Code CLI using its own authenticated CLI session.",
    ),
    ProviderSpec(
        id="codex_cli",
        label="OpenAI Codex CLI",
        category=CATEGORY_CLI,
        auth_method=AUTH_CLI_SESSION,
        transport=TRANSPORT_CLI,
        omni_id="CodexCLI",
        default_endpoint="",
        models_url="https://developers.openai.com/codex/models",
        supports_model_discovery=False,
        supports_streaming=False,
        supports_structured_output=False,
        supports_custom_endpoint=False,
        aliases=("CodexCLI", "codex", "openai_codex"),
        cli_spec=CLISpec(
            default_binary="codex",
            windows_candidates=(
                "codex.exe",
                "codex.cmd",
                "codex",
                "~\\AppData\\Roaming\\npm\\codex.cmd",
                "~/.local/bin/codex.exe",
            ),
            posix_candidates=(
                "codex",
                "~/.local/bin/codex",
                "~/.npm-global/bin/codex",
                "/usr/local/bin/codex",
                "/opt/homebrew/bin/codex",
            ),
            version_args=("--version",),
            model_flag="--model",
            supports_model_flag=True,
            stdin_prompt=True,
        ),
        serial_only=True,
        description="OpenAI Codex CLI executing locally with its own CLI session.",
    ),
    ProviderSpec(
        id="antigravity",
        label="Antigravity CLI (agy)",
        category=CATEGORY_CLI,
        auth_method=AUTH_CLI_SESSION,
        transport=TRANSPORT_CLI,
        omni_id="AntigravityCLI",
        default_endpoint="",
        models_url="https://antigravity.google/docs/models",
        supports_model_discovery=False,
        supports_streaming=False,
        supports_structured_output=False,
        supports_custom_endpoint=False,
        aliases=("AntigravityCLI", "agy", "antigravity_cli"),
        cli_spec=CLISpec(
            default_binary="agy",
            windows_candidates=(
                "~\\AppData\\Local\\agy\\bin\\agy.exe",
                "~\\AppData\\Local\\agy\\bin\\agy.cmd",
                "agy.exe",
                "agy.cmd",
                "agy",
                "C:\\Program Files\\Google\\Antigravity\\agy.exe",
                "C:\\Program Files\\Antigravity\\agy.exe",
            ),
            posix_candidates=(
                "agy",
                "~/.local/bin/agy",
                "/usr/local/bin/agy",
                "/opt/antigravity/bin/agy",
            ),
            version_args=("--version",),
            model_flag="--model",
            supports_model_flag=True,
            stdin_prompt=False,
        ),
        serial_only=True,
        description="Google Antigravity CLI (agy) in non-interactive print mode.",
    ),
    ProviderSpec(
        id="copilot_cli",
        label="GitHub Copilot CLI",
        category=CATEGORY_CLI,
        auth_method=AUTH_CLI_SESSION,
        transport=TRANSPORT_CLI,
        omni_id="CopilotCLI",
        default_endpoint="",
        models_url="https://docs.github.com/en/copilot/reference/ai-models/supported-models",
        supports_model_discovery=False,
        supports_streaming=False,
        supports_structured_output=False,
        supports_custom_endpoint=False,
        aliases=("copilot", "CopilotCLI", "github_copilot"),
        cli_spec=CLISpec(
            default_binary="copilot",
            windows_candidates=(
                "copilot.exe",
                "copilot.cmd",
                "copilot",
                "~\\AppData\\Roaming\\npm\\copilot.cmd",
                "gh.exe",
                "C:\\Program Files\\GitHub CLI\\gh.exe",
            ),
            posix_candidates=(
                "copilot",
                "~/.local/bin/copilot",
                "~/.npm-global/bin/copilot",
                "/usr/local/bin/copilot",
                "gh",
            ),
            version_args=("--version",),
            model_flag="--model",
            supports_model_flag=True,
            stdin_prompt=False,
            requires_gh_copilot_check=True,
        ),
        serial_only=True,
        description="GitHub Copilot CLI (standalone `copilot` or `gh copilot` extension).",
    ),
    ProviderSpec(
        id="opencode",
        label="OpenCode CLI",
        category=CATEGORY_CLI,
        auth_method=AUTH_CLI_SESSION,
        transport=TRANSPORT_CLI,
        omni_id="OpenCode",
        default_endpoint="",
        models_url="https://opencode.ai/docs/models",
        supports_model_discovery=False,
        supports_streaming=False,
        supports_structured_output=False,
        supports_custom_endpoint=False,
        aliases=("OpenCode", "opencode_cli"),
        cli_spec=CLISpec(
            default_binary="opencode",
            windows_candidates=(
                "opencode.exe",
                "opencode.cmd",
                "opencode",
                "~\\AppData\\Roaming\\npm\\opencode.cmd",
                "~/.opencode/bin/opencode.exe",
            ),
            posix_candidates=(
                "opencode",
                "~/.opencode/bin/opencode",
                "~/.local/bin/opencode",
                "~/.npm-global/bin/opencode",
                "/usr/local/bin/opencode",
            ),
            version_args=("--version",),
            model_flag="--model",
            supports_model_flag=True,
            stdin_prompt=False,
        ),
        serial_only=True,
        description="OpenCode CLI using its own configured provider session.",
    ),
    # --- Category 4: Account / OAuth ---
    ProviderSpec(
        id="chatgpt_oauth",
        label="ChatGPT / Codex Account (OAuth)",
        category=CATEGORY_ACCOUNT,
        auth_method=AUTH_OAUTH_PKCE,
        transport=TRANSPORT_CHATGPT_OAUTH,
        omni_id="ChatGPTAccount",
        default_endpoint="",
        models_url="https://developers.openai.com/api/docs/models",
        supports_model_discovery=True,
        supports_streaming=True,
        supports_structured_output=True,
        supports_custom_endpoint=False,
        aliases=("chatgpt_desktop", "ChatGPTAccount", "chatgpt", "chatgpt_account", "openai_oauth"),
        serial_only=True,
        description="Direct OpenAI ChatGPT / Codex OAuth (loopback PKCE). Uses OpenAI Responses API directly (not CLI).",
    ),
)

PROVIDER_BY_ID: Dict[str, ProviderSpec] = {spec.id: spec for spec in PROVIDERS_ORDERED}
PROVIDER_BY_OMNI_ID: Dict[str, ProviderSpec] = {spec.omni_id: spec for spec in PROVIDERS_ORDERED}

_ALIAS_MAP: Dict[str, str] = {}
for _spec in PROVIDERS_ORDERED:
    _ALIAS_MAP[_spec.id.lower()] = _spec.id
    _ALIAS_MAP[_spec.omni_id.lower()] = _spec.id
    for _alias in _spec.aliases:
        _ALIAS_MAP[_alias.lower()] = _spec.id

ACCOUNT_OAUTH_UNAVAILABLE: Tuple[Dict[str, str], ...] = (
    {
        "id": "anthropic_oauth",
        "label": "Anthropic Claude (Claude.ai login)",
        "reason": "Anthropic does not permit third-party applications to offer Claude.ai consumer OAuth sign-in.",
        "alternative": "Use an Anthropic API key (API Key Based -> Anthropic Claude) or Claude Code CLI (CLI Tools).",
    },
    {
        "id": "qwen_oauth",
        "label": "Qwen (OAuth)",
        "reason": "The Qwen OAuth free tier was discontinued; current sign-in is scoped to Qwen Code's own CLI rather than third-party OAuth.",
        "alternative": "Use a DashScope / Qwen API key via Custom OpenAI-Compatible (API Key Based).",
    },
    {
        "id": "minimax_oauth",
        "label": "MiniMax (OAuth)",
        "reason": "MiniMax OAuth is restricted to registered partner agents; MANTIS has no public OAuth client registration.",
        "alternative": "Use a MiniMax API key via Custom OpenAI-Compatible (API Key Based).",
    },
    {
        "id": "xai_oauth",
        "label": "xAI Grok (SuperGrok OAuth)",
        "reason": "xAI does not publish a general third-party developer OAuth flow for SuperGrok subscriptions.",
        "alternative": "Use an xAI API key (API Key Based -> xAI).",
    },
)


def resolve_provider_id(raw_id: Any, *, strict: bool = False) -> Optional[str]:
    """Normalize any canonical or legacy provider ID to its canonical MANTIS ID.

    Never silently substitutes OpenAI for unknown providers.
    """
    text = str(raw_id or "").strip()
    if not text:
        if strict:
            raise ValueError("AI provider is required.")
        return None
    canonical = _ALIAS_MAP.get(text.lower())
    if canonical:
        return canonical
    if strict:
        raise ValueError(f"Unsupported AI provider: {text!r}")
    return None


def get_provider_spec(raw_id: Any, *, strict: bool = True) -> Optional[ProviderSpec]:
    pid = resolve_provider_id(raw_id, strict=strict)
    if not pid:
        return None
    return PROVIDER_BY_ID[pid]


def to_omni_provider_id(raw_id: Any) -> str:
    spec = get_provider_spec(raw_id, strict=True)
    return spec.omni_id


def provider_category(raw_id: Any) -> str:
    spec = get_provider_spec(raw_id, strict=False)
    return spec.category if spec else CATEGORY_API_KEY


def providers_for_category(category: str) -> List[ProviderSpec]:
    return [spec for spec in PROVIDERS_ORDERED if spec.category == category]


def has_interactive_desktop_browser() -> bool:
    """Return True if this host can launch an interactive local browser for loopback OAuth."""
    if deployment_config.is_server_mode():
        return False
    if sys.platform.startswith(("win", "darwin")):
        return True
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def oauth_interactive_signin_reason() -> str:
    """Explain why interactive OAuth browser sign-in cannot run on this host, or '' when allowed."""
    if deployment_config.is_server_mode():
        return (
            "Interactive browser OAuth sign-in is disabled in shared Team Server mode "
            "because the server cannot open a browser on the analyst's machine. "
            "Use an API Key Based provider or a server-hosted LLM instead."
        )
    if not has_interactive_desktop_browser():
        return (
            "Interactive ChatGPT OAuth sign-in requires a desktop session "
            "(Windows, macOS, or Linux with DISPLAY/WAYLAND_DISPLAY). "
            "On a headless host, use an API key or a local/self-hosted provider."
        )
    return ""


def provider_host_capability(
    spec: ProviderSpec,
    *,
    is_admin: bool = True,
    is_server_mode: Optional[bool] = None,
) -> Dict[str, Any]:
    """Capability-based platform and deployment-mode evaluation for a provider.

    Replaces blanket Linux bans with accurate capability checks for Windows, Linux, and Server mode.
    """
    server_mode = deployment_config.is_server_mode() if is_server_mode is None else bool(is_server_mode)
    platform_name = "windows" if sys.platform.startswith("win") else ("macos" if sys.platform == "darwin" else "linux")

    if spec.category == CATEGORY_CLI:
        if server_mode and not is_admin:
            return {
                "supported": False,
                "reason": "CLI tools execute binaries on the MANTIS host and require administrator privileges in Team Server mode.",
                "platform": platform_name,
                "server_mode": server_mode,
                "requires_admin": True,
            }
        return {
            "supported": True,
            "reason": "",
            "platform": platform_name,
            "server_mode": server_mode,
            "requires_admin": server_mode,
        }

    if spec.category == CATEGORY_ACCOUNT:
        signin_reason = oauth_interactive_signin_reason()
        if server_mode:
            return {
                "supported": False,
                "interactive_signin_supported": False,
                "reason": signin_reason,
                "platform": platform_name,
                "server_mode": server_mode,
                "requires_admin": False,
            }
        # On workstation (Windows/macOS/Linux), inference works whenever valid OAuth tokens exist;
        # interactive sign-in additionally needs a desktop browser session.
        return {
            "supported": True,
            "interactive_signin_supported": not bool(signin_reason),
            "interactive_signin_reason": signin_reason,
            "reason": "",
            "platform": platform_name,
            "server_mode": server_mode,
            "requires_admin": False,
        }

    if spec.category == CATEGORY_LOCAL:
        if server_mode and not is_admin:
            return {
                "supported": False,
                "reason": "Local-hosted host-loopback LLM configuration requires administrator privileges in Team Server mode.",
                "platform": platform_name,
                "server_mode": server_mode,
                "requires_admin": True,
            }
        return {
            "supported": True,
            "reason": "",
            "platform": platform_name,
            "server_mode": server_mode,
            "requires_admin": server_mode,
        }

    return {
        "supported": True,
        "reason": "",
        "platform": platform_name,
        "server_mode": server_mode,
        "requires_admin": False,
    }


def is_reasoning_model(model: str) -> bool:
    """Detect OpenAI/Azure/DeepSeek reasoning models that require special request parameters."""
    m = str(model or "").strip().lower()
    if not m:
        return False
    # Strip provider prefix like openai/o3-mini or azure/...
    base = m.rsplit("/", 1)[-1]
    if base in ("o1", "o3", "o4") or base.startswith(("o1-", "o3-", "o4-", "gpt-5")):
        return True
    if base in ("deepseek-reasoner", "deepseek-r1") or "deepseek-r1" in base:
        return True
    return False


def uses_max_completion_tokens(provider_id: str, model: str) -> bool:
    """Return True when the provider/model expects `max_completion_tokens` instead of `max_tokens`."""
    if provider_id not in ("openai", "azure_openai"):
        return False
    m = str(model or "").strip().lower().rsplit("/", 1)[-1]
    return m in ("o1", "o3", "o4") or m.startswith(("o1-", "o3-", "o4-", "gpt-5"))


def omits_temperature(provider_id: str, model: str) -> bool:
    """Return True when the provider/model rejects explicit `temperature`."""
    m = str(model or "").strip().lower().rsplit("/", 1)[-1]
    if provider_id in ("openai", "azure_openai"):
        return m in ("o1", "o3", "o4") or m.startswith(("o1-", "o3-", "o4-", "gpt-5"))
    if provider_id == "deepseek" and (m == "deepseek-reasoner" or "deepseek-r1" in m):
        return True
    return False
