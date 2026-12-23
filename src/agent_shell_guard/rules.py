"""Built-in shell safety rule catalog and rule checker exports."""
from __future__ import annotations

from agent_shell_guard.models import RuleSpec
from agent_shell_guard.rules_catalog_agents import AGENT_BUILTIN_RULES
from agent_shell_guard.rules_catalog_core import CORE_BUILTIN_RULES
from agent_shell_guard.rules_cloud import check_cloud_and_k8s_rules
from agent_shell_guard.rules_db import check_database_rules
from agent_shell_guard.rules_docker import check_docker_rules
from agent_shell_guard.rules_fs_git import check_filesystem_and_git_rules
from agent_shell_guard.rules_net_tty import check_network_secrets_and_tty
from agent_shell_guard.rules_persist_evasion import check_persistence_and_evasion
from agent_shell_guard.rules_pkg import check_package_supply_chain

BUILTIN_RULES: tuple[RuleSpec, ...] = CORE_BUILTIN_RULES + AGENT_BUILTIN_RULES

__all__ = [
    "AGENT_BUILTIN_RULES",
    "BUILTIN_RULES",
    "CORE_BUILTIN_RULES",
    "check_cloud_and_k8s_rules",
    "check_database_rules",
    "check_docker_rules",
    "check_filesystem_and_git_rules",
    "check_network_secrets_and_tty",
    "check_package_supply_chain",
    "check_persistence_and_evasion",
]
