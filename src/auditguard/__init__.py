"""AuditGuard Agent - Expense claim compliance pre-auditing"""

from auditguard.agent import (
    AuditAgent,
    LLMClient,
    LLMCompletion,
    OpenAICompatibleClient,
    OpenAIConfig,
    PolicyDocument,
    check_rule_c,
)
from auditguard.audit_log import (
    AuditDecisionLogEntry,
    AuditLogger,
    HumanOverrideRecord,
)
from auditguard.rules import (
    DEFAULT_AUTO_PASS_LIMITS,
    AutoPassLimits,
    audit_claim,
    audit_raw_claim,
    check_auto_pass_limit,
    check_rule_a,
    check_rule_b,
)
from auditguard.schemas import (
    Alert,
    AuditExecutionTrace,
    AuditResult,
    ExpenseClaim,
    LLMUsage,
    RuleCReviewOutput,
    RuleCViolation,
)

__all__ = [
    "DEFAULT_AUTO_PASS_LIMITS",
    "Alert",
    "AuditAgent",
    "AuditDecisionLogEntry",
    "AuditExecutionTrace",
    "AuditLogger",
    "AuditResult",
    "AutoPassLimits",
    "ExpenseClaim",
    "HumanOverrideRecord",
    "LLMClient",
    "LLMCompletion",
    "LLMUsage",
    "OpenAICompatibleClient",
    "OpenAIConfig",
    "PolicyDocument",
    "RuleCReviewOutput",
    "RuleCViolation",
    "audit_claim",
    "audit_raw_claim",
    "check_auto_pass_limit",
    "check_rule_a",
    "check_rule_b",
    "check_rule_c",
]

__version__ = "0.1.0"
