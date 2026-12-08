"""
AuditGuard 制度条款切片索引（只读）

复用 ``agent.py:CLAUSE_DEFINITION_PATTERN`` 的顶格行首锚定正则精确提取
合法条款；遇到下一顶格条款、Markdown 标题（``#``）或水平分隔线（``---``）
立即截断，确保缩进反例 ``POL-9.9`` 永远不会混入任何条款正文。

同时提供历史规则引用别名白名单（Rule A → POL-2.1、Rule B → POL-1.2），
对不在白名单内的编号或包含路径穿越字符的输入一律返回 ``None``，由 BFF
层映射为 404 ``POLICY_CLAUSE_NOT_FOUND``。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from auditguard.agent import CLAUSE_DEFINITION_PATTERN

__all__ = [
    "LEGACY_RULE_REF_TO_CLAUSE",
    "PolicyClause",
    "PolicyIndex",
    "PolicyIndexError",
]

# 历史确定性规则标签 → 合法制度条款编号（与 evals/run_eval.py 同源）
LEGACY_RULE_REF_TO_CLAUSE: dict[str, str] = {
    "Rule A: 住宿/交通硬超标": "POL-2.1",
    "Rule B: 跨单拆单规避审批": "POL-1.2",
}

_CLAUSE_LINE_PATTERN = re.compile(
    r"^-\s*\*\*(?P<clause_id>POL-\d+\.\d+(?:\.\d+)?)\*\*"
    r"\s*[：:]\s*\*\*(?P<title>[^*]+)\*\*(?P<rest>.*)$"
)
_CLAUSE_ID_PATTERN = re.compile(r"^POL-\d+\.\d+(?:\.\d+)?$")
_MAX_CLAUSE_REF_LENGTH = 200


class PolicyIndexError(ValueError):
    """制度文件不可读或未解析出任何合法条款。"""


@dataclass(frozen=True)
class PolicyClause:
    """单条制度条款的不可变切片。"""

    clause_id: str
    chapter: str
    title: str
    body_text: str
    line_number: int


@dataclass(frozen=True)
class PolicyIndex:
    """制度文档全文与合法条款切片索引。"""

    version: str
    raw_text: str
    clauses: dict[str, PolicyClause]

    def __post_init__(self) -> None:
        if not isinstance(self.version, str) or not self.version.strip():
            raise PolicyIndexError("制度版本号不能为空白字符串")
        if not self.clauses:
            raise PolicyIndexError("制度文件未解析出任何合法条款")

    @property
    def valid_clause_ids(self) -> frozenset[str]:
        """顶格解析出的合法条款白名单。"""
        return frozenset(self.clauses)

    def ordered_clauses(self) -> tuple[PolicyClause, ...]:
        """按行号顺序返回全部条款。"""
        return tuple(
            sorted(self.clauses.values(), key=lambda item: item.line_number)
        )

    @staticmethod
    def normalize_ref(clause_ref: str) -> str | None:
        """
        将外部条款引用归一化为合法 ``POL-x.y`` 编号。

        - 历史别名（Rule A / Rule B）按白名单精确映射；
        - 仅接受 ``POL-数字.数字[.数字]`` 形态（大小写归一）；
        - 含 ``/``、``\\``、``..``、NUL、换行等路径穿越/注入字符一律拒绝；
        - ``POL-9.9`` 形态合法但不在白名单，由 ``get_clause`` 返回 None。
        """
        if not isinstance(clause_ref, str):
            return None
        # 控制字符必须在 strip 之前检查：否则 "POL-3.1%0A"（解码后尾部换行）
        # 会被 strip 洗白成合法编号。别名本身不含控制字符，不受影响。
        if any(ch in clause_ref for ch in ("\x00", "\n", "\r", "\t")):
            return None
        ref = clause_ref.strip()
        if not ref or len(ref) > _MAX_CLAUSE_REF_LENGTH:
            return None
        if ref in LEGACY_RULE_REF_TO_CLAUSE:
            return LEGACY_RULE_REF_TO_CLAUSE[ref]
        if ".." in ref:
            return None
        if any(ch in ref for ch in ("/", "\\")):
            return None
        normalized = ref.upper()
        if not _CLAUSE_ID_PATTERN.fullmatch(normalized):
            return None
        return normalized

    def get_clause(self, clause_ref: str) -> PolicyClause | None:
        """按外部引用（含别名）查询条款；不在白名单返回 None。"""
        normalized = self.normalize_ref(clause_ref)
        if normalized is None:
            return None
        return self.clauses.get(normalized)

    @classmethod
    def from_text(cls, raw_text: str, *, version: str) -> PolicyIndex:
        """解析制度全文并构建条款索引。"""
        if not isinstance(raw_text, str):
            raise PolicyIndexError("制度全文必须为字符串")
        clauses = _parse_clauses(raw_text)
        return cls(version=version, raw_text=raw_text, clauses=clauses)

    @classmethod
    def from_file(cls, path: Path | str) -> PolicyIndex:
        """从 UTF-8 制度文件加载索引，版本号取自文件名 stem。"""
        file_path = Path(path)
        try:
            raw_text = file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise PolicyIndexError("制度文件不可读") from exc
        version = file_path.stem.strip()
        if not version:
            raise PolicyIndexError("无法从制度文件路径提取有效版本号")
        return cls.from_text(raw_text, version=version)


def _parse_clauses(raw_text: str) -> dict[str, PolicyClause]:
    """逐行解析顶格条款，遇到标题/下一顶格条款/水平线即截断正文。"""
    lines = raw_text.splitlines()
    clauses: dict[str, PolicyClause] = {}
    current_chapter = ""

    index = 0
    total_lines = len(lines)
    while index < total_lines:
        line = lines[index]

        if line.lstrip().startswith("#"):
            current_chapter = line.lstrip().lstrip("#").strip()
            index += 1
            continue

        definition = CLAUSE_DEFINITION_PATTERN.match(line)
        if definition is None:
            index += 1
            continue

        clause_id = definition.group(1)
        title_match = _CLAUSE_LINE_PATTERN.match(line)
        title = title_match.group("title").strip() if title_match else ""

        if title_match is not None:
            rest = title_match.group("rest").strip()
        else:
            rest = line[definition.end():].strip()
        if rest.startswith("——"):
            rest = rest[2:]
        elif rest.startswith("—"):
            rest = rest[1:]
        rest = rest.strip()

        body_parts: list[str] = []
        if rest:
            body_parts.append(rest)

        next_index = index + 1
        while next_index < total_lines:
            candidate = lines[next_index]
            candidate_stripped = candidate.strip()
            if CLAUSE_DEFINITION_PATTERN.match(candidate):
                break
            if candidate.lstrip().startswith("#"):
                break
            if candidate_stripped.startswith("---"):
                break
            body_parts.append(candidate.rstrip())
            next_index += 1

        clauses[clause_id] = PolicyClause(
            clause_id=clause_id,
            chapter=current_chapter,
            title=title,
            body_text="\n".join(body_parts).strip(),
            line_number=index + 1,
        )
        index = next_index

    return clauses
