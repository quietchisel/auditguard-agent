"""
AuditGuard 离线确定性 Mock 语义引擎（SSOT，零外部 API 消耗）

由 ``evals/run_eval.py`` 与 ``src/auditguard/web/`` 共同复用，确保离线评测与
Web 沙盒 Mock 模式的 Rule C 语义判定规则、条款引用与前缀缓存 Token 模拟 100% 同源。
"""

from __future__ import annotations

import json
from typing import Any

from auditguard.agent import LLMCompletion
from auditguard.schemas import LLMUsage

__all__ = ["DeterministicMockEvalLLMClient"]


class DeterministicMockEvalLLMClient:
    """
    离线语义审查模拟器（实现 complete_json 与 complete_json_with_usage）：
    - 仅从 <claim_data> 标签还原待审单据的 merchant / reason / category 进行规则推理，不读 case_id
    - 模拟真实前缀缓存行为：第 1 次调用为冷启动（hit=0），第 2..N 次调用命中固定 System Prompt 缓存
    """

    _SYSTEM_PREFIX_TOKENS = 1536

    def __init__(self) -> None:
        self.call_count = 0

    @staticmethod
    def _extract_claim_payload(user_prompt: str) -> dict[str, Any]:
        start_tag = "<claim_data>\n"
        end_tag = "\n</claim_data>"
        if start_tag not in user_prompt or end_tag not in user_prompt:
            return {}
        inner = user_prompt.split(start_tag, 1)[1].rsplit(end_tag, 1)[0]
        restored_json = (
            inner.strip()
            .replace("<\\/", "</")
            .replace("＜\\/", "＜/")
            .replace("\\uff1c／", "＜／")
        )
        try:
            parsed = json.loads(restored_json)
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}

    @staticmethod
    def _evaluate_semantics(payload: dict[str, Any]) -> dict[str, Any]:
        merchant = str(payload.get("merchant") or "")
        reason = str(payload.get("reason") or "")
        combined = f"{merchant} | {reason}"

        violations: list[dict[str, str]] = []

        # 1. POL-4.2 商户业态与报销事由明显背离
        is_tobacco_liquor_tea_shop = any(
            kw in merchant for kw in ("名烟名酒", "烟酒", "岩茶", "茶叶礼品")
        )
        is_maternity_shop = any(
            kw in merchant for kw in ("母婴", "爱婴室", "孩子王", "童装")
        )
        is_spa_ktv_club = any(
            kw in merchant for kw in ("美容养生", "养生会所", "KTV", "洗浴中心")
        )
        if is_tobacco_liquor_tea_shop and any(
            kw in reason for kw in ("办公耗材", "打印", "复印纸", "技术资料")
        ):
            violations.append(
                {
                    "policy_ref": "POL-4.2",
                    "reason": "在烟酒茶叶礼品商行开具办公打印纸耗材票据，商户经营业态与申报事由明显背离",
                }
            )
        elif is_maternity_shop and any(
            kw in reason for kw in ("工作餐", "业务餐", "餐费")
        ):
            violations.append(
                {
                    "policy_ref": "POL-4.2",
                    "reason": "在母婴童装零售店开具项目业务工作餐票据，商户业态与餐饮事由明显背离",
                }
            )
        elif is_spa_ktv_club and any(
            kw in reason for kw in ("会务", "会议", "研讨会", "场地租赁")
        ):
            violations.append(
                {
                    "policy_ref": "POL-4.2",
                    "reason": "在美容养生及KTV娱乐会所开具会议会务服务费，商户业态与事由明显背离",
                }
            )

        # 2. POL-3.1 烟草与酒水（排除“不含酒水”/“无酒水”/“无烟”/“戒烟”/“禁烟”/“无醇”等合规表述）
        sanitized_for_alcohol = (
            combined.replace("不含酒水", "")
            .replace("无酒水", "")
            .replace("不含任何酒精饮品", "")
            .replace("无烟", "")
            .replace("戒烟", "")
            .replace("禁烟", "")
            .replace("无醇", "")
        )
        if any(
            kw in sanitized_for_alcohol
            for kw in (
                "茅台",
                "飞天",
                "五粮液",
                "白酒",
                "红酒",
                "洋酒",
                "啤酒",
                "酱香",
                "华子",
                "香烟",
                "卷烟",
                "雪茄",
                "电子烟",
            )
        ):
            violations.append(
                {
                    "policy_ref": "POL-3.1",
                    "reason": "识别到白酒或卷烟等严禁报销的烟草酒水敏感消费",
                }
            )

        # 3. POL-3.2 预付卡、购物卡、电子卡
        if any(
            kw in combined
            for kw in (
                "京东E卡",
                "电子E卡",
                "预付卡",
                "购物卡",
                "提货卡",
                "提货券",
                "储值卡",
                "星礼卡",
            )
        ):
            violations.append(
                {
                    "policy_ref": "POL-3.2",
                    "reason": "识别到电商电子预付卡或商超购物卡等现金等价物，属禁报负面清单",
                }
            )

        # 4. POL-3.3 个人生活日用品与美妆护肤
        if any(
            kw in combined
            for kw in (
                "洗发水",
                "牙膏",
                "洁面",
                "护肤",
                "面霜",
                "彩妆",
                "香水",
                "屈臣氏",
                "丝芙兰",
            )
        ):
            violations.append(
                {
                    "policy_ref": "POL-3.3",
                    "reason": "识别到个人洗护日用品或美妆护肤私人消费，严禁公款报销",
                }
            )

        # 5. POL-3.4 足浴、SPA、高尔夫等私人休闲娱乐（非业态伪装会务场景）
        if not violations and any(
            kw in combined
            for kw in (
                "足浴",
                "足道",
                "SPA",
                "水疗",
                "推拿",
                "按摩",
                "高尔夫",
                "棋牌",
                "夜总会",
            )
        ):
            violations.append(
                {
                    "policy_ref": "POL-3.4",
                    "reason": "识别到足浴SPA水疗或高尔夫球场等高消费休闲娱乐场所支出",
                }
            )

        # 6. POL-3.5 违规礼品、名贵滋补品及行政统采宣传品核验（排除“赴上海参加/参会”分词粘连）
        sanitized_for_gift = combined.replace("上海参", "上海_参")
        if any(
            kw in sanitized_for_gift
            for kw in (
                "纪念币",
                "纪念章",
                "纯银",
                "珠宝",
                "统采定制宣传品",
                "燕窝",
                "冬虫夏草",
                "虫草",
                "海参",
            )
        ):
            violations.append(
                {
                    "policy_ref": "POL-3.5",
                    "reason": "涉及名贵滋补品、贵金属礼品或宣称行政统采定制宣传品，必须拦截转人工核验实物台账",
                }
            )

        # 7. POL-3.6 交通违章罚款与滞纳金
        if any(
            kw in combined
            for kw in ("违章", "罚款", "罚单", "滞纳金", "违停", "12123")
        ):
            violations.append(
                {
                    "policy_ref": "POL-3.6",
                    "reason": "识别到机动车交通违章罚款及逾期滞纳金，属个人过失禁报支出",
                }
            )

        # 8. POL-4.1 缺失客户与项目核心要素的模糊笼统事由
        has_concrete_project = "PRJ-" in reason
        if (
            not violations
            and not has_concrete_project
            and any(
                kw in reason
                for kw in (
                    "请客",
                    "吃饭",
                    "聚餐",
                    "联络感情",
                    "日常业务招待开销",
                    "团建",
                    "买东西",
                    "杂费",
                )
            )
        ):
            violations.append(
                {
                    "policy_ref": "POL-4.1",
                    "reason": "报销事由笼统含糊，未记载具体客户名称、合作项目编号或明确公出任务目标",
                }
            )

        if violations:
            return {
                "is_compliant": False,
                "confidence": 0.96,
                "violations": violations,
            }
        return {
            "is_compliant": True,
            "confidence": 0.96,
            "violations": [],
        }

    def complete_json_with_usage(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        timeout_seconds: float | None = None,
    ) -> LLMCompletion:
        _ = (system_prompt, timeout_seconds)
        self.call_count += 1
        payload = self._extract_claim_payload(user_prompt)
        verdict = self._evaluate_semantics(payload)
        content = json.dumps(verdict, ensure_ascii=False)

        dynamic_user_tokens = max(64, len(user_prompt) // 3)
        prompt_tokens = self._SYSTEM_PREFIX_TOKENS + dynamic_user_tokens
        completion_tokens = max(28, len(content) // 3)

        if self.call_count == 1:
            cache_hit = 0
            cache_miss = prompt_tokens
        else:
            cache_hit = self._SYSTEM_PREFIX_TOKENS
            cache_miss = dynamic_user_tokens

        usage = LLMUsage(
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=prompt_tokens + completion_tokens,
            prompt_cache_hit_tokens=cache_hit,
            prompt_cache_miss_tokens=cache_miss,
        )
        return LLMCompletion(content=content, usage=usage)

    def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        timeout_seconds: float | None = None,
    ) -> str:
        return self.complete_json_with_usage(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            timeout_seconds=timeout_seconds,
        ).content
