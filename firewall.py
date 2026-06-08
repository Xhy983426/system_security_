
import re
import json
import time
import hashlib
import threading
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field
from collections import defaultdict
import yaml
from pymysql.cursors import DictCursor
from flask import Flask, request, jsonify
from loguru import logger
from collections import defaultdict, deque
from datetime import datetime, timedelta
import statistics
import sys

# ==================== 数据结构定义 ====================

@dataclass
class UserContext:
    """用户上下文"""
    user_id: str
    role: str  # admin, operator, finance, merchant, auditor
    merchant_id: Optional[str] = None
    source_ip: str = "unknown"


@dataclass

class ParsedSQL:
    """解析后的SQL信息"""
    raw_sql: str
    sql_type: str
    tables: List[str]
    has_union: bool
    has_where: bool
    is_high_risk: bool
    risk_reasons: List[str] = field(default_factory=list)
    # 如果下面这些字段在 parse 中使用了，也要加上
    columns: List[str] = field(default_factory=list)
    where_conditions: List[str] = field(default_factory=list)
    risk_score: int = 0
    sensitive_tables: List[Dict] = field(default_factory=list)  # 命中的敏感表详情
    max_table_sensitivity_score: int = 0  # 最高敏感表分数

    # 新增：响应检测相关
    expected_tenant_id: Optional[str] = None  # 期望的租户ID
    expected_user_id: Optional[str] = None  # 期望的用户ID
    row_owner_column: Optional[str] = None  # 行所属者列名

# ==================== SQL解析模块 ====================

class SimpleSQLParser:
    """增强版SQL解析器"""

    def __init__(self, high_risk_keywords: List[str], critical_table_combinations: List[List[str]]):
        self.high_risk_keywords = high_risk_keywords
        self.critical_table_combinations = critical_table_combinations

    def parse(self, sql: str, table_sensitivity_map: Dict = None) -> ParsedSQL:
        sql_upper = sql.upper().strip()

        # 识别SQL类型
        sql_type = self._detect_sql_type(sql_upper)

        # 提取表名
        tables = self._extract_tables(sql_upper)

        # 提取列名
        columns = self._extract_columns(sql_upper)

        # 提取WHERE条件
        where_conditions = self._extract_where_conditions(sql)

        # 检测UNION
        has_union = "UNION" in sql_upper

        # 检测WHERE
        has_where = "WHERE" in sql_upper

        # 新增：计算表敏感度分数
        sensitive_tables = []
        max_table_score = 0

        if table_sensitivity_map:
            for table in tables:
                table_lower = table.lower().strip('`').strip("'").strip('"')
                if table_lower in table_sensitivity_map:
                    table_info = table_sensitivity_map[table_lower]
                    sensitive_tables.append({
                        "table": table,
                        "level": table_info["level"],
                        "score": table_info["score"]
                    })
                    max_table_score = max(max_table_score, table_info["score"])

        # 风险检测和评分
        is_high_risk, risk_score, risk_reasons = self._check_risk_with_score(sql_upper, tables, max_table_score)

        for st in sensitive_tables:
            if st["level"] == "high":
                risk_reasons.insert(0, f"访问高敏感表: {st['table']} (+{st['score']}分)")
            elif st["level"] == "medium":
                risk_reasons.append(f"访问中敏感表: {st['table']} (+{st['score']}分)")

        # 新增：提取期望的租户ID和用户ID
        expected_tenant_id = self._extract_tenant_condition(sql)
        expected_user_id = self._extract_user_condition(sql)
        row_owner_column = self._infer_owner_column(tables)


        return ParsedSQL(
            raw_sql=sql,
            sql_type=sql_type,
            tables=tables,
            columns=columns,
            where_conditions=where_conditions,
            has_union=has_union,
            has_where=has_where,
            is_high_risk=is_high_risk,
            risk_score=risk_score,
            risk_reasons=risk_reasons,
            sensitive_tables = sensitive_tables,
            max_table_sensitivity_score = max_table_score,
            expected_tenant_id = expected_tenant_id,
            expected_user_id = expected_user_id,
            row_owner_column = row_owner_column
        )

    def _detect_sql_type(self, sql_upper: str) -> str:
        if sql_upper.startswith("SELECT"):
            return "SELECT"
        elif sql_upper.startswith("INSERT"):
            return "INSERT"
        elif sql_upper.startswith("UPDATE"):
            return "UPDATE"
        elif sql_upper.startswith("DELETE"):
            return "DELETE"
        return "UNKNOWN"

    def _extract_tables(self, sql_upper: str) -> List[str]:
        tables = []
        from_match = re.search(r'FROM\s+([^\s\(\)]+)', sql_upper)
        if from_match:
            tables.append(from_match.group(1).strip())
        join_matches = re.findall(r'JOIN\s+([^\s\(\)]+)', sql_upper)
        tables.extend(join_matches)
        return list(set(tables))

    def _extract_columns(self, sql_upper: str) -> List[str]:
        columns = []
        # 提取SELECT后的列名
        select_match = re.search(r'SELECT\s+(.*?)\s+FROM', sql_upper, re.DOTALL)
        if select_match:
            col_str = select_match.group(1)
            for col in col_str.split(','):
                col_clean = col.strip().split(' ')[0].split('(')[0]
                if col_clean and col_clean != '*':
                    columns.append(col_clean)
        return columns

    def _extract_where_conditions(self, sql: str) -> List[str]:
        conditions = []
        where_match = re.search(r'WHERE\s+(.+?)(?:\s+(?:ORDER|GROUP|LIMIT|$))', sql, re.IGNORECASE | re.DOTALL)
        if where_match:
            conditions.append(where_match.group(1).strip())
        return conditions

    def _check_risk_with_score(self, sql_upper: str, tables: List[str], table_sensitivity_score: int = 0) -> Tuple[bool, int, List[str]]:
        risk_score = 0
        reasons = []

        # 1. 检查高危关键词 (每个+2分)
        for keyword in self.high_risk_keywords:
            if keyword.upper() in sql_upper:
                reasons.append(f"高危关键词: {keyword}")
                risk_score += 2

        # 2. 检查恒等条件 (+3分)
        if re.search(r"1\s*=\s*1|'1'\s*=\s*'1'", sql_upper):
            reasons.append("恒等条件注入(1=1)")
            risk_score += 3

        # 3. 检查OR注入 (+2分)
        if re.search(r'\bOR\s+\w+\s*=', sql_upper):
            reasons.append("疑似OR注入")
            risk_score += 2

        # 4. 检查注释绕过 (+1分)
        if "/*" in sql_upper or "--" in sql_upper:
            reasons.append("包含SQL注释")
            risk_score += 1

        # 5. 检查跨敏感表查询 (+3分)
        for combo in self.critical_table_combinations:
            if all(table in str(tables) for table in combo):
                reasons.append(f"跨敏感表查询: {combo}")
                risk_score += 3

        # 6. 检查无WHERE的UPDATE/DELETE (+4分)
        if sql_upper.startswith(("UPDATE", "DELETE")) and "WHERE" not in sql_upper:
            reasons.append("无WHERE条件的更新/删除操作")
            risk_score += 4

        # 7. 检查大批量查询 (+1分)
        if "COUNT(*)" in sql_upper and "LIMIT" not in sql_upper:
            reasons.append("可能的大批量查询")
            risk_score += 1

        # 8. 新增：表敏感度分数加成（直接累加）
        if table_sensitivity_score > 0:
            risk_score += table_sensitivity_score

        is_high_risk = risk_score >= 3
        return is_high_risk, risk_score, reasons

    def _extract_tenant_condition(self, sql: str) -> Optional[str]:
        """提取SQL中的租户条件，如 merchant_id = 'xxx'"""
        patterns = [
            r"merchant_id\s*=\s*['\"]([^'\"]+)['\"]",
            r"tenant_id\s*=\s*['\"]([^'\"]+)['\"]",
            r"store_id\s*=\s*['\"]([^'\"]+)['\"]"
        ]
        for pattern in patterns:
            match = re.search(pattern, sql, re.IGNORECASE)
            if match:
                return match.group(1)
        return None

    def _extract_user_condition(self, sql: str) -> Optional[str]:
        """提取SQL中的用户条件，如 user_id = 'xxx'"""
        patterns = [
            r"user_id\s*=\s*['\"]([^'\"]+)['\"]",
            r"uid\s*=\s*['\"]([^'\"]+)['\"]",
            r"creator_id\s*=\s*['\"]([^'\"]+)['\"]"
        ]
        for pattern in patterns:
            match = re.search(pattern, sql, re.IGNORECASE)
            if match:
                return match.group(1)
        return None

    def _infer_owner_column(self, tables: List[str]) -> Optional[str]:
        """推断表的拥有者列"""
        owner_mapping = {
            'orders': 'user_id',
            'payments': 'user_id',
            'merchants': 'merchant_id',
            'users': 'user_id'
        }
        for table in tables:
            table_lower = table.lower().strip('`')
            if table_lower in owner_mapping:
                return owner_mapping[table_lower]
        return None


# ==================== SQL改写模块 ====================

class SQLRewriter:
    """SQL改写器"""

    def inject_tenant_filter(self, sql: str, merchant_id: str) -> str:
        """强制注入租户隔离条件"""
        sql_upper = sql.upper()

        # 如果已经有merchant_id条件，不重复注入
        if "MERCHANT_ID" in sql_upper:
            return sql

        # 根据SQL类型注入
        if sql_upper.strip().startswith("SELECT"):
            if "WHERE" in sql_upper:
                sql += f" AND merchant_id = '{merchant_id}'"
            else:
                sql += f" WHERE merchant_id = '{merchant_id}'"
        elif sql_upper.strip().startswith("UPDATE"):
            if "WHERE" in sql_upper:
                sql += f" AND merchant_id = '{merchant_id}'"
            else:
                sql += f" WHERE merchant_id = '{merchant_id}'"

        return sql

    def mask_sensitive_columns(self, sql: str, sensitive_columns: Dict[str, List[str]]) -> str:
        """屏蔽敏感列"""
        result_sql = sql

        for table, columns in sensitive_columns.items():
            for col in columns:
                # 将敏感列替换为脱敏值
                pattern = rf'\b{col}\b'
                result_sql = re.sub(pattern, f"'{'*' * 6}' as {col}", result_sql, flags=re.IGNORECASE)

        return result_sql

    def block_injection(self, sql: str, parsed: ParsedSQL) -> str:
        """阻断注入攻击 - 正确改写UNION"""

        # UNION 查询的智能改写
        if parsed.has_union and parsed.sql_type == "SELECT":
            # 如果已经有 WHERE 条件且不是恒等条件，可能不是注入
            if parsed.has_where and parsed.risk_score < 5:
                logger.info(f"UNION查询已有WHERE条件，风险较低: {sql[:100]}")
                return sql

            # 否则添加假条件阻断
            logger.warning(f"为UNION查询添加阻断条件: {sql[:200]}")

            # 分割 UNION 查询
            parts = re.split(r'(\bUNION\b)', sql, flags=re.IGNORECASE)
            result_parts = []

            for i, part in enumerate(parts):
                if part.upper().strip() == 'UNION':
                    result_parts.append(part)
                    continue

                # 处理每个 SELECT 子句
                part_upper = part.upper()
                if 'SELECT' in part_upper:
                    if 'WHERE' in part_upper:
                        # 已有 WHERE，添加 AND 1=0
                        # 找到 WHERE 的位置
                        where_match = re.search(r'\bWHERE\b', part, re.IGNORECASE)
                        if where_match:
                            pos = where_match.end()
                            part = part[:pos] + ' 1=0 AND ' + part[pos:]
                    else:
                        # 没有 WHERE，在 FROM 之后添加 WHERE 1=0
                        from_match = re.search(r'\bFROM\s+[^\s]+\s*', part, re.IGNORECASE)
                        if from_match:
                            pos = from_match.end()
                            part = part[:pos] + ' WHERE 1=0 ' + part[pos:]

                result_parts.append(part)

            return ''.join(result_parts)

        # 无WHERE的UPDATE/DELETE
        if parsed.sql_type in ["UPDATE", "DELETE"] and not parsed.has_where:
            sql += " WHERE 1=0"
            logger.warning(f"阻断无WHERE条件操作: {parsed.sql_type}")

        return sql

    def add_result_limit(self, sql: str, limit: int = 1000) -> str:
        """限制结果集大小"""
        sql_upper = sql.upper()

        if "SELECT" in sql_upper and "LIMIT" not in sql_upper:
            sql += f" LIMIT {limit}"

        return sql


    def block_constant_condition(self, sql: str) -> str:
        """阻断恒等条件注入 (OR 1=1 等)"""
        # 检测并替换恒等条件
        patterns = [
            (r"(?i)\bOR\s+1\s*=\s*1\b", "AND 1=0"),  # OR 1=1 → AND 1=0
            (r"(?i)\bAND\s+1\s*=\s*1\b", "AND 1=0"),  # AND 1=1 → AND 1=0
            (r"(?i)WHERE\s+1\s*=\s*1\b", "WHERE 1=0"),  # WHERE 1=1 → WHERE 1=0
        ]

        result = sql
        for pattern, replacement in patterns:
            if re.search(pattern, sql):
                result = re.sub(pattern, replacement, result, flags=re.IGNORECASE)
                logger.warning(f"阻断恒等条件: {pattern}")

        return result

# ==================== 风险检测模块 ====================

class RiskDetector:
    """增强版风险检测器"""

    def __init__(self, blacklist_ttl: int = 300, risk_actions: Dict = None, risk_thresholds: Dict = None):
        self.blacklist_ips = set()
        self.blacklist_users = set()
        self.request_count = defaultdict(list)
        self.union_attempts = defaultdict(list)  # 新增：检测UNION暴力探测
        self.blacklist_ttl = blacklist_ttl
        self.risk_actions = risk_actions or {
            "low": {"action": "allow", "alert": False},
            "medium": {"action": "allow", "alert": True},
            "high": {"action": "block", "alert": True, "blacklist": True}
        }
        self.risk_thresholds = risk_thresholds or {"low": 0, "medium": 4, "high": 8}

        self.query_history = defaultdict(deque)  # 用户查询历史
        self.row_count_history = defaultdict(deque)  # 返回行数历史
        self.batch_query_threshold = 100# 单次查询超过10万行视为大批量
        self.burst_window_seconds = 1  # 检测窗口（秒）
        self.burst_threshold = 3  # 窗口内超过3次大批量查询触发告警
        self.row_count_baseline_days = 7  # 基线学习天数（生产环境可配置）
        self.row_count_growth_threshold = 10  # ← 添加这一行！行数增长超过10倍告警
        # 替换原来的代码
        self.rate_limit_config = {
            "low": {"rate": 10, "window": 1},
            "medium": {"rate": 7, "window": 1},
            "high": {"rate": 5, "window": 1}
        }
        for level, actions in self.risk_actions.items():
            rate_limit = actions.get('rate_limit')
            if rate_limit:
                self.rate_limit_config[level] = {
                    'rate': rate_limit,  # 每秒允许的请求数
                    'window': 1  # 窗口大小（秒）
                }



    def check(self, sql: str, parsed: ParsedSQL, user: UserContext) -> Tuple[str, List[str], str]:
        """
        返回: (action, reasons, risk_level)
        """
        reasons = []

        # 1. 检查黑名单
        if user.source_ip in self.blacklist_ips:
            return "block", [f"IP {user.source_ip} 在黑名单中"], "high"
        if user.user_id in self.blacklist_users:
            return "block", [f"用户 {user.user_id} 在黑名单中"], "high"

        # 2. 基础风险分 = SQL解析的风险分（已包含表敏感度）
        base_risk_score = parsed.risk_score

        # 3. 额外风险调整（上下文相关）
        extra_score = 0

        # 3.1 角色权限检查（影响风险等级）
        role_check = self._check_role_permission(user, parsed)
        if role_check:
            reasons.append(role_check)
            extra_score += 3  # 权限违规加3分

        # 3.2 运营人员修改订单状态（高风险行为）
        if user.role == "operator" and parsed.sql_type == "UPDATE" and "orders" in [t.lower() for t in parsed.tables]:
            reasons.append("运营人员不能直接修改订单状态")
            extra_score += 5

        # 3.3 商家越权访问（访问不是自己的高敏感表）
        if user.role == "merchant" and parsed.max_table_sensitivity_score >= 4:
            if "users" in [t.lower() for t in parsed.tables] or "payments" in [t.lower() for t in parsed.tables]:
                reasons.append("商家越权访问核心敏感表")
                extra_score += 8

        # 最终风险分
        final_score = base_risk_score + extra_score

        # 4. 确定风险等级（使用配置的阈值或默认值）
        thresholds = getattr(self, 'risk_thresholds', {'low': 0, 'medium': 4, 'high': 8})

        if final_score >= thresholds.get('high', 8):
            risk_level = "high"
        elif final_score >= thresholds.get('medium', 4):
            risk_level = "medium"
        else:
            risk_level = "low"

        # 5. 检查频率限制（只有达到中风险才检查）
        if risk_level in self.rate_limit_config:  # 只对配置了限流的等级检查
            rate_check = self._check_rate_limit(user, risk_level)  # 传入 risk_level
            if rate_check:
                risk_level = "high"
                reasons.append(rate_check)

        # 6. 检查UNION暴力探测
        if parsed.has_union:
            union_check = self._check_union_probing(user, parsed)
            if union_check:
                risk_level = "high"
                reasons.append(union_check)

        if len(parsed.tables) >= 2 and not parsed.has_where:
            reasons.append("多表JOIN缺少WHERE条件，存在数据泄露风险")
            final_score = max(final_score, 8)  # 强制设为高风险分数
            risk_level = "high"

        # 确定动作
        action_config = self.risk_actions.get(risk_level, self.risk_actions["low"])
        action = action_config["action"]

        # 高风险自动加入黑名单
        if action_config.get("blacklist") and action == "block":
            self.add_to_blacklist(user.source_ip, "ip")

        # 记录风险详情到日志
        logger.info(f"风险评分: {final_score} (基础:{base_risk_score}+额外:{extra_score}), 等级: {risk_level}")

        return action, reasons, risk_level

    def _check_union_probing(self, user: UserContext, parsed: ParsedSQL) -> Optional[str]:
        """检测UNION暴力探测"""
        key = f"{user.merchant_id or user.user_id}"
        now = time.time()

        # 记录这次的UNION特征
        union_signature = parsed.raw_sql[:100]
        self.union_attempts[key] = [(ts, sig) for ts, sig in self.union_attempts[key] if now - ts < 10]
        self.union_attempts[key].append((now, union_signature))

        # 去重统计
        unique_patterns = len(set(sig for _, sig in self.union_attempts[key]))
        if unique_patterns > 5:
            self.add_to_blacklist(user.source_ip, "ip")
            return f"UNION暴力探测: 10秒内{unique_patterns}种不同模式"

        return None

    def _check_rate_limit(self, user: UserContext, risk_level: str = None) -> Optional[str]:
        """检查请求频率 - 根据风险等级使用不同的限流阈值"""
        if not risk_level:
            return None

        # 获取该风险等级的限流配置
        rate_cfg = self.rate_limit_config.get(risk_level)
        if not rate_cfg:
            return None  # 该等级没有限流配置

        rate_limit = rate_cfg['rate']  # 从配置读取，如 5 或 3
        window_seconds = rate_cfg['window']

        key = f"{user.source_ip}:{user.user_id}"
        now = time.time()
        cutoff = now - window_seconds

        # 清理过期记录
        self.request_count[key] = [(ts, lvl) for ts, lvl in self.request_count[key] if ts > cutoff]

        # 统计窗口内的请求数
        request_count = len(self.request_count[key])

        if request_count >= rate_limit:
            self.add_to_blacklist(user.source_ip, "ip")
            logger.warning(f"用户 {user.user_id} 请求频率超限: {request_count}/{rate_limit} 次/{window_seconds}秒")
            return f"请求频率超过限制({rate_limit}次/秒)，已加入黑名单"

        # 记录本次请求
        self.request_count[key].append((now, risk_level))
        return None

    def _check_role_permission(self, user: UserContext, parsed: ParsedSQL) -> Optional[str]:
        """检查角色权限"""
        if user.role == "merchant" and not user.merchant_id:
            return "商家角色缺少merchant_id"

        if user.role == "auditor" and parsed.sql_type != "SELECT":
            return f"审计人员不能执行{parsed.sql_type}操作"

        if user.role == "merchant" and "users" in parsed.tables:
            return "商家不能访问用户表"

        return None

    def add_to_blacklist(self, target: str, target_type: str = "ip"):
        if target_type == "ip":
            self.blacklist_ips.add(target)
            logger.warning(f"IP {target} 已加入黑名单，持续{self.blacklist_ttl}秒")
        else:
            self.blacklist_users.add(target)

        threading.Timer(self.blacklist_ttl, lambda: self._remove_from_blacklist(target, target_type)).start()

    def _remove_from_blacklist(self, target: str, target_type: str):
        if target_type == "ip":
            self.blacklist_ips.discard(target)
        else:
            self.blacklist_users.discard(target)
        logger.info(f"{target} 已从黑名单移除")

    def get_risk_level(self, risk_score: int) -> str:
        if risk_score >= 4:
            return "high"
        elif risk_score >= 2:
            return "medium"
        return "low"

    def check_batch_query_burst(self, user: UserContext, parsed: ParsedSQL, result_row_count: int = None) -> Tuple[
        bool, List[str], int]:
        """
        检测大批量查询突增
        返回: (是否异常, 原因列表, 额外分数)
        """
        reasons = []
        extra_score = 0
        key = f"{user.user_id}:{user.source_ip}"
        now = datetime.now()

        # 1. 单次大批量查询检测
        if result_row_count and result_row_count > self.batch_query_threshold:
            reasons.append(f"单次查询返回行数过多: {result_row_count} > {self.batch_query_threshold}")
            extra_score += 4

        # 2. 检测COUNT(*)大批量统计
        if "COUNT(*)" in parsed.raw_sql.upper() and parsed.sql_type == "SELECT":
            if not parsed.has_where or self._is_where_too_broad(parsed):
                reasons.append("大批量全表统计查询")
                extra_score += 3

        # 3. 检测短时间内的查询突增
        # 清理过期记录
        cutoff_time = now - timedelta(seconds=self.burst_window_seconds)
        while self.query_history[key] and self.query_history[key][0][0] < cutoff_time:
            self.query_history[key].popleft()

        # 记录本次查询
        self.query_history[key].append((now, parsed.sql_type, parsed.tables))

        # 统计窗口内的查询数量
        query_count = len(self.query_history[key])
        if query_count > self.burst_threshold * 2:  # 6次以上
            reasons.append(f"短时间内查询突增: {query_count}次/{self.burst_window_seconds}秒")
            extra_score += 3

        # 4. 检测大量数据导出行为（连续大批量查询）
        if result_row_count:
            # 清理行数历史
            while self.row_count_history[key] and self.row_count_history[key][0][0] < cutoff_time:
                self.row_count_history[key].popleft()

            self.row_count_history[key].append((now, result_row_count))

            # 统计窗口内总返回行数
            total_rows = sum(r for _, r in self.row_count_history[key])
            if total_rows > self.batch_query_threshold * 2:
                reasons.append(f"窗口内累计返回行数过多: {total_rows}")
                extra_score += 5

            # 检测行数突增（与历史基线对比）
            if len(self.row_count_history[key]) >= 5:
                recent_rows = [r for _, r in list(self.row_count_history[key])[-3:]]
                avg_recent = statistics.mean(recent_rows) if recent_rows else 0

                # 与更早的记录对比
                earlier_rows = [r for _, r in list(self.row_count_history[key])[:-3]]
                if earlier_rows:
                    avg_earlier = statistics.mean(earlier_rows)
                    if avg_earlier > 0 and avg_recent / avg_earlier > self.row_count_growth_threshold:
                        reasons.append(
                            f"返回行数突增: {avg_recent:.0f} vs 基线 {avg_earlier:.0f} (增长{avg_recent / avg_earlier:.1f}倍)")
                        extra_score += 4

        # 5. 检测针对敏感表的大批量查询
        if parsed.max_table_sensitivity_score >= 4:  # 中/高敏感表
            if result_row_count and result_row_count > self.batch_query_threshold / 2:
                reasons.append(f"敏感表大批量查询: {parsed.tables}")
                extra_score += 3

        return len(reasons) > 0, reasons, extra_score

    def _is_where_too_broad(self, parsed: ParsedSQL) -> bool:
        """检测WHERE条件是否过于宽泛"""
        if not parsed.where_conditions:
            return True

        for condition in parsed.where_conditions:
            condition_upper = condition.upper()
            # 检测宽泛条件
            broad_patterns = [
                r"ID\s*>\s*0",
                r"ID\s*!=\s*-1",
                r"STATUS\s*!=\s*'DELETED'",
                r"1\s*=\s*1",
                r"TRUE",
                r"\*\s*=\s*\*"
            ]
            for pattern in broad_patterns:
                if re.search(pattern, condition_upper):
                    return True

        return False

    def check_data_exfiltration(self, user: UserContext, parsed: ParsedSQL, result_row_count: int = None) -> Tuple[
        bool, List[str], int]:
        """
        检测数据窃取行为
        """
        reasons = []
        extra_score = 0
        key = f"{user.user_id}:{user.source_ip}"

        # 1. 检测UNION + 大批量数据
        if parsed.has_union and result_row_count and result_row_count > 1000:
            reasons.append("UNION查询返回大量数据，疑似数据窃取")
            extra_score += 6

        # 2. 检测多表JOIN + 无WHERE条件
        if len(parsed.tables) >= 3 and not parsed.has_where:
            reasons.append(f"多表无条件JOIN查询: {parsed.tables}")
            extra_score += 5

        # 3. 检测高敏感表 + 无限制查询
        if parsed.max_table_sensitivity_score >= 8:  # 高敏感表
            if not parsed.has_where or self._is_where_too_broad(parsed):
                reasons.append(f"高敏感表无限制查询: {parsed.tables}")
                extra_score += 8

        # 4. 检测分页遍历（连续查询不同页码）
        extra_score += self._detect_pagination_traversal(user, parsed, reasons)

        return len(reasons) > 0, reasons, extra_score

    def _detect_pagination_traversal(self, user, parsed, reasons):
        """检测分页遍历行为，返回风险分数"""
        key = f"{user.user_id}:pagination"
        now = datetime.now()

        sql_upper = parsed.raw_sql.upper()
        limit_match = re.search(r'LIMIT\s+(\d+)', sql_upper)
        offset_match = re.search(r'OFFSET\s+(\d+)', sql_upper)

        if not (limit_match and offset_match):
            return 0  # 不是分页查询

        offset = int(offset_match.group(1))
        limit = int(limit_match.group(1))

        # 记录分页查询
        if not hasattr(self, 'pagination_history'):
            self.pagination_history = defaultdict(deque)

        self.pagination_history[key].append((now, offset))

        # 清理30秒外的记录
        cutoff = now - timedelta(seconds=30)
        while self.pagination_history[key] and self.pagination_history[key][0][0] < cutoff:
            self.pagination_history[key].popleft()

        # 检测遍历行为
        if len(self.pagination_history[key]) >= 5:
            offsets = [o for _, o in self.pagination_history[key]]
            is_increasing = all(offsets[i] < offsets[i + 1] for i in range(len(offsets) - 1))

            if is_increasing:
                max_offset = max(offsets)
                if max_offset > 800:  # 遍历超过1000条
                    reasons.append(f"检测到分页遍历行为，已获取{max_offset + limit}条数据")
                    return 8  # ← 返回高分！
                elif max_offset > 500:
                    reasons.append(f"分页遍历超过500条")
                    return 5  # ← 返回中分
                elif max_offset > 100:
                    reasons.append(f"分页遍历超过100条")
                    return 3  # ← 返回低分

        return 0

# ==================== 审计日志模块 ====================

class AuditLogger:
    """审计日志 - 哈希链防篡改"""

    def __init__(self, log_file: str = "firewall.log"):
        self.log_file = log_file
        self.last_hash = None
        self._lock = threading.Lock()

    def log(self, record: Dict):
        """记录审计日志"""
        with self._lock:
            # 计算哈希
            record["timestamp"] = datetime.now().isoformat()
            record["previous_hash"] = self.last_hash

            # 计算当前哈希
            hash_content = f"{record['timestamp']}{record['sql']}{record['action']}{self.last_hash}"
            record["hash"] = hashlib.sha256(hash_content.encode()).hexdigest()

            self.last_hash = record["hash"]

            # 写入文件
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")

    def verify_chain(self, os=None) -> bool:
        """验证日志链完整性"""
        if not os.path.exists(self.log_file):
            return True

        prev_hash = None
        with open(self.log_file, "r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                record = json.loads(line)

                # 验证哈希
                expected = hashlib.sha256(
                    f"{record['timestamp']}{record['sql']}{record['action']}{record['previous_hash']}".encode()
                ).hexdigest()

                if record["hash"] != expected:
                    logger.error(f"审计日志被篡改: {record}")
                    return False

                if prev_hash is not None and record["previous_hash"] != prev_hash:
                    logger.error(f"审计日志链断裂")
                    return False

                prev_hash = record["hash"]

        return True


# ==================== 告警模块 ====================

class AlertManager:
    """增强版告警管理器"""

    def __init__(self, dingtalk_webhook: str = None, email_config: Dict = None, email_templates: Dict = None):
        self.dingtalk_webhook = dingtalk_webhook
        self.email_config = email_config or {}

        self.email_templates = email_templates or {
            "medium": {
                "subject": "[SQL防火墙-中风险] {title}",
                "enabled": True
            },
            "high": {
                "subject": "[SQL防火墙-高风险] {title}",
                "enabled": True
            }
        }

    def send(self, title: str, content: str, level: str = "warning", channels: List[str] = None,context: Dict = None):
        """发送告警"""
        logger.warning(f"[{level.upper()}] {title}: {content}")


        if "email" in channels and self.email_config:
            self._send_email_with_template(title, content, level,context)

    def _send_email_with_template(self, title: str, content: str, level: str = "warning", context: Dict = None):
        """使用分级模板发送邮件"""
        import smtplib
        from email.message import EmailMessage


        try:
            # 获取分级模板配置
            template_config = self.email_templates.get(level, {})
            if not template_config.get("enabled", True):
                logger.info(f"风险等级 {level} 的邮件告警已禁用")
                return

            smtp_server = self.email_config.get("smtp_server")
            smtp_port = self.email_config.get("smtp_port", 587)
            from_email = self.email_config.get("from_email")
            password = self.email_config.get("from_password")
            to_emails = self.email_config.get("to_emails", [])

            if not all([smtp_server, from_email, password, to_emails]):
                logger.warning("邮件配置不完整，跳过发送")
                return

            # 构建分级主题
            subject_template = template_config.get("subject", "[SQL防火墙] {title}")
            subject = subject_template.format(title=title)

            # 构建分级内容（HTML格式）
            body = self._build_email_body(title, content, level, context)

            # 创建连接并发送
            server = smtplib.SMTP(smtp_server, smtp_port)
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(from_email, password)

            msg = EmailMessage()
            msg['From'] = from_email
            msg['To'] = ', '.join(to_emails)
            msg['Subject'] = subject
            msg.set_content(self._strip_html(body))  # 纯文本版本
            msg.add_alternative(body, subtype='html')  # HTML版本

            server.send_message(msg)
            server.quit()

            logger.info(f"分级邮件告警已发送 [{level}]: {to_emails}")

        except Exception as e:
            logger.error(f"邮件发送失败: {e}")

    def _build_email_body(self, title: str, content: str, level: str, context: Dict = None) -> str:
        """构建HTML邮件正文"""
        from datetime import datetime

        # 颜色映射
        color_map = {
            "low": "#52c41a",  # 绿色
            "medium": "#faad14",  # 橙色
            "high": "#f5222d",  # 红色
            "warning": "#faad14",
            "error": "#f5222d"
        }

        level_name_map = {
            "low": "低风险",
            "medium": "中风险",
            "high": "高风险",
            "warning": "警告",
            "error": "错误"
        }

        color = color_map.get(level, "#1890ff")
        level_name = level_name_map.get(level, level.upper())

        # 构建上下文表格
        context_html = ""
        if context:
            context_html = """
            <h3>详细信息</h3>
            <table border="0" cellpadding="8" cellspacing="0" style="border-collapse: collapse; width: 100%;">
            """
            for key, value in context.items():
                context_html += f"""
                <tr style="border-bottom: 1px solid #f0f0f0;">
                    <td style="width: 150px; font-weight: bold; background: #fafafa;">{key}</td>
                    <td style="word-break: break-all;"><pre style="margin: 0; font-family: monospace; font-size: 12px;">{value}</pre></td>
                </tr>
                """
            context_html += "</table>"

        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <style>
                body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif; }}
                .container {{ max-width: 800px; margin: 0 auto; padding: 20px; }}
                .header {{ background: {color}; color: white; padding: 20px; border-radius: 8px 8px 0 0; }}
                .content {{ background: #ffffff; padding: 20px; border: 1px solid #e8e8e8; border-top: none; border-radius: 0 0 8px 8px; }}
                .risk-level {{ display: inline-block; padding: 4px 12px; border-radius: 4px; font-weight: bold; }}
                .footer {{ margin-top: 20px; padding-top: 20px; border-top: 1px solid #e8e8e8; color: #999; font-size: 12px; text-align: center; }}
                pre {{ background: #f5f5f5; padding: 12px; border-radius: 4px; overflow-x: auto; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h2 style="margin: 0;">🛡️ SQL防火墙告警</h2>
                    <p style="margin: 10px 0 0 0; opacity: 0.9;">{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
                </div>
                <div class="content">
                    <div style="margin-bottom: 20px;">
                        <span class="risk-level" style="background: {color}20; color: {color}; border: 1px solid {color};">
                            {level_name}
                        </span>
                    </div>

                    <h3>告警摘要</h3>
                    <pre>{title}</pre>

                    <h3>详细内容</h3>
                    <pre>{content}</pre>

                    {context_html}

                    <div class="footer">
                        <p>此邮件由 SQL 防火墙系统自动发送，请勿回复。</p>
                        <p>如有疑问，请联系安全团队。</p>
                    </div>
                </div>
            </div>
        </body>
        </html>
        """
        return html

    def _strip_html(self, html: str) -> str:
        """去除HTML标签，生成纯文本"""
        import re
        text = re.sub(r'<[^>]+>', '', html)
        text = re.sub(r'\n\s*\n', '\n\n', text)
        return text.strip()


# ==================== 响应检测模块 ====================

class ResponseInspector:
    """响应数据检测器 - 检测返回结果中的异常"""

    def __init__(self, config: Dict):
        self.config = config
        # 敏感数据脱敏规则
        self.mask_rules = {
            'phone': r'(\d{3})\d{4}(\d{4})',
            'id_card': r'(\d{6})\d{8}(\d{4})',
            'email': r'(\w{3})\w+(@\w+\.\w+)',
            'bank_card': r'(\d{4})\d{11}(\d{4})'
        }

        # 数据泄露检测阈值
        self.exfiltration_thresholds = {
            'max_rows_per_query': 100,  # 单次查询最大行数
            'max_sensitive_rows': 50,  # 敏感数据最大行数
            'max_phone_numbers': 50,  # 最多返回手机号数量
            'max_id_cards': 50  # 最多返回身份证数量
        }

    def inspect_response(self, result: List[Dict], sql: str, parsed: ParsedSQL, user: UserContext) -> Tuple[
        bool, List[str], List[Dict]]:
        """
        检测响应数据
        返回: (是否异常, 异常原因列表, 脱敏后的数据)
        """
        reasons = []
        masked_result = result

        if not result:
            return False, reasons, result

        # 1. 数据越权检测（核心功能）
        if parsed.expected_tenant_id or parsed.expected_user_id:
            is_violation, violation_reasons = self._check_data_ownership(result, parsed, user)
            if is_violation:
                reasons.extend(violation_reasons)
                return True, reasons, []  # 越权访问，直接返回空数据

        # 2. 敏感数据泄露检测
        leak_reasons = self._check_data_leakage(result, parsed, user)
        if leak_reasons:
            reasons.extend(leak_reasons)

        # 3. 敏感数据脱敏（无论如何都执行）
        masked_result = self._mask_sensitive_data(result, user.role)

        # 4. 结果集大小检测
        if len(result) > self.exfiltration_thresholds['max_rows_per_query']:
            reasons.append(f"返回行数过多: {len(result)} > {self.exfiltration_thresholds['max_rows_per_query']}")

        return len(reasons) > 0, reasons, masked_result

    def _check_data_ownership(self, result: List[Dict], parsed: ParsedSQL, user: UserContext) -> Tuple[bool, List[str]]:
        """
        检测数据越权访问（横向越权）
        场景：用户A查询到了用户B的数据
        """
        reasons = []

        # 检测租户隔离
        if parsed.expected_tenant_id and user.merchant_id:
            # 检查返回数据中是否包含其他租户的数据
            tenant_column = self._find_tenant_column(result[0].keys() if result else [])
            if tenant_column:
                other_tenants = set()
                for row in result:
                    row_tenant = str(row.get(tenant_column, ''))
                    if row_tenant and row_tenant != user.merchant_id:
                        other_tenants.add(row_tenant)

                if other_tenants:
                    reasons.append(f"数据越权: 返回了其他租户的数据 {other_tenants}")
                    return True, reasons

        # 检测用户数据隔离
        if parsed.expected_user_id and user.user_id:
            user_column = self._find_user_column(result[0].keys() if result else [])
            if user_column:
                other_users = set()
                for row in result:
                    row_user = str(row.get(user_column, ''))
                    if row_user and row_user != user.user_id:
                        other_users.add(row_user)

                if other_users:
                    reasons.append(f"数据越权: 返回了其他用户的数据 {list(other_users)[:5]}")
                    return True, reasons

        return False, reasons

    # 在 firewall.py 中修改 ResponseInspector.inspect_response 方法

    def inspect_response(self, result: List[Dict], sql: str, parsed: ParsedSQL, user: UserContext) -> Tuple[
        bool, List[str], List[Dict]]:
        """
        检测响应数据
        返回: (是否异常, 异常原因列表, 脱敏后的数据)
        """
        reasons = []
        masked_result = result

        if not result:
            return False, reasons, result

        # ========== 修改点：不依赖 expected_xxx，直接检测 ==========

        # ========== 优先级1：租户隔离检测（商家场景）==========
        if user.merchant_id and user.role == "merchant":
            tenant_column = self._find_tenant_column(result[0].keys() if result else [])
            if tenant_column:
                other_tenants = set()
                expected_tenant = str(user.merchant_id)

                for row in result:
                    row_tenant = str(row.get(tenant_column, ''))
                    if row_tenant and row_tenant != expected_tenant:
                        other_tenants.add(row_tenant)

                if other_tenants:
                    reasons.append(f"数据越权: 返回了其他租户的数据 {other_tenants}")
                    return True, reasons, []  # 越权访问，直接返回空数据



            # ========== 优先级2：用户隔离检测（普通用户场景）==========
        elif user.user_id and user.user_id != "anonymous" and user.role != "merchant":
            user_column = self._find_user_column(result[0].keys() if result else [])
            if user_column:
                other_users = set()
                expected_user = str(user.user_id)

                for row in result:
                    row_user = str(row.get(user_column, ''))
                    if row_user and row_user != expected_user:
                        other_users.add(row_user)

                if other_users:
                    reasons.append(f"数据越权: 返回了其他用户的数据 {list(other_users)[:5]}")
                    return True, reasons, []

        # 3. 敏感数据泄露检测
        leak_reasons = self._check_data_leakage(result, parsed, user)
        if leak_reasons:
            reasons.extend(leak_reasons)

        # 4. 敏感数据脱敏
        masked_result = self._mask_sensitive_data(result, user.role)

        # 5. 结果集大小检测
        if len(result) > self.exfiltration_thresholds['max_rows_per_query']:
            reasons.append(f"返回行数过多: {len(result)} > {self.exfiltration_thresholds['max_rows_per_query']}")

        return len(reasons) > 0, reasons, masked_result



    def _check_data_leakage(self, result: List[Dict], parsed: ParsedSQL, user: UserContext) -> List[str]:
        """
        检测数据泄露风险
        """
        reasons = []

        # 从配置获取阈值
        leakage_thresholds = self.config.get("response_inspection", {}).get("leakage_thresholds", {})
        max_phone_numbers = leakage_thresholds.get("max_phone_numbers", 50)
        max_id_cards = leakage_thresholds.get("max_id_cards", 50)
        max_card_numbers = leakage_thresholds.get("max_card_numbers", 50)
        max_sensitive_rows = leakage_thresholds.get("max_sensitive_rows", 50)

        # 统计敏感数据类型
        phone_count = 0
        id_card_count = 0
        email_count = 0
        card_number_count = 0

        for row in result:
            for key, value in row.items():
                if value and isinstance(value, str):
                    # 检测手机号
                    if re.match(r'^1[3-9]\d{9}$', value):
                        phone_count += 1
                    # 检测身份证
                    if re.match(r'^\d{17}[\dXx]$', value):
                        id_card_count += 1
                    # 检测邮箱
                    if re.match(r'^[\w\.-]+@[\w\.-]+\.\w+$', value):
                        email_count += 1
                    if re.match(r'^\d{16,19}$', value) and ('card' in key.lower() or 'bank' in key.lower()):
                        card_number_count += 1

        # 检查阈值
        if phone_count > max_phone_numbers:
            reasons.append(f"返回手机号过多: {phone_count} 个")

        if id_card_count > max_id_cards:
            reasons.append(f"返回身份证过多: {id_card_count} 个")

        if card_number_count > max_card_numbers:
            reasons.append(f"返回银行卡号过多: {card_number_count} 个")

        # 敏感表 + 大量数据 = 泄露风险
        if hasattr(parsed, 'max_table_sensitivity_score') and parsed.max_table_sensitivity_score >= 4:
            if len(result) > max_sensitive_rows:
                reasons.append(f"敏感表 {parsed.tables} 返回大量数据: {len(result)} 行")

        return reasons

    def _mask_sensitive_data(self, result: List[Dict], user_role: str) -> List[Dict]:
        """
        根据用户角色脱敏敏感数据
        """
        # 管理员和财务可以查看明文
        if user_role in ['admin', 'finance', 'auditor']:
            return result

        sensitive_fields = ['card_number', 'cvv', 'card_holder', 'id_card', 'phone', 'email', 'bank_account']

        masked_result = []
        for row in result:
            masked_row = row.copy()
            for key, value in row.items():
                if value and isinstance(value, str):
                    # 检查是否是敏感字段
                    if key.lower() in sensitive_fields:
                        # 银行卡号：保留前4后4
                        if 'card_number' in key.lower() or 'bank' in key.lower():
                            if len(value) >= 8:
                                masked_row[key] = value[:4] + '****' + value[-4:]
                            else:
                                masked_row[key] = '****'
                        # CVV：全部隐藏
                        elif 'cvv' in key.lower():
                            masked_row[key] = '***'
                        # 身份证：保留前6后4
                        elif 'id_card' in key.lower():
                            if len(value) >= 10:
                                masked_row[key] = value[:6] + '********' + value[-4:]
                            else:
                                masked_row[key] = '****'
                        # 手机号：保留前3后4
                        elif 'phone' in key.lower() or 'mobile' in key.lower():
                            if len(value) >= 7:
                                masked_row[key] = value[:3] + '****' + value[-4:]
                            else:
                                masked_row[key] = '****'
                        # 邮箱：保留前3和域名
                        elif 'email' in key.lower():
                            if '@' in value:
                                local, domain = value.split('@')
                                masked_row[key] = local[:3] + '***@' + domain
                            else:
                                masked_row[key] = '***'
                        # 其他敏感字段
                        else:
                            masked_row[key] = '******'
            masked_result.append(masked_row)

        return masked_result

    def _find_tenant_column(self, columns: List[str]) -> Optional[str]:
        """查找租户ID列"""
        tenant_patterns = ['merchant_id', 'tenant_id', 'store_id', 'org_id']
        for col in columns:
            if col.lower() in tenant_patterns:
                return col
        return None

    def _find_user_column(self, columns: List[str]) -> Optional[str]:
        """查找用户ID列"""
        user_patterns = ['user_id', 'uid', 'creator_id', 'owner_id']
        for col in columns:
            if col.lower() in user_patterns:
                return col
        return None

    def check_sql_injection_in_value(self, value: str) -> Tuple[bool, int, List[str]]:
        """
        检测单个值是否包含SQL注入特征
        返回: (是否有风险, 风险分数, 风险原因)
        """
        if not isinstance(value, str) or len(value) < 3:
            return False, 0, []

        reasons = []
        risk_score = 0

        # 危险模式检测
        dangerous_patterns = [
            (r"['\"]\s*--\s*", "引号后跟SQL注释(--)", 8),
            (r"['\"]\s*#\s*", "引号后跟MySQL注释(#)", 8),
            (r"['\"]\s*/\*.*?\*/", "引号内包含块注释", 8),
            (r"['\"]\s*;", "引号后跟分号", 9),
            (r"['\"]\s+OR\s+", "OR条件注入", 7),
            (r"['\"]\s+AND\s+", "AND条件注入", 7),
            (r"['\"]\s+UNION\s+", "UNION注入", 10),
            (r"['\"]\s+SLEEP\s*\(", "SLEEP时间盲注", 9),
            (r"1\s*=\s*1", "恒等条件", 5),
        ]

        for pattern, desc, score in dangerous_patterns:
            if re.search(pattern, value, re.IGNORECASE):
                reasons.append(f"{desc}")
                risk_score += score

        # 特殊字符密度检测
        special_chars = ["'", '"', ';', '-', '/', '*', '(', ')']
        special_count = sum(value.count(c) for c in special_chars)
        if len(value) > 0:
            density = special_count / len(value)
            if density > 0.15:
                reasons.append(f"特殊字符密度过高: {density:.1%}")
                risk_score += 3

        return risk_score >= 5, risk_score, reasons

    def inspect_second_order_injection(self, result: List[Dict]) -> Tuple[bool, List[Dict], List[Dict]]:
        """
        检测查询结果中的二阶注入风险
        返回: (是否有风险, 风险详情列表, 清洗后的数据)
        """
        risks = []
        cleaned_result = []

        if not result:
            return False, [], result

        for row in result:
            cleaned_row = row.copy()

            for field, value in row.items():
                if isinstance(value, str):
                    has_risk, score, reasons = self.check_sql_injection_in_value(value)

                    if has_risk:
                        risks.append({
                            "field": field,
                            "value_preview": value[:80],
                            "risk_score": score,
                            "reasons": reasons
                        })

                        # 清洗危险字符
                        if score >= 8:
                            cleaned_value = value
                            cleaned_value = re.sub(r"['\"]\s*--.*$", "", cleaned_value)
                            cleaned_value = re.sub(r"['\"]\s*#.*$", "", cleaned_value)
                            cleaned_value = cleaned_value.replace("'", "\\'")
                            cleaned_value = cleaned_value.replace('"', '\\"')
                            cleaned_row[field] = cleaned_value

            cleaned_result.append(cleaned_row)

        return len(risks) > 0, risks, cleaned_result


# ==================== 数据库连接池 ====================


class DatabasePool:
    """数据库连接池 - 使用 pymysql"""

    def __init__(self, config: Dict):
        self.config = config
        self.connection = None
        self._init_connection()

    def _init_connection(self):
        """初始化连接"""
        try:
            import pymysql
            self.connection = pymysql.connect(
                host=self.config["host"],
                port=self.config.get("port", 3306),
                user=self.config["user"],
                password=self.config.get("password", ""),
                database=self.config["database"],
                charset='utf8mb4',
                cursorclass=pymysql.cursors.DictCursor,
                autocommit=True
            )
            logger.info(f"数据库连接成功: {self.config['host']}:{self.config['port']}")
        except Exception as e:
            logger.error(f"数据库连接失败: {e}")
            raise

    def execute(self, sql: str) -> Tuple[bool, any, int]:
        """
        执行SQL
        返回: (success, result, affected_rows)
        """
        cursor = None
        try:
            cursor = self.connection.cursor()
            cursor.execute(sql)

            if sql.strip().upper().startswith("SELECT"):
                result = cursor.fetchall()
                return True, result, len(result)
            else:
                self.connection.commit()
                return True, {"affected_rows": cursor.rowcount}, cursor.rowcount
        except Exception as e:
            logger.error(f"数据库执行失败: {e}, SQL: {sql[:200]}")
            return False, str(e), 0
        finally:
            if cursor:
                cursor.close()

# ==================== 主防火墙类 ====================

class SQLFirewall:
    """SQL防火墙主类"""

    def __init__(self, config_path: str = "config.yaml"):
        self.config = self._load_config(config_path)

        self.table_sensitivity_map = self._build_table_sensitivity_map()

        risk_scoring = self.config.get("risk_scoring", {})
        risk_thresholds = risk_scoring.get("risk_thresholds", {"low": 0, "medium": 4, "high": 8})
        risk_actions = self.config.get("risk_actions", {})  # 读取 YAML 中的 risk_actions

        # 传入 risk_actions 配置
        self.risk_detector = RiskDetector(
            blacklist_ttl=self.config["security"]["blacklist_ttl"],
            risk_actions=risk_actions,  # 传入完整配置
            risk_thresholds=risk_thresholds
        )

        # 初始化各模块
        self.parser = SimpleSQLParser(
            self.config["security"]["high_risk_keywords"],
            self.config["security"].get("critical_table_combinations", [])
        )
        self.rewriter = SQLRewriter()
        self.risk_detector = RiskDetector(self.config["security"]["blacklist_ttl"])
        self.audit_logger = AuditLogger(self.config["audit"]["log_file"])

        self.db_pool = DatabasePool(self.config["database"])
        dingtalk_webhook = self.config.get("alert", {}).get("dingtalk_webhook")
        email_config = self.config.get("alert", {}).get("email", {})
        email_templates = self.config.get("alert", {}).get("email_templates", {})
        self.alert_manager = AlertManager(
            dingtalk_webhook=dingtalk_webhook,
            email_config=email_config,
            email_templates=email_templates
        )
        # 统计
        self.stats = {
            "total": 0,
            "blocked": 0,
            "rewritten": 0
        }
        # 新增响应检测器
        self.response_inspector = ResponseInspector(self.config)

    def _load_config(self, path: str) -> Dict:
        """加载配置"""
        with open(path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f)

    def _extract_context_from_request(self, request) -> UserContext:
        """从HTTP请求提取上下文"""
        headers = request.headers

        # 支持多种Header格式
        user_id = (
                headers.get("X-User-ID") or
                headers.get("X-User-Id") or
                headers.get("X-User") or
                request.args.get("_user_id")
        )

        role = (
                headers.get("X-Role") or
                headers.get("X-User-Role") or
                request.args.get("_role", "operator")
        )

        merchant_id = (
                headers.get("X-Merchant-ID") or
                headers.get("X-Tenant-ID") or
                request.args.get("_merchant_id")
        )

        return UserContext(
            user_id=user_id or "anonymous",
            role=role.lower(),
            merchant_id=merchant_id,
            source_ip=request.remote_addr or "unknown"
        )

    def _build_table_sensitivity_map(self) -> Dict[str, Dict]:
        """
        构建表敏感度映射
        返回: {
            "users": {"level": "high", "score": 8},
            "orders": {"level": "medium", "score": 4},
            ...
        }
        """
        sensitivity_scores = {
            "high": 8,
            "medium": 4,
            "low": 1
        }

        table_map = {}
        table_sensitivity = self.config.get("security", {}).get("table_sensitivity", {})

        for level, tables in table_sensitivity.items():
            score = sensitivity_scores.get(level, 0)
            for table in tables:
                table_map[table.lower()] = {
                    "level": level,
                    "score": score
                }

        logger.info(f"加载表敏感度配置: {len(table_map)} 张表")
        return table_map

    def process_query(self, sql: str, user: UserContext) -> Dict:
        """
        处理SQL查询的核心流程
        """
        self.stats["total"] += 1

        # 1. 解析SQL
        parsed = self.parser.parse(sql, self.table_sensitivity_map)
        logger.info(f"解析SQL: type={parsed.sql_type}, tables={parsed.tables}, risk_score={parsed.risk_score}")

        # 记录敏感表访问
        if parsed.sensitive_tables:
            sensitive_info = ', '.join([f"{t['table']}({t['level']})" for t in parsed.sensitive_tables])
            logger.info(f"敏感表访问: {sensitive_info}")

        # 2. 风险检测
        action, reasons, risk_level = self.risk_detector.check(sql, parsed, user)

        if action == "block":
            self.stats["blocked"] += 1
            # 添加邮件发送 ↓↓↓
            print(f"🔔 准备发送邮件: {reasons}")  # 添加这行调试
            alert_context = {
                "用户ID": user.user_id,
                "用户角色": user.role,
                "商家ID": user.merchant_id or "无",
                "源IP": user.source_ip,
                "SQL类型": parsed.sql_type,
                "访问的表": ", ".join(parsed.tables),
                "原始SQL": sql[:500],
                "风险分数": parsed.risk_score,
                "风险原因": ", ".join(reasons)
            }

            # 使用分级模板发送邮件
            self.alert_manager.send(
                title="SQL注入攻击被拦截",
                content=f"用户 {user.user_id} 尝试执行危险SQL，已被防火墙拦截。\n\n原因: {', '.join(reasons)}",
                level="error" if risk_level == "high" else "warning",
                channels=["email", "dingtalk"] if risk_level == "high" else ["dingtalk"],
                context=alert_context
            )

            # 记录审计
            self.audit_logger.log({
                "sql": sql,
                "user": user.user_id,
                "role": user.role,
                "ip": user.source_ip,
                "action": "block",
                "risk_level": risk_level,
                "reasons": reasons
            })

            # 分级告警
            if risk_level in ["medium", "high"]:
                channels = ["dingtalk"]
                self.alert_manager.send(
                    title="SQL注入攻击被拦截",
                    content=f"风险等级: {risk_level}\n用户: {user.user_id}\nIP: {user.source_ip}\nSQL: {sql[:200]}\n原因: {', '.join(reasons)}",
                    level="error" if risk_level == "high" else "warning",
                    channels=channels
                )

            return {
                "success": False,
                "blocked": True,
                "risk_level": risk_level,
                "message": f"SQL已被防火墙拦截: {', '.join(reasons)}"
            }

        # 3. 改写SQL
        rewritten_sql = sql

        # 注入租户隔离
        if user.merchant_id and user.role == "merchant" and parsed.risk_score >= 8:
            rewritten_sql = self.rewriter.inject_tenant_filter(rewritten_sql, user.merchant_id)

        # 屏蔽敏感列
        if user.role not in ["admin", "finance"]:
            rewritten_sql = self.rewriter.mask_sensitive_columns(
                rewritten_sql,
                self.config["security"]["sensitive_columns"]
            )

        # 阻断注入
        rewritten_sql = self.rewriter.block_injection(rewritten_sql, parsed)

        rewritten_sql = self.rewriter.block_constant_condition(rewritten_sql)

        # 限制结果集
        if parsed.sql_type == "SELECT":
            rewritten_sql = self.rewriter.add_result_limit(rewritten_sql, 90)

        if rewritten_sql != sql:
            self.stats["rewritten"] += 1
            logger.info(f"SQL已改写: {sql[:100]} -> {rewritten_sql[:100]}")

        # 4. 执行SQL
        success, result, affected_rows = self.db_pool.execute(rewritten_sql)

        if success and parsed.sql_type == "SELECT":
            result_row_count = affected_rows if isinstance(affected_rows, int) else len(result) if result else 0

            # 检测大批量查询
            is_burst, burst_reasons, burst_score = self.risk_detector.check_batch_query_burst(
                user, parsed, result_row_count
            )

            # 检测数据窃取行为
            is_exfil, exfil_reasons, exfil_score = self.risk_detector.check_data_exfiltration(
                user, parsed, result_row_count
            )

            # 如果检测到异常，触发告警
            if is_burst or is_exfil:
                total_extra_score = burst_score + exfil_score
                all_reasons = burst_reasons + exfil_reasons

                logger.warning(f"大批量查询异常: {all_reasons}, 额外分数: {total_extra_score}")

                # 根据严重程度决定是否阻断
                if total_extra_score >= 8 or result_row_count > 5:
                    # 返回数据过多，阻断并告警
                    self.stats["blocked"] += 1

                    alert_context = {
                        "用户ID": user.user_id,
                        "用户角色": user.role,
                        "源IP": user.source_ip,
                        "返回行数": result_row_count,
                        "SQL类型": parsed.sql_type,
                        "访问的表": ", ".join(parsed.tables),
                        "异常原因": ", ".join(all_reasons),
                        "额外分数": total_extra_score,
                        "原始SQL": sql[:300]
                    }

                    self.alert_manager.send(
                        title="大批量数据导出告警",
                        content=f"用户 {user.user_id} 尝试导出大量数据\n\n返回行数: {result_row_count}\n原因: {', '.join(all_reasons)}",
                        level="high",
                        channels=["email", "dingtalk"],
                        context=alert_context
                    )

                    # 加入黑名单
                    self.risk_detector.add_to_blacklist(user.source_ip, "ip")

                    return {
                        "success": False,
                        "blocked": True,
                        "risk_level": "high",
                        "message": f"检测到大批量数据导出行为，已阻断: {', '.join(all_reasons)}"
                    }
                else:
                    # 仅告警，不阻断
                    self.alert_manager.send(
                        title="大批量查询异常",
                        content=f"用户: {user.user_id}\nIP: {user.source_ip}\n返回行数: {result_row_count}\n原因: {', '.join(all_reasons)}",
                        level="medium",
                        channels=["dingtalk"]
                    )

                # ========== 响应检测（核心新增） ==========
            if parsed.sql_type == "SELECT" and result:

                has_second_order, second_order_risks, cleaned_result = self.response_inspector.inspect_second_order_injection(
                    result)

                if has_second_order:
                    # 检查是否有高风险（分数>=8）
                    high_risks = [r for r in second_order_risks if r["risk_score"] >= 8]

                    if high_risks:
                        # 高危：阻断整个响应
                        self.alert_manager.send(
                            title="二阶注入检测 - 响应已阻断",
                            content=f"用户 {user.user_id} 返回数据包含高危SQL注入特征\n"
                                    f"字段: {high_risks[0]['field']}\n"
                                    f"值: {high_risks[0]['value_preview']}",
                            level="high",
                            channels=["email", "dingtalk"]
                        )

                        self.audit_logger.log({
                            "sql": sql,
                            "user": user.user_id,
                            "action": "block",
                            "reason": "second_order_injection",
                            "risks": second_order_risks
                        })

                        return {
                            "success": False,
                            "blocked": True,
                            "risk_level": "high",
                            "message": f"响应数据包含SQL注入风险，已阻断: {high_risks[0]['reasons'][0]}"
                        }
                    else:
                        # 中低危：使用清洗后的数据
                        result = cleaned_result
                        logger.warning(f"二阶注入检测: 已清洗 {len(second_order_risks)} 个风险字段")
                # 3.1 响应数据检测
                is_anomaly, anomaly_reasons, masked_result = self.response_inspector.inspect_response(
                    result, sql, parsed, user
                )

                # 3.2 如果检测到异常
                if is_anomaly:
                    logger.warning(f"响应检测异常: {anomaly_reasons}")

                    # 构建告警上下文
                    alert_context = {
                        "用户ID": user.user_id,
                        "用户角色": user.role,
                        "源IP": user.source_ip,
                        "异常类型": "数据越权/泄露",
                        "异常详情": ", ".join(anomaly_reasons),
                        "返回行数": len(result),
                        "SQL类型": parsed.sql_type,
                        "原始SQL": sql[:300]
                    }

                    # 根据严重程度决定动作
                    severity = self._calculate_severity(anomaly_reasons, result)

                    if severity == "high":
                        # 阻断并告警
                        self.alert_manager.send(
                            title="数据越权访问告警",
                            content=f"用户 {user.user_id} 尝试越权访问其他用户数据",
                            level="high",
                            channels=["email", "dingtalk"],
                            context=alert_context
                        )

                        # 加入黑名单
                        self.risk_detector.add_to_blacklist(user.source_ip, "ip")

                        return {
                            "success": False,
                            "blocked": True,
                            "risk_level": "high",
                            "message": f"检测到数据越权访问，已阻断: {', '.join(anomaly_reasons)}"
                        }
                    else:
                        # 仅告警，返回脱敏数据
                        self.alert_manager.send(
                            title="数据访问异常",
                            content=f"用户 {user.user_id} 访问模式异常",
                            level="medium",
                            channels=["dingtalk"],
                            context=alert_context
                        )
                        result = masked_result  # 使用脱敏后的数据

                # 3.3 正常情况也进行脱敏
                else:
                    result = self.response_inspector._mask_sensitive_data(result, user.role)

        # 5. 记录审计
        self.audit_logger.log({
            "sql": sql,
            "rewritten_sql": rewritten_sql,
            "user": user.user_id,
            "role": user.role,
            "merchant_id": user.merchant_id,
            "ip": user.source_ip,
            "action": "allow" if success else "error",
            "affected_rows": affected_rows,
            "risk_score": parsed.risk_score,
            "risk_reasons": parsed.risk_reasons
        })

        return {
            "success": success,
            "blocked": False,
            "data": result if success else None,
            "affected_rows": affected_rows if success else 0,
            "message": "OK" if success else str(result)
        }

    def get_stats(self) -> Dict:
        """获取统计信息"""
        block_rate = 0
        if self.stats['total'] > 0:
            block_rate = (self.stats['blocked'] / self.stats['total'] * 100)

        return {
            "total_queries": self.stats["total"],
            "blocked_queries": self.stats["blocked"],
            "rewritten_queries": self.stats["rewritten"],
            "block_rate": f"{block_rate:.2f}%"
        }

    def _calculate_severity(self, reasons: List[str], result: List[Dict]) -> str:
        """计算异常严重程度"""
        # 越权访问 -> 高风险
        if any("越权" in r for r in reasons):
            return "high"
        # 大量敏感数据 -> 高风险
        if any("手机号过多" in r or "身份证过多" in r for r in reasons):
            return "high"
        # 其他 -> 中风险
        return "medium"

# ==================== Flask Web服务 ====================

def create_app(firewall: SQLFirewall) -> Flask:
    """创建Flask应用"""
    app = Flask(__name__)
    app.config['JSON_AS_ASCII'] = False
    @app.route("/query", methods=["POST"])
    def query():
        """执行SQL查询"""
        data = request.get_json()
        if not data or "sql" not in data:
            return jsonify({"error": "缺少sql参数"}), 400

        sql = data["sql"]

        # 构造用户上下文
        user = firewall._extract_context_from_request(request)

        # 允许手动覆盖上下文
        if data.get("user_id"):
            user.user_id = data["user_id"]
        if data.get("role"):
            user.role = data["role"]
        if data.get("merchant_id"):
            user.merchant_id = data["merchant_id"]

        result = firewall.process_query(sql, user)
        return jsonify(result)

    @app.route("/stats", methods=["GET"])
    def stats():
        """获取统计信息"""
        return jsonify(firewall.get_stats())

    @app.route("/health", methods=["GET"])
    def health():
        """健康检查"""
        return jsonify({"status": "healthy", "uptime": time.time()})

    @app.route("/monitor/batch_queries", methods=["GET"])
    def monitor_batch_queries():
        """监控大批量查询"""
        # 获取当前活跃的大批量查询
        active_bursts = []

        for key, history in firewall.risk_detector.query_history.items():
            if len(history) >= 3:
                active_bursts.append({
                    "user": key,
                    "query_count": len(history),
                    "recent_queries": [
                        {"time": t.isoformat(), "type": sql_type, "tables": tables}
                        for t, sql_type, tables in list(history)[-5:]
                    ]
                })

        return jsonify({
            "active_bursts": active_bursts,
            "total_tracked_users": len(firewall.risk_detector.query_history),
            "batch_threshold": firewall.risk_detector.batch_query_threshold
        })

    @app.route("/monitor/row_stats", methods=["GET"])
    def monitor_row_stats():
        """获取行数统计"""
        stats = {}
        for key, history in firewall.risk_detector.row_count_history.items():
            if history:
                total_rows = sum(r for _, r in history)
                stats[key] = {
                    "total_rows": total_rows,
                    "query_count": len(history),
                    "avg_rows": total_rows / len(history)
                }

        return jsonify(stats)

    return app

# ==================== 主入口 ====================

def main():
    """主函数"""
    import os

    config_path = os.environ.get("CONFIG_PATH", "config.yaml")

    # 初始化防火墙
    firewall = SQLFirewall(config_path)

    # 创建Web服务
    app = create_app(firewall)

    # 启动服务
    host = firewall.config["proxy"]["host"]
    port = firewall.config["proxy"]["port"]

    logger.info(f"SQL防火墙启动: http://{host}:{port}")
    app.run(host=host, port=port, threaded=True)


if __name__ == "__main__":
    main()