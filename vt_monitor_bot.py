#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
飞书 VirusTotal 样本监控机器人
定时检查样本并发送告警，支持通过聊天命令管理样本

命令：
  list          - 查看样本列表
  add 名称 哈希 [备注] - 添加样本
  del 哈希      - 删除样本
  check         - 立即检查
  help          - 显示帮助
"""

from __future__ import annotations

import os
import json
import argparse
import subprocess
import shutil
import threading
import time
import sys
import ssl
import smtplib
import secrets
from email.message import EmailMessage
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
from datetime import datetime, timezone, timedelta
import re
from collections import OrderedDict

try:
    import lark_oapi as lark
    from lark_oapi.api.im.v1 import *
    from lark_oapi.api.application.v6 import *
    from lark_oapi.event.callback.model.p2_card_action_trigger import (
        P2CardActionTrigger,
        P2CardActionTriggerResponse,
    )
    HAS_LARK = True
except ImportError:
    lark = None
    HAS_LARK = False

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


def configure_output_buffering():
    """让重定向到文件的日志也能按行及时刷新。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(line_buffering=True, write_through=True)
        except Exception:
            pass


configure_output_buffering()

# ==================== 配置 ====================

CONFIG_FILE = os.getenv("CONFIG_FILE", "config.json")
SAMPLES_FILE = os.getenv("SAMPLES_FILE", "samples.json")
NOTIFY_FILE = os.getenv("NOTIFY_FILE", "notify_targets.json")
EMAILS_FILE = os.getenv("EMAILS_FILE", "emails.json")
RESULT_FILE = os.getenv("RESULT_FILE", "result.json")
VT_API_URL = "https://www.virustotal.com/api/v3/files/"

AV_VENDOR_CN = {
    "Bkav Pro": "Bkav Pro",
    "CrowdStrike Falcon": "CrowdStrike Falcon",
    "Cynet": "Cynet",
    "DeepInstinct": "Deep Instinct",
    "ESET-NOD32": "ESET NOD32",
    "Sangfor Engine Zero": "深信服 Engine Zero",
    "Symantec": "赛门铁克",
    "Acronis (Static ML)": "Acronis 静态机器学习",
    "AhnLab-V3": "安博士 V3",
    "Alibaba": "阿里巴巴",
    "AliCloud": "阿里云",
    "ALYac": "ALYac",
    "Antiy-AVL": "安天 AVL",
    "Arcabit": "Arcabit",
    "Arctic Wolf": "Arctic Wolf",
    "Avast": "Avast",
    "AVG": "AVG",
    "Avira (no cloud)": "小红伞",
    "BitDefender": "比特梵德",
    "ClamAV": "ClamAV",
    "CMC": "CMC",
    "CTX": "CTX",
    "DrWeb": "大蜘蛛",
    "Elastic": "Elastic",
    "Emsisoft": "Emsisoft",
    "eScan": "eScan",
    "Fortinet": "飞塔",
    "GData": "G Data",
    "Google": "谷歌",
    "Huorong": "火绒",
    "Ikarus": "Ikarus",
    "Jiangmin": "江民",
    "K7AntiVirus": "K7 防病毒",
    "K7GW": "K7 网关",
    "Kaspersky": "卡巴斯基",
    "Kingsoft": "金山毒霸",
    "Lionic": "Lionic",
    "Malwarebytes": "Malwarebytes",
    "MaxSecure": "MaxSecure",
    "McAfee Scanner": "迈克菲扫描器",
    "Microsoft": "微软",
    "NANO-Antivirus": "NANO 杀毒",
    "Palo Alto Networks": "帕洛阿尔托网络",
    "Panda": "熊猫安全",
    "QuickHeal": "Quick Heal",
    "Rising": "瑞星",
    "SecureAge": "SecureAge",
    "SentinelOne (Static ML)": "SentinelOne 静态机器学习",
    "Skyhigh (SWG)": "Skyhigh 安全网关",
    "Sophos": "Sophos",
    "SUPERAntiSpyware": "SUPERAntiSpyware",
    "TACHYON": "TACHYON",
    "TEHTRIS": "TEHTRIS",
    "Trapmine": "Trapmine",
    "Trellix ENS": "Trellix ENS",
    "TrendMicro": "趋势科技",
    "TrendMicro-HouseCall": "趋势科技 HouseCall",
    "Varist": "Varist",
    "VBA32": "VBA32",
    "VIPRE": "VIPRE",
    "VirIT": "VirIT",
    "ViRobot": "ViRobot",
    "Webroot": "Webroot",
    "WithSecure": "WithSecure",
    "Xcitium": "Xcitium",
    "Yandex": "Yandex",
    "Zillya": "Zillya",
    "ZoneAlarm by Check Point": "ZoneAlarm by Check Point",
    "Zoner": "Zoner",
    "Avast-Mobile": "Avast 移动版",
    "BitDefenderFalx": "BitDefender Falx",
    "Symantec Mobile Insight": "赛门铁克移动洞察",
    "Trustlook": "Trustlook",
}

# 消息过期时间（秒），超过此时间的消息将被忽略（防止重放）
MESSAGE_MAX_AGE_SECONDS = 60

# 全局配置（启动时加载）
_config = {}
_config_lock = threading.Lock()
_notify_lock = threading.Lock()


def parse_cli_args():
    """解析命令行参数"""
    parser = argparse.ArgumentParser(description="VT样本监控机器人")
    parser.add_argument("-port", "--port", type=int, default=None, help="Web管理界面监听端口")
    parser.add_argument(
        "-login-path",
        "--login-path",
        default=None,
        help="指定Web随机登录路由；不指定则每次运行自动生成，例如 /login-secret",
    )
    args, _ = parser.parse_known_args()
    return args


def normalize_login_path(path):
    """规范化并校验登录路由"""
    if not path:
        return f"/login-{secrets.token_urlsafe(18)}"
    path = str(path).strip()
    if not path.startswith("/"):
        path = f"/{path}"
    if path in {"/", "/index.html", "/health", "/favicon.ico"} or path.startswith("/api/"):
        raise SystemExit(f"Invalid login path: {path}")
    if not re.fullmatch(r"/[A-Za-z0-9._~/-]+", path):
        raise SystemExit("Invalid login path: only letters, numbers, '.', '_', '~', '-' and '/' are allowed")
    return path


CLI_ARGS = parse_cli_args()
WEB_SESSION_COOKIE = "vt_monitor_session"
WEB_SESSION_TOKEN = secrets.token_urlsafe(32)
WEB_LOGIN_PATH = normalize_login_path(CLI_ARGS.login_path)


def atomic_write_json(filepath, data):
    """原子写入JSON文件，避免并发写入产生半截文件。"""
    tmp_path = f"{filepath}.tmp"
    with open(tmp_path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.replace(tmp_path, filepath)


def load_config():
    """加载配置"""
    global _config
    with _config_lock:
        if os.path.exists(CONFIG_FILE):
            with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
                _config = json.load(f)
        return dict(_config)


def save_config():
    """保存配置"""
    with _config_lock:
        atomic_write_json(CONFIG_FILE, _config)
        return dict(_config)


def get_config(key, default=None):
    """获取配置项"""
    with _config_lock:
        return _config.get(key, default)


def get_section_config(section, key=None, default=None):
    """读取分组配置，兼容旧版顶层配置。"""
    with _config_lock:
        section_data = _config.get(section, {})
        if key is None:
            return dict(section_data) if isinstance(section_data, dict) else default
        if isinstance(section_data, dict) and key in section_data:
            return section_data.get(key, default)
        return _config.get(key, default)


def is_section_enabled(section, default=False):
    """读取分组开关。"""
    value = get_section_config(section, "enabled", default)
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on", "启用", "开启"}
    return bool(value)


def update_config_from_payload(payload):
    """从Web提交的数据更新配置。"""
    allowed_sections = {
        "web": {"enabled", "host", "port", "admin_token"},
        "scheduler": {"check_interval_hours"},
        "feishu": {"enabled", "app_id", "app_secret"},
        "email": {
            "enabled", "smtp_host", "smtp_port", "use_ssl", "use_starttls",
            "verify_ssl", "username", "password", "from_addr", "subject_prefix",
            "notify_engines"
        },
    }
    with _config_lock:
        if "vt_api_key" in payload:
            _config["vt_api_key"] = str(payload.get("vt_api_key", "")).strip()
        for section, keys in allowed_sections.items():
            data = payload.get(section)
            if not isinstance(data, dict):
                continue
            current = _config.setdefault(section, {})
            if not isinstance(current, dict):
                current = {}
                _config[section] = current
            for key in keys:
                if key in data:
                    current[key] = data[key]
        atomic_write_json(CONFIG_FILE, _config)
        return dict(_config)


def load_notify_targets():
    """加载通知目标"""
    if os.path.exists(NOTIFY_FILE):
        try:
            with open(NOTIFY_FILE, 'r', encoding='utf-8') as f:
                return json.load(f)
        except:
            pass
    return []


def save_notify_targets():
    """保存通知目标"""
    with _notify_lock:
        atomic_write_json(NOTIFY_FILE, notify_targets)


def add_notify_target(target):
    """添加通知目标"""
    with _notify_lock:
        if target not in notify_targets:
            notify_targets.append(target)
            atomic_write_json(NOTIFY_FILE, notify_targets)
            print(f"[NOTIFY] Registered: {target}")
            return True
        return False


def remove_notify_target(target_type, target_id):
    """删除飞书通知目标"""
    with _notify_lock:
        for i, target in enumerate(notify_targets):
            if target.get("type") == target_type and target.get("id") == target_id:
                notify_targets.pop(i)
                atomic_write_json(NOTIFY_FILE, notify_targets)
                return True
        return False


def get_notify_targets():
    """获取飞书通知目标快照"""
    with _notify_lock:
        return list(notify_targets)


# 通知目标列表（启动时加载）
notify_targets = load_notify_targets()


class EmailManager:
    """邮箱收件人管理器"""

    def __init__(self, filepath=EMAILS_FILE):
        self.filepath = filepath
        self.lock = threading.Lock()
        self.emails = self._load()

    def _load(self):
        if os.path.exists(self.filepath):
            try:
                with open(self.filepath, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    return data if isinstance(data, list) else []
            except Exception as e:
                print(f"[EMAIL] Failed to load emails: {e}")
        return []

    def _save(self):
        atomic_write_json(self.filepath, self.emails)

    def get_all(self):
        with self.lock:
            return list(self.emails)

    def add(self, address, name="", enabled=True):
        address = address.strip().lower()
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", address):
            return False, "邮箱格式不正确"
        with self.lock:
            for item in self.emails:
                if item.get("address", "").lower() == address:
                    return False, "邮箱已存在"
            self.emails.append({
                "address": address,
                "name": name.strip(),
                "enabled": bool(enabled),
                "created_at": datetime.now().isoformat()
            })
            self._save()
            return True, "已添加邮箱"

    def remove(self, address):
        address = address.strip().lower()
        with self.lock:
            for i, item in enumerate(self.emails):
                if item.get("address", "").lower() == address:
                    self.emails.pop(i)
                    self._save()
                    return True
            return False

    def set_enabled(self, address, enabled):
        address = address.strip().lower()
        with self.lock:
            for item in self.emails:
                if item.get("address", "").lower() == address:
                    item["enabled"] = bool(enabled)
                    self._save()
                    return True
            return False

    def enabled_addresses(self):
        with self.lock:
            return [item["address"] for item in self.emails if item.get("enabled", True)]

# 消息去重缓存（使用 OrderedDict 保持插入顺序，并记录时间戳）
_processed_messages = OrderedDict()
_processed_messages_max = 100  # 最多保留100条
_message_cache_expire_seconds = 3600  # 缓存1小时后过期


def is_message_processed(message_id):
    """检查消息是否已处理（带过期清理）"""
    now = time.time()
    
    # 清理过期的缓存条目
    expired = [k for k, v in _processed_messages.items() if now - v > _message_cache_expire_seconds]
    for k in expired:
        del _processed_messages[k]
    
    # 检查是否已处理
    if message_id in _processed_messages:
        return True
    
    # 添加到缓存
    _processed_messages[message_id] = now
    
    # 缓存满了，清理最老的一半
    if len(_processed_messages) > _processed_messages_max:
        # OrderedDict 按插入顺序，前面的是最老的
        for _ in range(_processed_messages_max // 2):
            _processed_messages.popitem(last=False)
    
    return False


def is_message_too_old(create_time_str):
    """
    检查消息是否太老（防止WebSocket重连时的消息重放）
    
    Args:
        create_time_str: 消息创建时间戳（毫秒，字符串格式）
    
    Returns:
        (is_old, age_seconds): 是否过期，消息年龄（秒）
    """
    try:
        create_time_ms = int(create_time_str)
        now_ms = time.time() * 1000
        age_seconds = (now_ms - create_time_ms) / 1000
        return age_seconds > MESSAGE_MAX_AGE_SECONDS, age_seconds
    except (ValueError, TypeError):
        # 无法解析时间，不过滤
        return False, 0


def get_tz_now():
    """获取当前时间（UTC+8）"""
    return datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S")


# ==================== 样本管理 ====================

class SampleManager:
    """样本管理器"""
    
    def __init__(self, filepath=SAMPLES_FILE):
        self.filepath = filepath
        self.lock = threading.Lock()
        self.samples = self._load()
        if self._ensure_note_field():
            self._save()
    
    def _load(self):
        """从文件加载样本"""
        if os.path.exists(self.filepath):
            try:
                with open(self.filepath, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except:
                pass
        return []

    def _ensure_note_field(self):
        """确保样本配置文件里的每个样本都有note字段"""
        changed = False
        for sample in self.samples:
            if "note" not in sample:
                sample["note"] = ""
                changed = True
        return changed
    
    def _save(self):
        """保存样本到文件"""
        atomic_write_json(self.filepath, self.samples)
    
    def get_all(self):
        """获取所有样本"""
        with self.lock:
            return [dict(s) for s in self.samples]
    
    def add(self, name, file_hash, note=""):
        """添加样本"""
        with self.lock:
            for s in self.samples:
                if s["hash"].lower() == file_hash.lower():
                    return False
            
            self.samples.append({
                "name": name,
                "hash": file_hash.lower(),
                "note": note.strip(),
                "added_at": datetime.now().isoformat(),
                "handled": False,
                "last_check": None,
                "last_detection": 0,
                "last_status": "pending",
                "last_error": None
            })
            self._save()
            return True
    
    def remove(self, file_hash):
        """删除样本"""
        with self.lock:
            for i, s in enumerate(self.samples):
                if s["hash"].lower() == file_hash.lower():
                    self.samples.pop(i)
                    self._save()
                    return True
            return False

    def set_note(self, file_hash, note):
        """设置样本备注/标记"""
        with self.lock:
            for s in self.samples:
                if s["hash"].lower() == file_hash.lower():
                    s["note"] = note.strip()
                    self._save()
                    return True
            return False
    
    def mark_handled(self, file_hash):
        """标记样本为已处理"""
        with self.lock:
            for s in self.samples:
                if s["hash"].lower() == file_hash.lower():
                    s["handled"] = True
                    self._save()
                    return True
            return False
    
    def update_last_check(self, file_hash, detection_count):
        """更新最后检测时间"""
        with self.lock:
            for s in self.samples:
                if s["hash"].lower() == file_hash.lower():
                    s["last_check"] = datetime.now().isoformat()
                    s["last_detection"] = detection_count
                    s["last_status"] = "detected" if detection_count > 0 else "clean"
                    s["last_error"] = None
                    self._save()
                    return True
            return False

    def update_check_result(self, result):
        """用一次VT查询结果更新样本状态"""
        file_hash = result.get("hash", "")
        stats = result.get("stats", {}) or {}
        malicious = stats.get("malicious", 0)
        if result.get("error"):
            status = "error"
            error = "查询失败"
        elif result.get("not_found"):
            status = "not_found"
            error = None
            malicious = 0
        elif result.get("detections"):
            status = "detected"
            error = None
        else:
            status = "clean"
            error = None

        with self.lock:
            for s in self.samples:
                if s["hash"].lower() == file_hash.lower():
                    s["last_check"] = datetime.now().isoformat()
                    s["last_detection"] = malicious
                    s["last_status"] = status
                    s["last_error"] = error
                    self._save()
                    return True
            return False

    def set_handled(self, file_hash, handled):
        """设置样本处理状态"""
        with self.lock:
            for s in self.samples:
                if s["hash"].lower() == file_hash.lower():
                    s["handled"] = bool(handled)
                    self._save()
                    return True
            return False


class ResultManager:
    """检测结果管理器，保存每个样本最近一次检测明细。"""

    def __init__(self, filepath=RESULT_FILE):
        self.filepath = filepath
        self.lock = threading.Lock()
        self.results = self._load()

    def _load(self):
        if os.path.exists(self.filepath):
            try:
                with open(self.filepath, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    if isinstance(data, list):
                        return data
                    if isinstance(data, dict):
                        return list(data.get("results", []))
            except Exception as e:
                print(f"[RESULT] Failed to load results: {e}")
        return []

    def _save(self):
        atomic_write_json(self.filepath, self.results)

    def _normalize(self, result):
        stats = result.get("stats", {}) or {}
        detections = result.get("detections", []) or []
        malicious = stats.get("malicious", 0)
        total = malicious + stats.get("undetected", 0)
        if result.get("error"):
            status = "error"
            error = result.get("error_message") or "查询失败"
        elif result.get("not_found"):
            status = "not_found"
            error = None
        elif detections:
            status = "detected"
            error = None
        else:
            status = "clean"
            error = None

        return {
            "name": result.get("name", "Unknown"),
            "hash": result.get("hash", "").lower(),
            "note": result.get("note", ""),
            "checked_at": datetime.now().isoformat(),
            "status": status,
            "malicious": malicious,
            "total": total,
            "stats": stats,
            "detections": detections,
            "not_found": bool(result.get("not_found")),
            "error": error,
        }

    def update_many(self, results):
        with self.lock:
            by_hash = {item.get("hash", "").lower(): dict(item) for item in self.results if item.get("hash")}
            for result in results:
                file_hash = result.get("hash", "").lower()
                if file_hash:
                    by_hash[file_hash] = self._normalize(result)
            self.results = sorted(by_hash.values(), key=lambda item: item.get("checked_at", ""), reverse=True)
            self._save()
            return [dict(item) for item in self.results]

    def get_all(self):
        with self.lock:
            return [dict(item) for item in self.results]


# 初始化样本管理器
sample_mgr = SampleManager()
email_mgr = EmailManager()
result_mgr = ResultManager()
client = None
wsClient = None


# ==================== VT检查 ====================

def query_vt_api(api_key, file_hash):
    """调用VT API"""
    headers = {"x-apikey": api_key}
    try:
        resp = requests.get(f"{VT_API_URL}{file_hash}", headers=headers, timeout=30)
        if resp.status_code == 200:
            return resp.json().get("data", {}).get("attributes", {})
        elif resp.status_code == 404:
            return {"_not_found": True}
        else:
            print(f"[VT] API error {resp.status_code}")
            return None
    except Exception as e:
        print(f"[VT] Request failed: {e}")
        return None


def run_vt_cli(api_key, file_hash):
    """使用vt-cli"""
    cmd = ["vt", "file", file_hash, "--apikey", api_key, "--format", "json"]
    result = subprocess.run(cmd, capture_output=True, text=True)
    
    if result.returncode != 0:
        if "NotFoundError" in result.stderr or "not found" in result.stderr.lower():
            return {"_not_found": True}
        print(f"[VT] CLI error: {result.stderr}")
        return None
    
    try:
        data = json.loads(result.stdout)
        return data[0] if isinstance(data, list) and data else data
    except json.JSONDecodeError:
        return None


def get_vt_data(api_key, file_hash):
    """获取VT数据"""
    if shutil.which("vt"):
        return run_vt_cli(api_key, file_hash)
    elif HAS_REQUESTS:
        return query_vt_api(api_key, file_hash)
    else:
        print("[VT] No vt-cli or requests available")
        return None


def get_av_vendor_cn(engine):
    """获取杀软厂商中文名"""
    return AV_VENDOR_CN.get(engine, "")


def format_av_engine(engine):
    """格式化杀软厂商显示名：英文 [中文]"""
    cn_name = get_av_vendor_cn(engine)
    return f"{engine} [{cn_name}]" if cn_name else engine


def get_av_vendor_options():
    """获取Web配置使用的杀软厂商列表"""
    return [
        {"name": name, "cn": cn, "display": format_av_engine(name)}
        for name, cn in AV_VENDOR_CN.items()
    ]


def format_selected_av_engines(engine_names):
    """格式化选中的杀软厂商列表"""
    selected = set(engine_names or [])
    ordered = [name for name in AV_VENDOR_CN if name in selected]
    ordered.extend(sorted(selected - set(ordered)))
    return [format_av_engine(name) for name in ordered]


def format_detection_line(item, selected_engines=None):
    """格式化单条检出详情，并标记重点厂商。"""
    selected_engines = selected_engines or set()
    engine = item.get("engine", "Unknown")
    engine_display = item.get("engine_display") or format_av_engine(engine)
    prefix = "[重点] " if engine in selected_engines else ""
    return f"{prefix}{engine_display}: {item.get('result', 'Unknown')}"


def normalize_analysis_result(info):
    """将VT分类转换为页面/邮件可读结果"""
    result = info.get("result")
    if result:
        return result
    category = info.get("category", "unknown")
    labels = {
        "undetected": "Undetected",
        "type-unsupported": "Unable to process file type",
        "timeout": "Timeout",
        "failure": "Failure",
        "harmless": "Harmless",
        "suspicious": "Suspicious",
        "malicious": "Malicious",
    }
    return labels.get(category, category or "Unknown")


def parse_analysis_results(vt_data):
    """解析全部杀软检测结果"""
    analysis = []
    results = vt_data.get("last_analysis_results", {})
    for engine, info in results.items():
        category = info.get("category", "unknown")
        analysis.append({
            "engine": engine,
            "engine_cn": get_av_vendor_cn(engine),
            "engine_display": format_av_engine(engine),
            "category": category,
            "result": normalize_analysis_result(info),
        })
    return analysis


def parse_detections(analysis_results):
    """解析恶意检出结果"""
    return [
        dict(item)
        for item in analysis_results
        if item.get("category") == "malicious"
    ]


def check_sample(api_key, name, file_hash, note=""):
    """检查单个样本"""
    vt_data = get_vt_data(api_key, file_hash)
    
    if vt_data is None:
        return {"name": name, "hash": file_hash, "note": note, "error": True, "detections": [], "analysis_results": [], "stats": {}}
    
    if vt_data.get("_not_found"):
        return {"name": name, "hash": file_hash, "note": note, "not_found": True, "detections": [], "analysis_results": [], "stats": {"malicious": 0, "undetected": 0}}
    
    analysis_results = parse_analysis_results(vt_data)
    return {
        "name": name,
        "hash": file_hash,
        "note": note,
        "detections": parse_detections(analysis_results),
        "analysis_results": analysis_results,
        "stats": vt_data.get("last_analysis_stats", {})
    }


def check_all_samples(api_key, samples, delay=15):
    """检查所有样本"""
    results = []
    for i, sample in enumerate(samples):
        name = sample.get("name", "Unknown")
        file_hash = sample.get("hash")
        note = sample.get("note", "")
        if not file_hash:
            continue
        
        print(f"[VT] Checking {name} ({file_hash[:16]}...)")
        results.append(check_sample(api_key, name, file_hash, note))
        
        if i < len(samples) - 1:
            time.sleep(delay)
    return results


def run_sample_check(api_key=None, samples=None, delay=15):
    """检查样本并更新本地状态"""
    api_key = api_key or get_config("vt_api_key", "")
    if not api_key:
        raise RuntimeError("未配置VT API Key")
    samples = samples if samples is not None else sample_mgr.get_all()
    if not samples:
        return []
    results = check_all_samples(api_key, samples, delay=delay)
    for result in results:
        sample_mgr.update_check_result(result)
    result_mgr.update_many(results)
    return results


# ==================== 消息发送 ====================

def send_message(receive_id_type, receive_id, msg_type, content):
    """发送消息"""
    if client is None:
        print("[ERROR] Feishu client is not initialized")
        return None
    request = (
        CreateMessageRequest.builder()
        .receive_id_type(receive_id_type)
        .request_body(
            CreateMessageRequestBody.builder()
            .receive_id(receive_id)
            .msg_type(msg_type)
            .content(content)
            .build()
        )
        .build()
    )
    response = client.im.v1.message.create(request)
    if not response.success():
        print(f"[ERROR] Send failed: {response.code}, {response.msg}")
    return response


def send_text(receive_id_type, receive_id, text):
    """发送文本"""
    return send_message(receive_id_type, receive_id, "text", json.dumps({"text": text}))


def build_alert_card(sample_name, file_hash, detections, stats, note=""):
    """构建告警卡片"""
    selected_engines = get_email_notify_engines()
    selected_text = "、".join(format_selected_av_engines(selected_engines))
    detection_text = "\n".join([f"• {format_detection_line(d, selected_engines)}" for d in detections[:8]])
    if len(detections) > 8:
        detection_text += f"\n... +{len(detections) - 8} more"

    elements = [
        {"tag": "div", "fields": [
            {"is_short": True, "text": {"tag": "lark_md", "content": f"**样本名称**\n{sample_name}"}},
            {"is_short": True, "text": {"tag": "lark_md", "content": f"**检测率**\n{stats.get('malicious', 0)}/{stats.get('malicious', 0) + stats.get('undetected', 0)}"}}
        ]},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"**Hash**\n`{file_hash}`"}},
    ]
    if note:
        elements.append({"tag": "div", "text": {"tag": "lark_md", "content": f"**备注/标记**\n{note}"}})
    if selected_text:
        elements.append({"tag": "div", "text": {"tag": "lark_md", "content": f"**重点关注厂商**\n{selected_text}"}})
    elements.extend([
        {"tag": "hr"},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"**检测详情**\n{detection_text}"}},
        {"tag": "hr"},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"⏰ {get_tz_now()}"}},
        {"tag": "action", "actions": [
            {"tag": "button", "text": {"tag": "plain_text", "content": "✅ 已处理"}, "type": "primary", "value": {"action": "mark_handled", "hash": file_hash}},
            {"tag": "button", "text": {"tag": "plain_text", "content": "🗑️ 删除"}, "type": "danger", "value": {"action": "delete_sample", "hash": file_hash}}
        ]}
    ])
    
    return {
        "config": {"wide_screen_mode": True},
        "header": {"title": {"tag": "plain_text", "content": "🚨 样本检测告警"}, "template": "red"},
        "elements": elements
    }


def build_sample_list_card(samples):
    """构建样本列表卡片"""
    if not samples:
        elements = [{"tag": "div", "text": {"tag": "lark_md", "content": "暂无样本"}}]
    else:
        elements = []
        for i, s in enumerate(samples):
            status = "✅ 已处理" if s.get("handled") else "⏳ 监控中"
            last_det = s.get("last_detection", 0)
            det_info = f"上次检出: {last_det}" if last_det > 0 else "未检出"
            note = s.get("note", "")
            note_info = f"\n备注: {note}" if note else ""
            
            elements.append({
                "tag": "div",
                "text": {"tag": "lark_md", "content": f"**{i+1}. {s['name']}**\n状态: {status} | {det_info}{note_info}"}
            })
            elements.append({
                "tag": "div", 
                "text": {"tag": "lark_md", "content": f"`{s['hash']}`"}
            })
            if i < len(samples) - 1:
                elements.append({"tag": "hr"})
    
    return {
        "config": {"wide_screen_mode": True},
        "header": {"title": {"tag": "plain_text", "content": f"📋 样本列表 ({len(samples)})"}, "template": "blue"},
        "elements": elements + [
            {"tag": "hr"},
            {"tag": "div", "text": {"tag": "lark_md", "content": "💡 **命令**: `add 名称 哈希 [备注]` | `del 哈希` | `check` | `help`"}}
        ]
    }


def build_help_card():
    """构建帮助卡片"""
    return {
        "config": {"wide_screen_mode": True},
        "header": {"title": {"tag": "plain_text", "content": "📖 VT样本监控机器人"}, "template": "blue"},
        "elements": [
            {"tag": "div", "text": {"tag": "lark_md", "content": "**功能说明**\n定时检查样本在VirusTotal上的检测情况，有新检测则发送告警。"}},
            {"tag": "hr"},
            {"tag": "div", "text": {"tag": "lark_md", "content": "**命令列表**"}},
            {"tag": "div", "text": {"tag": "lark_md", "content": 
                "• `list` - 查看样本列表\n"
                "• `add 名称 哈希 [备注]` - 添加样本\n"
                "• `del 哈希` - 删除样本\n"
                "• `check` - 立即检查所有样本\n"
                "• `subscribe` - 订阅通知（定时检查推送到此）\n"
                "• `notify` - 查看通知目标\n"
                "• `help` - 显示此帮助"
            }},
            {"tag": "hr"},
            {"tag": "div", "text": {"tag": "lark_md", "content": "**定时检查**\n每天 06:00, 12:00, 18:00, 00:00 自动检查"}},
            {"tag": "hr"},
            {"tag": "div", "text": {"tag": "lark_md", "content": "**使用方式**\n• 私聊：直接发送命令\n• 群聊：@机器人 + 命令\n• 群聊订阅：@机器人 subscribe"}},
            {"tag": "hr"},
            {"tag": "div", "text": {"tag": "lark_md", "content": "**示例**\n`add loader.dll e00789b968d79e12a39a6616a0d5c347 客户A/高优先级`"}}
        ]
    }


def build_check_result_card(result):
    """构建单个样本检测结果卡片"""
    name = result["name"]
    file_hash = result["hash"]
    note = result.get("note", "")
    note_element = [{"tag": "div", "text": {"tag": "lark_md", "content": f"**备注/标记**: {note}"}}] if note else []
    
    # 未找到
    if result.get("not_found"):
        return {
            "config": {"wide_screen_mode": True},
            "header": {"title": {"tag": "plain_text", "content": f"✅ {name}"}, "template": "green"},
            "elements": [
                {"tag": "div", "text": {"tag": "lark_md", "content": f"`{file_hash}`"}},
                *note_element,
                {"tag": "div", "text": {"tag": "lark_md", "content": "**结果**: 未收录于VT数据库 (0/0)"}}
            ]
        }
    
    # 出错
    if result.get("error"):
        return {
            "config": {"wide_screen_mode": True},
            "header": {"title": {"tag": "plain_text", "content": f"⚠️ {name}"}, "template": "orange"},
            "elements": [
                {"tag": "div", "text": {"tag": "lark_md", "content": f"`{file_hash}`"}},
                *note_element,
                {"tag": "div", "text": {"tag": "lark_md", "content": "**结果**: 查询失败"}}
            ]
        }
    
    detections = result["detections"]
    stats = result["stats"]
    malicious = stats.get("malicious", 0)
    total = malicious + stats.get("undetected", 0)
    
    # 无检出
    if not detections:
        return {
            "config": {"wide_screen_mode": True},
            "header": {"title": {"tag": "plain_text", "content": f"✅ {name}"}, "template": "green"},
            "elements": [
                {"tag": "div", "text": {"tag": "lark_md", "content": f"`{file_hash}`"}},
                *note_element,
                {"tag": "div", "text": {"tag": "lark_md", "content": f"**结果**: 未检出 (0/{total})"}}
            ]
        }
    
    # 有检出 - 显示所有检测引擎
    selected_engines = get_email_notify_engines()
    detection_lines = [f"• **{format_detection_line(d, selected_engines)}**" for d in detections]
    # 分组显示，每组最多15个
    detection_text = "\n".join(detection_lines)
    
    return {
        "config": {"wide_screen_mode": True},
        "header": {"title": {"tag": "plain_text", "content": f"🚨 {name}"}, "template": "red"},
        "elements": [
            {"tag": "div", "text": {"tag": "lark_md", "content": f"`{file_hash}`"}},
            *note_element,
            {"tag": "div", "text": {"tag": "lark_md", "content": f"**检测率**: {malicious}/{total}"}},
            {"tag": "hr"},
            {"tag": "div", "text": {"tag": "lark_md", "content": detection_text}},
            {"tag": "hr"},
            {"tag": "action", "actions": [
                {"tag": "button", "text": {"tag": "plain_text", "content": "✅ 已处理"}, "type": "primary", "value": {"action": "mark_handled", "hash": file_hash}},
                {"tag": "button", "text": {"tag": "plain_text", "content": "🗑️ 删除样本"}, "type": "danger", "value": {"action": "delete_sample", "hash": file_hash}}
            ]}
        ]
    }


def send_check_results(receive_id_type, receive_id, results):
    """发送检测结果（每个样本一张卡片）"""
    for r in results:
        card = build_check_result_card(r)
        send_message(receive_id_type, receive_id, "interactive", json.dumps(card))
        time.sleep(0.5)  # 避免发送过快


def send_alert_card(receive_id_type, receive_id, sample_name, file_hash, detections, stats, note=""):
    """发送告警卡片（定时检查用）"""
    card = build_alert_card(sample_name, file_hash, detections, stats, note)
    return send_message(receive_id_type, receive_id, "interactive", json.dumps(card))


# ==================== 邮件通知 ====================

def get_email_config():
    """获取邮箱配置"""
    config = get_section_config("email", default={}) or {}
    if not isinstance(config, dict):
        return {}
    return config


def send_email(subject, body, recipients=None):
    """通过SMTP发送邮件"""
    config = get_email_config()
    recipients = recipients or email_mgr.enabled_addresses()
    recipients = [addr for addr in recipients if addr]
    if not recipients:
        raise RuntimeError("没有启用的收件邮箱")

    smtp_host = str(config.get("smtp_host", "")).strip()
    smtp_port = int(config.get("smtp_port") or (465 if config.get("use_ssl", True) else 587))
    username = str(config.get("username", "")).strip()
    password = str(config.get("password", ""))
    from_addr = str(config.get("from_addr") or username).strip()
    use_ssl = bool(config.get("use_ssl", True))
    use_starttls = bool(config.get("use_starttls", not use_ssl))
    verify_ssl = bool(config.get("verify_ssl", True))
    subject_prefix = str(config.get("subject_prefix", "[VT告警]")).strip()

    if not smtp_host or not from_addr:
        raise RuntimeError("SMTP Host 或发件人未配置")

    msg = EmailMessage()
    msg["From"] = from_addr
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = f"{subject_prefix} {subject}".strip()
    msg.set_content(body)

    context = ssl.create_default_context() if verify_ssl else ssl._create_unverified_context()
    if not verify_ssl:
        try:
            context.set_ciphers("DEFAULT:@SECLEVEL=1")
        except ssl.SSLError as e:
            print(f"[EMAIL] Failed to lower TLS security level: {e}")
    try:
        if use_ssl:
            with smtplib.SMTP_SSL(smtp_host, smtp_port, context=context, timeout=30) as smtp:
                if username:
                    smtp.login(username, password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(smtp_host, smtp_port, timeout=30) as smtp:
                smtp.ehlo()
                if use_starttls:
                    smtp.starttls(context=context)
                    smtp.ehlo()
                if username:
                    smtp.login(username, password)
                smtp.send_message(msg)
    except ssl.SSLCertVerificationError as e:
        raise RuntimeError(f"SMTP证书验证失败: {e}. 如果处在代理/安全网关环境，可在邮箱配置中关闭“验证服务器证书”后再测试。") from e
    except ssl.SSLError as e:
        msg = str(e)
        if "DH_KEY_TOO_SMALL" in msg or "dh key too small" in msg.lower():
            raise RuntimeError("SMTP TLS握手失败: DH密钥太小。已在关闭证书验证时启用兼容TLS参数；如果仍失败，请检查是否有安全软件/代理拦截 smtp.qq.com，或改用 587 + STARTTLS 测试。") from e
        raise

    print(f"[EMAIL] Sent to {len(recipients)} recipient(s)")
    return True


def build_alert_email_body(result):
    """构建告警邮件正文"""
    stats = result.get("stats", {}) or {}
    detections = result.get("detections", [])
    selected_engines = get_email_notify_engines()
    selected_text = "、".join(format_selected_av_engines(selected_engines))
    focus_detections = [item for item in detections if item.get("engine") in selected_engines]
    total = stats.get("malicious", 0) + stats.get("undetected", 0)
    lines = [
        "VirusTotal 样本检测告警",
        "",
        f"样本名称: {result.get('name', 'Unknown')}",
        f"备注/标记: {result.get('note', '') or '-'}",
        f"Hash: {result.get('hash', '')}",
        f"检测率: {stats.get('malicious', 0)}/{total}",
        f"时间: {get_tz_now()}",
        "",
    ]
    if selected_text:
        lines.extend([
            f"重点关注厂商: {selected_text}",
            f"命中重点厂商: {len(focus_detections)} 个",
            "",
        ])

    lines.append("恶意检出详情:")
    for item in detections:
        lines.append(f"- {format_detection_line(item, selected_engines)}")
    return "\n".join(lines)


def send_alert_email(result):
    """发送样本告警邮件"""
    subject = f"{result.get('name', 'Unknown')} 检出 {len(result.get('detections', []))} 项"
    return send_email(subject, build_alert_email_body(result))


def get_email_notify_engines():
    """获取邮箱通知厂商过滤列表，空列表表示任意厂商检出都通知。"""
    config = get_email_config()
    engines = config.get("notify_engines", []) or []
    return {str(engine).strip() for engine in engines if str(engine).strip()}


def result_matches_email_filter(result):
    """判断检测结果是否命中邮箱厂商过滤"""
    selected = get_email_notify_engines()
    if not selected:
        return True
    detected_engines = {item.get("engine") for item in result.get("detections", []) if item.get("engine")}
    return bool(detected_engines & selected)


def send_test_email():
    """发送测试邮件"""
    body = "\n".join([
        "这是一封 VT 样本监控测试邮件。",
        "",
        f"发送时间: {get_tz_now()}",
        "如果你收到这封邮件，说明 SMTP 配置可用。"
    ])
    return send_email("邮件通知测试", body)


def send_manual_check_emails(results):
    """手动检查发现检出时发送邮件通知。"""
    detected = [r for r in results if r.get("detections")]
    summary = {"detected": len(detected), "sent": 0, "failed": 0, "skipped": 0, "errors": []}
    if not detected:
        return summary

    if not is_section_enabled("email", False):
        summary["errors"].append("邮箱通知未开启")
        return summary

    for result in detected:
        if not result_matches_email_filter(result):
            summary["skipped"] += 1
            continue
        try:
            send_alert_email(result)
            summary["sent"] += 1
        except Exception as e:
            summary["failed"] += 1
            summary["errors"].append(f"{result.get('name', result.get('hash', 'Unknown'))}: {e}")
            print(f"[EMAIL] Manual check alert failed: {e}")
    return summary


def dispatch_alert(result):
    """分发告警，飞书和邮箱相互独立。"""
    if not result.get("detections"):
        return

    if is_section_enabled("feishu", True):
        targets = get_notify_targets()
        print(f"[ALERT] Sending Feishu alert to {len(targets)} target(s)")
        for target in targets:
            try:
                send_alert_card(target["type"], target["id"], result["name"], result["hash"], result["detections"], result["stats"], result.get("note", ""))
                print(f"[ALERT] Feishu sent to {target}")
            except Exception as e:
                print(f"[ALERT] Feishu failed to send to {target}: {e}")

    if is_section_enabled("email", False):
        if result_matches_email_filter(result):
            try:
                send_alert_email(result)
            except Exception as e:
                print(f"[ALERT] Email failed: {e}")
        else:
            print("[ALERT] Email skipped: no selected AV vendor matched")


# ==================== 定时任务 ====================

def get_check_interval_hours():
    """获取定时检查间隔，单位小时。"""
    value = get_section_config("scheduler", "check_interval_hours", get_config("check_interval_hours", 6))
    try:
        hours = int(value)
    except (TypeError, ValueError):
        hours = 6
    return max(1, min(168, hours))


def scheduled_check():
    """定时检查"""
    print(f"[{get_tz_now()}] Running scheduled check...")
    print(f"[NOTIFY] Current Feishu targets: {get_notify_targets()}")
    
    api_key = get_config("vt_api_key", "")
    
    if not api_key:
        print("[ERROR] VT API key not configured")
        return
    
    samples = sample_mgr.get_all()
    if not samples:
        print("[INFO] No samples to check")
        return
    
    results = run_sample_check(api_key, samples)
    
    for r in results:
        if r["detections"]:
            print(f"[ALERT] {r['name']} has {len(r['detections'])} detections")
            dispatch_alert(r)


def start_scheduler():
    """启动定时任务（按配置的小时间隔检查）"""
    tz = timezone(timedelta(hours=8))
    current_interval_hours = get_check_interval_hours()
    next_check_at = datetime.now(tz) + timedelta(hours=current_interval_hours)
    print(f"[*] Scheduler: every {current_interval_hours} hour(s), next at {next_check_at.strftime('%Y-%m-%d %H:%M:%S')}")
    
    while True:
        now = datetime.now(tz)
        interval_hours = get_check_interval_hours()
        if interval_hours != current_interval_hours:
            current_interval_hours = interval_hours
            next_check_at = now + timedelta(hours=current_interval_hours)
            print(f"[SCHEDULER] Interval changed: every {current_interval_hours} hour(s), next at {next_check_at.strftime('%Y-%m-%d %H:%M:%S')}")
        
        if now >= next_check_at:
            print(f"[SCHEDULER] Triggering scheduled check at {now.strftime('%Y-%m-%d %H:%M:%S')}")
            scheduled_check()
            current_interval_hours = get_check_interval_hours()
            next_check_at = datetime.now(tz) + timedelta(hours=current_interval_hours)
            print(f"[SCHEDULER] Next check at {next_check_at.strftime('%Y-%m-%d %H:%M:%S')}")
        
        # 每30秒检查一次
        time.sleep(30)


# ==================== 事件处理 ====================

def do_p2_im_chat_access_event_bot_p2p_chat_entered_v1(
    data: P2ImChatAccessEventBotP2pChatEnteredV1,
) -> None:
    """处理用户进入单聊事件"""
    print(f"[ENTER] User entered chat")
    open_id = data.event.operator_id.open_id
    # 注册通知目标
    add_notify_target({"type": "open_id", "id": open_id})
    send_text("open_id", open_id, "👋 欢迎！发送 help 查看命令")


def do_p2_im_chat_member_bot_added_v1(data: P2ImChatMemberBotAddedV1) -> None:
    """处理机器人被拉入群聊事件"""
    print(f"[BOT_ADDED] Bot added to group: {data}")
    try:
        chat_id = data.event.chat_id
        # 注册群组为通知目标
        add_notify_target({"type": "chat_id", "id": chat_id})
        send_text("chat_id", chat_id, "👋 大家好！我是VT样本监控机器人，@我 并发送 help 查看命令")
    except Exception as e:
        print(f"[BOT_ADDED] Error: {e}")


def do_p2_application_bot_menu_v6(data: P2ApplicationBotMenuV6) -> None:
    """处理菜单点击事件"""
    print(f"[MENU] {data.event.event_key}")
    open_id = data.event.operator.operator_id.open_id
    event_key = data.event.event_key
    
    # 注册通知目标
    add_notify_target({"type": "open_id", "id": open_id})
    
    if event_key == "send_alarm" or event_key == "check":
        # 快速检查
        send_text("open_id", open_id, "🔍 开始检查样本...")
        api_key = get_config("vt_api_key", "")
        if not api_key:
            send_text("open_id", open_id, "⚠️ 未配置VT API Key")
            return
        samples = sample_mgr.get_all()
        if not samples:
            send_text("open_id", open_id, "⚠️ 样本列表为空")
            return
        results = run_sample_check(api_key, samples)
        email_summary = send_manual_check_emails(results)
        send_check_results("open_id", open_id, results)
        send_text("open_id", open_id, f"✅ 检查完成，共 {len(results)} 个样本")
        if email_summary["detected"]:
            send_text("open_id", open_id, f"📧 检出样本 {email_summary['detected']} 个，邮件发送成功 {email_summary['sent']} 个，失败 {email_summary['failed']} 个，过滤跳过 {email_summary.get('skipped', 0)} 个")
    
    elif event_key == "list":
        # 列出样本
        card = build_sample_list_card(sample_mgr.get_all())
        send_message("open_id", open_id, "interactive", json.dumps(card))
    
    elif event_key == "help":
        # 帮助
        help_card = build_help_card()
        send_message("open_id", open_id, "interactive", json.dumps(help_card))


def do_p2_im_message_receive_v1(data: P2ImMessageReceiveV1) -> None:
    """处理消息"""
    msg = data.event.message
    message_id = msg.message_id
    
    # 检查消息年龄，过滤掉太老的消息（防止WebSocket重连时的消息重放）
    is_old, age_seconds = is_message_too_old(msg.create_time)
    if is_old:
        print(f"[MSG] Ignored old message (age={age_seconds:.1f}s > {MESSAGE_MAX_AGE_SECONDS}s): {message_id}")
        return
    
    # 消息去重
    if is_message_processed(message_id):
        print(f"[MSG] Duplicate message ignored: {message_id}")
        return
    
    chat_type = msg.chat_type
    chat_id = msg.chat_id
    open_id = data.event.sender.sender_id.open_id
    
    print(f"[MSG] chat_type={chat_type}, chat_id={chat_id}, sender={open_id}, msg_id={message_id}, age={age_seconds:.1f}s")
    
    try:
        content = json.loads(msg.content)
        text = content.get("text", "").strip()
        
        # 群组消息：移除@机器人的mention（格式如 @_user_1 ）
        if chat_type == "group":
            # 移除所有 @_user_N 格式的mention
            text = re.sub(r'@_user_\d+\s*', '', text).strip()
            # 也移除可能的 @xxx 格式
            text = re.sub(r'^@\S+\s*', '', text).strip()
        
        print(f"[MSG] Parsed text: '{text}'")
    except Exception as e:
        print(f"[MSG] Parse error: {e}")
        return
    
    # 回复目标
    reply_type, reply_id = ("chat_id", chat_id) if chat_type == "group" else ("open_id", open_id)
    
    # 注册通知目标（群组和私聊都注册）
    add_notify_target({"type": reply_type, "id": reply_id})
    
    # 命令解析
    cmd = text.lower().split()
    raw_cmd = text.split()
    print(f"[CMD] {cmd}")
    if not cmd:
        # 群组中只@了机器人没有命令，发送帮助提示
        if chat_type == "group":
            send_text(reply_type, reply_id, "💡 请输入命令，如: @机器人 help")
        return
    
    if cmd[0] in ["list", "ls", "列表"]:
        card = build_sample_list_card(sample_mgr.get_all())
        send_message(reply_type, reply_id, "interactive", json.dumps(card))
    
    elif cmd[0] in ["add", "添加"] and len(cmd) >= 3:
        name, hash_val = raw_cmd[1], raw_cmd[2]
        note = " ".join(raw_cmd[3:]) if len(raw_cmd) > 3 else ""
        msg = f"✅ 已添加: {name}" if sample_mgr.add(name, hash_val, note) else f"⚠️ 已存在: {hash_val[:16]}..."
        send_text(reply_type, reply_id, msg)
    
    elif cmd[0] in ["del", "delete", "rm", "删除"] and len(cmd) >= 2:
        hash_val = cmd[1]
        msg = f"✅ 已删除: {hash_val[:16]}..." if sample_mgr.remove(hash_val) else f"⚠️ 不存在: {hash_val[:16]}..."
        send_text(reply_type, reply_id, msg)
    
    elif cmd[0] in ["check", "scan", "检查"]:
        send_text(reply_type, reply_id, "🔍 开始检查样本...")
        api_key = get_config("vt_api_key", "")
        if not api_key:
            send_text(reply_type, reply_id, "⚠️ 未配置VT API Key，请检查config.json")
            return
        samples = sample_mgr.get_all()
        if not samples:
            send_text(reply_type, reply_id, "⚠️ 样本列表为空，请先添加样本")
            return
        results = run_sample_check(api_key, samples)
        email_summary = send_manual_check_emails(results)
        send_check_results(reply_type, reply_id, results)
        send_text(reply_type, reply_id, f"✅ 检查完成，共 {len(results)} 个样本")
        if email_summary["detected"]:
            send_text(reply_type, reply_id, f"📧 检出样本 {email_summary['detected']} 个，邮件发送成功 {email_summary['sent']} 个，失败 {email_summary['failed']} 个，过滤跳过 {email_summary.get('skipped', 0)} 个")
    
    elif cmd[0] in ["help", "帮助", "?"]:
        help_card = build_help_card()
        send_message(reply_type, reply_id, "interactive", json.dumps(help_card))
    
    elif cmd[0] in ["notify", "通知"]:
        # 显示通知目标列表
        targets = get_notify_targets()
        if len(targets) == 0:
            send_text(reply_type, reply_id, "📢 当前无通知目标")
        else:
            lines = ["📢 **通知目标列表**"]
            for i, t in enumerate(targets):
                t_type = "群组" if t["type"] == "chat_id" else "私聊"
                lines.append(f"{i+1}. {t_type}: `{t['id'][:20]}...`")
            send_text(reply_type, reply_id, "\n".join(lines))
    
    elif cmd[0] in ["subscribe", "订阅", "sub"]:
        # 手动订阅当前聊天
        target = {"type": reply_type, "id": reply_id}
        if target in get_notify_targets():
            send_text(reply_type, reply_id, "✅ 当前聊天已订阅通知")
        else:
            add_notify_target(target)
            send_text(reply_type, reply_id, "✅ 已订阅通知，定时检查结果将推送到此处")


def do_p2_card_action_trigger(data: P2CardActionTrigger) -> P2CardActionTriggerResponse:
    """处理卡片按钮"""
    print(f"[CARD] Button clicked")
    action = data.event.action
    action_type = action.value.get("action")
    file_hash = action.value.get("hash", "")
    
    if action_type == "mark_handled":
        sample_mgr.mark_handled(file_hash)
        return P2CardActionTriggerResponse({"toast": {"type": "success", "content": "已标记处理"}})
    
    elif action_type == "delete_sample":
        sample_mgr.remove(file_hash)
        return P2CardActionTriggerResponse({"toast": {"type": "success", "content": "已删除"}})
    
    return P2CardActionTriggerResponse({})


# ==================== Web管理界面 ====================

def get_effective_config():
    """返回Web使用的有效配置，兼容旧版顶层字段。"""
    with _config_lock:
        raw = json.loads(json.dumps(_config))

    def as_int(value, default):
        try:
            return int(value)
        except (TypeError, ValueError):
            return default

    web = raw.get("web") if isinstance(raw.get("web"), dict) else {}
    scheduler = raw.get("scheduler") if isinstance(raw.get("scheduler"), dict) else {}
    feishu = raw.get("feishu") if isinstance(raw.get("feishu"), dict) else {}
    email = raw.get("email") if isinstance(raw.get("email"), dict) else {}
    notify_engines = email.get("notify_engines", [])
    if not isinstance(notify_engines, list):
        notify_engines = []

    return {
        "vt_api_key": raw.get("vt_api_key", ""),
        "web": {
            "enabled": web.get("enabled", True),
            "host": web.get("host", os.getenv("WEB_HOST", "0.0.0.0")),
            "port": CLI_ARGS.port or as_int(web.get("port", os.getenv("WEB_PORT", "8080")), 8080),
            "admin_token": web.get("admin_token", os.getenv("WEB_ADMIN_TOKEN", "")),
        },
        "scheduler": {
            "check_interval_hours": as_int(
                scheduler.get("check_interval_hours", raw.get("check_interval_hours", 6)),
                6
            ),
        },
        "feishu": {
            "enabled": feishu.get("enabled", True),
            "app_id": feishu.get("app_id", raw.get("app_id", os.getenv("APP_ID", ""))),
            "app_secret": feishu.get("app_secret", raw.get("app_secret", os.getenv("APP_SECRET", ""))),
        },
        "email": {
            "enabled": email.get("enabled", False),
            "smtp_host": email.get("smtp_host", ""),
            "smtp_port": as_int(email.get("smtp_port", 465), 465),
            "use_ssl": email.get("use_ssl", True),
            "use_starttls": email.get("use_starttls", False),
            "verify_ssl": email.get("verify_ssl", True),
            "username": email.get("username", ""),
            "password": email.get("password", ""),
            "from_addr": email.get("from_addr", ""),
            "subject_prefix": email.get("subject_prefix", "[VT告警]"),
            "notify_engines": notify_engines,
        },
    }


def build_web_state():
    """构建Web首页状态"""
    return {
        "config": get_effective_config(),
        "samples": sample_mgr.get_all(),
        "results": result_mgr.get_all(),
        "vendors": get_av_vendor_options(),
        "emails": email_mgr.get_all(),
        "notify_targets": get_notify_targets(),
        "runtime": {
            "time": get_tz_now(),
            "feishu_client": client is not None,
            "requests": HAS_REQUESTS,
            "vt_cli": bool(shutil.which("vt")),
            "config_file": CONFIG_FILE,
            "samples_file": SAMPLES_FILE,
            "result_file": RESULT_FILE,
            "notify_file": NOTIFY_FILE,
            "emails_file": EMAILS_FILE,
        }
    }


def coerce_config_payload(payload):
    """整理Web提交的配置类型。"""
    data = dict(payload)
    web = dict(data.get("web", {}))
    scheduler = dict(data.get("scheduler", {}))
    feishu = dict(data.get("feishu", {}))
    email = dict(data.get("email", {}))
    for section in (web, feishu, email):
        if "enabled" in section:
            section["enabled"] = bool(section["enabled"])
    if "port" in web:
        web["port"] = int(web["port"] or 8080)
    if "check_interval_hours" in scheduler:
        scheduler["check_interval_hours"] = max(1, min(168, int(scheduler["check_interval_hours"] or 6)))
    if "smtp_port" in email:
        email["smtp_port"] = int(email["smtp_port"] or 465)
    if "use_ssl" in email:
        email["use_ssl"] = bool(email["use_ssl"])
    if "use_starttls" in email:
        email["use_starttls"] = bool(email["use_starttls"])
    if "verify_ssl" in email:
        email["verify_ssl"] = bool(email["verify_ssl"])
    if "notify_engines" in email:
        engines = email.get("notify_engines") or []
        email["notify_engines"] = [str(engine) for engine in engines if str(engine).strip()]
    data["web"] = web
    data["scheduler"] = scheduler
    data["feishu"] = feishu
    data["email"] = email
    return data


WEB_HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>VT 样本监控管理台</title>
  <style>
    :root { color-scheme: light; --bg:#f6f7f9; --panel:#fff; --line:#d8dde5; --text:#1d2733; --muted:#667085; --accent:#1677ff; --danger:#d92d20; --ok:#12805c; --warn:#b54708; }
    * { box-sizing: border-box; }
    body { margin:0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", sans-serif; background:var(--bg); color:var(--text); }
    header { padding:20px 24px; border-bottom:1px solid var(--line); background:var(--panel); position:sticky; top:0; z-index:5; }
    h1 { margin:0; font-size:22px; letter-spacing:0; }
    .topbar { display:flex; align-items:center; gap:12px; }
    .title-wrap { min-width:0; }
    .app-shell { max-width:1440px; margin:0 auto; padding:20px; display:grid; grid-template-columns:220px minmax(0, 1fr); gap:16px; align-items:start; }
    .sidebar { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:10px; position:sticky; top:92px; display:grid; gap:6px; }
    body.sidebar-hidden .app-shell { grid-template-columns:1fr; }
    body.sidebar-hidden .sidebar { display:none; }
    main { display:grid; gap:16px; min-width:0; }
    .page { display:none; gap:16px; }
    .page.active { display:grid; }
    section { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:16px; }
    h2 { margin:0 0 12px; font-size:17px; letter-spacing:0; }
    h3 { margin:10px 0 8px; font-size:14px; color:var(--muted); letter-spacing:0; }
    .grid { display:grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap:12px; }
    .grid.two { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    label { display:grid; gap:6px; font-size:13px; color:var(--muted); }
    input, select { width:100%; min-height:36px; border:1px solid var(--line); border-radius:6px; padding:8px 10px; font-size:14px; background:#fff; color:var(--text); }
    input[type="checkbox"] { width:18px; min-height:18px; }
    .check { display:flex; align-items:center; gap:8px; color:var(--text); min-height:36px; }
    button { min-height:36px; border:1px solid var(--accent); border-radius:6px; background:var(--accent); color:#fff; padding:8px 12px; cursor:pointer; font-size:14px; }
    button.secondary { background:#fff; color:var(--accent); }
    button.danger { background:#fff; color:var(--danger); border-color:var(--danger); }
    button:disabled { opacity:.55; cursor:not-allowed; }
    .sidebar-toggle { width:38px; min-width:38px; padding:0; font-size:20px; background:#fff; color:var(--text); border-color:var(--line); }
    .nav-item { width:100%; border:0; background:transparent; color:var(--text); text-align:left; justify-content:flex-start; padding:9px 10px; min-height:38px; }
    .nav-item.active { background:#e8f1ff; color:#0b5fcc; font-weight:600; }
    .nav-item:hover { background:#f2f6fb; }
    .actions { display:flex; gap:8px; align-items:center; flex-wrap:wrap; margin-top:12px; }
    .cards { display:grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap:10px; }
    .metric { border:1px solid var(--line); border-radius:8px; padding:12px; background:#fbfcfe; }
    .metric b { display:block; font-size:22px; margin-top:4px; }
    .muted { color:var(--muted); font-size:13px; }
    .status { display:inline-flex; align-items:center; min-height:24px; padding:2px 8px; border-radius:999px; font-size:12px; background:#eef2f6; color:#344054; }
    .status.detected { background:#fee4e2; color:#b42318; }
    .status.clean { background:#dcfae6; color:#067647; }
    .status.error { background:#fff1e5; color:#b54708; }
    .status.not_found { background:#e0f2fe; color:#026aa2; }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th, td { text-align:left; border-bottom:1px solid var(--line); padding:9px 8px; vertical-align:middle; word-break:break-all; }
    th { color:var(--muted); font-weight:600; background:#fbfcfe; }
    .toolbar { display:flex; gap:8px; flex-wrap:wrap; align-items:end; }
    .toolbar label { min-width:220px; flex:1; }
    .note-input { min-width:180px; max-width:260px; }
    .vendor-picker { display:grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap:6px 10px; max-height:260px; overflow:auto; border:1px solid var(--line); border-radius:6px; padding:10px; background:#fbfcfe; }
    .vendor-picker label { display:flex; align-items:center; gap:6px; min-width:0; color:var(--text); font-size:12px; }
    .vendor-picker input { flex:0 0 auto; }
    #toast { position:fixed; right:18px; bottom:18px; background:#101828; color:#fff; padding:10px 12px; border-radius:8px; display:none; max-width:460px; z-index:20; }
    .hint { color:var(--muted); font-size:13px; line-height:1.6; margin-top:8px; }
    @media (max-width: 900px) { .app-shell { grid-template-columns:1fr; padding:12px; } .sidebar { position:static; } .grid, .grid.two, .cards { grid-template-columns:1fr; } header { position:static; } }
  </style>
</head>
<body>
  <header>
    <div class="topbar">
      <button class="sidebar-toggle" onclick="toggleSidebar()" title="隐藏或呼出菜单">☰</button>
      <div class="title-wrap">
        <h1>VT 样本监控管理台</h1>
        <div class="muted" id="runtime">正在加载...</div>
      </div>
    </div>
  </header>
  <div class="app-shell">
    <nav class="sidebar" id="sidebar">
      <button class="nav-item active" data-page="home" onclick="showPage('home')">首页</button>
      <button class="nav-item" data-page="results" onclick="showPage('results')">检测结果</button>
      <button class="nav-item" data-page="config" onclick="showPage('config')">全局配置</button>
      <button class="nav-item" data-page="feishu" onclick="showPage('feishu')">飞书机器人</button>
      <button class="nav-item" data-page="email" onclick="showPage('email')">邮箱通知</button>
    </nav>

    <main>
      <div class="page active" id="page-home">
        <section>
          <h2>概览</h2>
          <div class="cards">
            <div class="metric"><span class="muted">样本</span><b id="mSamples">0</b></div>
            <div class="metric"><span class="muted">检出</span><b id="mDetected">0</b></div>
            <div class="metric"><span class="muted">飞书目标</span><b id="mFeishuTargets">0</b></div>
            <div class="metric"><span class="muted">收件邮箱</span><b id="mEmails">0</b></div>
            <div class="metric"><span class="muted">通知通道</span><b id="mChannels">0</b></div>
          </div>
        </section>

        <section>
          <h2>样本管理</h2>
          <div class="toolbar">
            <label>样本名称 <input id="sample_name" placeholder="loader.dll"></label>
            <label>Hash <input id="sample_hash" placeholder="MD5/SHA1/SHA256"></label>
            <label>Note / 标记 <input id="sample_note" placeholder="别名、来源、用途或分组"></label>
            <button onclick="addSample()">添加样本</button>
            <button class="secondary" onclick="checkSamples()">立即检查全部</button>
          </div>
          <div id="samples"></div>
        </section>
      </div>

      <div class="page" id="page-results">
        <section>
          <h2>检测结果</h2>
          <div id="results"></div>
        </section>
      </div>

      <div class="page" id="page-config">
        <section>
          <h2>全局配置</h2>
          <div class="grid">
            <label>VT API Key <input id="vt_api_key" type="password" autocomplete="off"></label>
            <label>检查间隔（小时） <input id="check_interval_hours" type="number" min="1" max="168" step="1"></label>
            <label>Web Host <input id="web_host"></label>
            <label>Web Port <input id="web_port" type="number" min="1" max="65535"></label>
          </div>
          <div class="actions"><button onclick="saveConfig()">保存配置</button></div>
        </section>
      </div>

      <div class="page" id="page-feishu">
        <section>
          <h2>飞书机器人</h2>
          <div class="grid">
            <label class="check"><input id="feishu_enabled" type="checkbox">开启飞书机器人通知</label>
            <label>App ID <input id="feishu_app_id" autocomplete="off"></label>
            <label>App Secret <input id="feishu_app_secret" type="password" autocomplete="off"></label>
          </div>
          <div class="hint">修改 App ID 或 App Secret 后建议重启程序，当前 WebSocket 客户端才能使用新密钥重新连接。</div>
          <div class="actions">
            <button onclick="saveConfig()">保存飞书配置</button>
            <button class="secondary" onclick="testFeishu()">发送测试飞书消息</button>
          </div>
          <h3>飞书通知目标</h3>
          <div id="notifyTargets"></div>
        </section>
      </div>

      <div class="page" id="page-email">
        <section>
          <h2>邮箱通知</h2>
          <div class="grid">
            <label class="check"><input id="email_enabled" type="checkbox">开启邮箱通知</label>
            <label>SMTP Host <input id="smtp_host" placeholder="smtp.qq.com"></label>
            <label>SMTP Port <input id="smtp_port" type="number" min="1" max="65535"></label>
            <label>发件人 <input id="from_addr" placeholder="your@example.com"></label>
            <label>用户名 <input id="email_username" autocomplete="off"></label>
            <label>密码/授权码 <input id="email_password" type="password" autocomplete="new-password"></label>
            <label>邮件标题前缀 <input id="subject_prefix"></label>
            <label class="check"><input id="use_ssl" type="checkbox">使用 SSL</label>
            <label class="check"><input id="use_starttls" type="checkbox">使用 STARTTLS</label>
            <label class="check"><input id="verify_ssl" type="checkbox">验证服务器证书</label>
          </div>
          <div class="actions">
            <button onclick="saveConfig()">保存邮箱配置</button>
            <button class="secondary" onclick="testEmail()">发送测试邮件</button>
          </div>
          <h3>邮箱通知厂商过滤</h3>
          <div class="hint">不选择厂商时，任意厂商检出都会发送邮件；选择后，只有选中的厂商检出才发送邮件。</div>
          <div class="vendor-picker" id="vendorOptions"></div>
          <h3>收件邮箱</h3>
          <div class="toolbar">
            <label>邮箱地址 <input id="new_email" placeholder="soc@example.com"></label>
            <label>名称 <input id="new_email_name" placeholder="SOC"></label>
            <button onclick="addEmail()">添加邮箱</button>
          </div>
          <div id="emails"></div>
        </section>
      </div>
    </main>
  </div>
  <div id="toast"></div>

<script>
let state = null;

function $(id) { return document.getElementById(id); }
function applySidebarState() {
  document.body.classList.toggle("sidebar-hidden", localStorage.getItem("vt_sidebar_hidden") === "1");
}
function toggleSidebar() {
  const hidden = !document.body.classList.contains("sidebar-hidden");
  document.body.classList.toggle("sidebar-hidden", hidden);
  localStorage.setItem("vt_sidebar_hidden", hidden ? "1" : "0");
}
function showPage(page) {
  document.querySelectorAll(".page").forEach(el => {
    el.classList.toggle("active", el.id === `page-${page}`);
  });
  document.querySelectorAll(".nav-item").forEach(el => {
    el.classList.toggle("active", el.dataset.page === page);
  });
}
function toast(msg) {
  const box = $("toast");
  box.textContent = msg;
  box.style.display = "block";
  setTimeout(() => box.style.display = "none", msg.length > 80 ? 8000 : 3200);
}
function headers() { return {"Content-Type":"application/json"}; }
async function api(path, opts={}) {
  const res = await fetch(path, {...opts, headers: {...headers(), ...(opts.headers || {})}});
  if (res.status === 401 || res.status === 403 || res.status === 404) {
    throw new Error("未登录或登录已失效，请从启动日志里的随机登录地址进入");
  }
  const data = await res.json();
  if (!res.ok || data.ok === false) throw new Error(data.error || "请求失败");
  return data;
}
async function runAction(action, successMessage) {
  try {
    const result = await action();
    if (successMessage) toast(successMessage);
    return result;
  } catch (e) {
    toast(e.message || "操作失败");
    return null;
  }
}
function setConfigForm(cfg) {
  $("vt_api_key").value = cfg.vt_api_key || "";
  $("check_interval_hours").value = cfg.scheduler?.check_interval_hours || 6;
  $("web_host").value = cfg.web.host || "0.0.0.0";
  $("web_port").value = cfg.web.port || 8080;
  $("feishu_enabled").checked = !!cfg.feishu.enabled;
  $("feishu_app_id").value = cfg.feishu.app_id || "";
  $("feishu_app_secret").value = cfg.feishu.app_secret || "";
  $("email_enabled").checked = !!cfg.email.enabled;
  $("smtp_host").value = cfg.email.smtp_host || "";
  $("smtp_port").value = cfg.email.smtp_port || 465;
  $("from_addr").value = cfg.email.from_addr || "";
  $("email_username").value = cfg.email.username || "";
  $("email_password").value = cfg.email.password || "";
  $("subject_prefix").value = cfg.email.subject_prefix || "[VT告警]";
  $("use_ssl").checked = !!cfg.email.use_ssl;
  $("use_starttls").checked = !!cfg.email.use_starttls;
  $("verify_ssl").checked = cfg.email.verify_ssl !== false;
  renderVendorOptions(state?.vendors || [], cfg.email.notify_engines || []);
}
function configPayload() {
  return {
    vt_api_key: $("vt_api_key").value.trim(),
    web: {
      enabled: true,
      host: $("web_host").value.trim() || "0.0.0.0",
      port: Number($("web_port").value || 8080)
    },
    scheduler: {
      check_interval_hours: Number($("check_interval_hours").value || 6)
    },
    feishu: {
      enabled: $("feishu_enabled").checked,
      app_id: $("feishu_app_id").value.trim(),
      app_secret: $("feishu_app_secret").value
    },
    email: {
      enabled: $("email_enabled").checked,
      smtp_host: $("smtp_host").value.trim(),
      smtp_port: Number($("smtp_port").value || 465),
      use_ssl: $("use_ssl").checked,
      use_starttls: $("use_starttls").checked,
      verify_ssl: $("verify_ssl").checked,
      notify_engines: Array.from(document.querySelectorAll("input[name='notify_engine']:checked")).map(el => el.value),
      username: $("email_username").value.trim(),
      password: $("email_password").value,
      from_addr: $("from_addr").value.trim(),
      subject_prefix: $("subject_prefix").value.trim() || "[VT告警]"
    }
  };
}
async function saveConfig() {
  await api("/api/config", {method:"POST", body:JSON.stringify(configPayload())});
  toast("配置已保存");
  await loadState();
}
function statusLabel(status) {
  const map = {pending:"待检查", clean:"未检出", detected:"有检出", not_found:"VT未收录", error:"查询失败"};
  return map[status || "pending"] || status;
}
function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, ch => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;"
  }[ch]));
}
function renderVendorOptions(vendors, selected) {
  const box = $("vendorOptions");
  if (!box) return;
  const selectedSet = new Set(selected || []);
  if (!vendors.length) {
    box.innerHTML = "<span class='muted'>暂无厂商映射</span>";
    return;
  }
  box.innerHTML = vendors.map(v => `<label title="${esc(v.display)}">
    <input type="checkbox" name="notify_engine" value="${esc(v.name)}" ${selectedSet.has(v.name) ? "checked" : ""}>
    <span>${esc(v.display)}</span>
  </label>`).join("");
}
function renderSamples(samples) {
  if (!samples.length) { $("samples").innerHTML = "<p class='muted'>暂无样本</p>"; return; }
  const rows = samples.map(s => `<tr>
    <td>${esc(s.name || "")}</td>
    <td>${esc(s.hash || "")}</td>
    <td><input class="note-input" id="note_${s.hash}" value="${esc(s.note || "")}" placeholder="别名/标记"></td>
    <td><span class="status ${s.last_status || "pending"}">${statusLabel(s.last_status)}</span></td>
    <td>${s.last_detection ?? 0}</td>
    <td>${s.handled ? "已处理" : "监控中"}</td>
    <td>${s.last_check || "-"}</td>
    <td class="actions">
      <button class="secondary" onclick="checkSamples('${s.hash}')">检查</button>
      <button class="secondary" onclick="saveSampleNote('${s.hash}')">保存Note</button>
      <button class="secondary" onclick="markSample('${s.hash}', ${!s.handled})">${s.handled ? "取消处理" : "标记处理"}</button>
      <button class="danger" onclick="deleteSample('${s.hash}')">删除</button>
    </td>
  </tr>`).join("");
  $("samples").innerHTML = `<table><thead><tr><th>名称</th><th>Hash</th><th>Note/标记</th><th>状态</th><th>检出数</th><th>处理</th><th>最近检查</th><th>操作</th></tr></thead><tbody>${rows}</tbody></table>`;
}
function renderResults(results) {
  if (!results.length) { $("results").innerHTML = "<p class='muted'>暂无检测结果，执行一次检查后会生成 result.json。</p>"; return; }
  const rows = results.map(r => {
    const details = (r.detections || []);
    const detections = details.length
      ? `<ul>${details.map(d => `<li><b>${esc(d.engine_display || d.engine || "")}</b>: ${esc(d.result || "")} <span class="muted">${esc(d.category || "")}</span></li>`).join("")}</ul>`
      : "<span class='muted'>无检出详情</span>";
    const rate = `${r.malicious ?? 0}/${r.total ?? 0}`;
    return `<tr>
      <td>${esc(r.name || "")}</td>
      <td>${esc(r.hash || "")}</td>
      <td>${esc(r.note || "")}</td>
      <td><span class="status ${r.status || "pending"}">${statusLabel(r.status)}</span></td>
      <td>${rate}</td>
      <td>${esc(r.checked_at || "-")}</td>
      <td>${r.error ? esc(r.error) : detections}</td>
    </tr>`;
  }).join("");
  $("results").innerHTML = `<table><thead><tr><th>名称</th><th>Hash</th><th>Note/标记</th><th>状态</th><th>检测率</th><th>检测时间</th><th>检测详情</th></tr></thead><tbody>${rows}</tbody></table>`;
}
function renderEmails(emails) {
  if (!emails.length) { $("emails").innerHTML = "<p class='muted'>暂无收件邮箱</p>"; return; }
  const rows = emails.map(e => `<tr>
    <td>${e.address}</td><td>${e.name || "-"}</td><td>${e.enabled ? "启用" : "停用"}</td>
    <td class="actions">
      <button class="secondary" onclick="toggleEmail('${e.address}', ${!e.enabled})">${e.enabled ? "停用" : "启用"}</button>
      <button class="danger" onclick="deleteEmail('${e.address}')">删除</button>
    </td>
  </tr>`).join("");
  $("emails").innerHTML = `<table><thead><tr><th>邮箱</th><th>名称</th><th>状态</th><th>操作</th></tr></thead><tbody>${rows}</tbody></table>`;
}
function renderNotifyTargets(targets) {
  if (!targets.length) { $("notifyTargets").innerHTML = "<p class='muted'>暂无飞书通知目标，用户私聊或群里订阅后会自动加入。</p>"; return; }
  const rows = targets.map(t => `<tr>
    <td>${t.type === "chat_id" ? "群组" : "私聊"}</td><td>${t.id}</td>
    <td><button class="danger" onclick="deleteNotify('${t.type}', '${t.id}')">删除</button></td>
  </tr>`).join("");
  $("notifyTargets").innerHTML = `<table><thead><tr><th>类型</th><th>ID</th><th>操作</th></tr></thead><tbody>${rows}</tbody></table>`;
}
function renderMetrics() {
  const samples = state.samples || [];
  const emails = state.emails || [];
  const channels = (state.config.feishu.enabled ? 1 : 0) + (state.config.email.enabled ? 1 : 0);
  $("mSamples").textContent = samples.length;
  $("mDetected").textContent = samples.filter(s => s.last_status === "detected").length;
  $("mFeishuTargets").textContent = (state.notify_targets || []).length;
  $("mEmails").textContent = emails.filter(e => e.enabled).length + "/" + emails.length;
  $("mChannels").textContent = channels;
  $("runtime").textContent = `时间 ${state.runtime.time} | 配置 ${state.runtime.config_file}`;
}
async function loadState() {
  try {
    const data = await api("/api/state");
    state = data.state;
    setConfigForm(state.config);
    renderMetrics();
    renderSamples(state.samples || []);
    renderResults(state.results || []);
    renderEmails(state.emails || []);
    renderNotifyTargets(state.notify_targets || []);
  } catch (e) {
    toast(e.message);
  }
}
async function addSample() {
  await api("/api/samples/add", {method:"POST", body:JSON.stringify({
    name:$("sample_name").value.trim(),
    hash:$("sample_hash").value.trim(),
    note:$("sample_note").value.trim()
  })});
  $("sample_name").value = ""; $("sample_hash").value = ""; $("sample_note").value = "";
  toast("样本已添加"); await loadState();
}
async function deleteSample(hash) {
  if (!confirm("确认删除这个样本？")) return;
  await api("/api/samples/delete", {method:"POST", body:JSON.stringify({hash})});
  toast("样本已删除"); await loadState();
}
async function markSample(hash, handled) {
  await api("/api/samples/mark", {method:"POST", body:JSON.stringify({hash, handled})});
  await loadState();
}
async function saveSampleNote(hash) {
  const input = $(`note_${hash}`);
  await api("/api/samples/note", {method:"POST", body:JSON.stringify({hash, note: input ? input.value.trim() : ""})});
  toast("Note已保存");
  await loadState();
}
async function checkSamples(hash="") {
  const btns = document.querySelectorAll("button");
  btns.forEach(b => b.disabled = true);
  try {
    const data = await api("/api/check", {method:"POST", body:JSON.stringify({hash})});
    let message = `检查完成，共 ${data.results.length} 个样本`;
    if (data.email_summary && data.email_summary.detected > 0) {
      message += `；检出 ${data.email_summary.detected} 个，邮件成功 ${data.email_summary.sent} 个，失败 ${data.email_summary.failed} 个，过滤跳过 ${data.email_summary.skipped || 0} 个`;
      if (data.email_summary.errors && data.email_summary.errors.length) {
        message += `：${data.email_summary.errors[0]}`;
      }
    }
    toast(message);
    await loadState();
  } finally {
    btns.forEach(b => b.disabled = false);
  }
}
async function addEmail() {
  await api("/api/emails/add", {method:"POST", body:JSON.stringify({address:$("new_email").value.trim(), name:$("new_email_name").value.trim()})});
  $("new_email").value = ""; $("new_email_name").value = "";
  toast("邮箱已添加"); await loadState();
}
async function deleteEmail(address) {
  await api("/api/emails/delete", {method:"POST", body:JSON.stringify({address})});
  toast("邮箱已删除"); await loadState();
}
async function toggleEmail(address, enabled) {
  await api("/api/emails/toggle", {method:"POST", body:JSON.stringify({address, enabled})});
  await loadState();
}
async function deleteNotify(type, id) {
  await api("/api/notify/delete", {method:"POST", body:JSON.stringify({type, id})});
  toast("飞书目标已删除"); await loadState();
}
async function testEmail() {
  await runAction(async () => {
    await saveConfig();
    await api("/api/email/test", {method:"POST", body:"{}"});
  }, "测试邮件已发送");
}
async function testFeishu() {
  await runAction(async () => {
    await saveConfig();
    await api("/api/feishu/test", {method:"POST", body:"{}"});
  }, "测试飞书消息已发送");
}
applySidebarState();
loadState();
</script>
</body>
</html>
"""


class WebHandler(BaseHTTPRequestHandler):
    """内置Web管理API"""

    def log_message(self, fmt, *args):
        print(f"[WEB] {self.address_string()} - {fmt % args}")

    def _login(self):
        self.send_response(302)
        self.send_header(
            "Set-Cookie",
            f"{WEB_SESSION_COOKIE}={WEB_SESSION_TOKEN}; Path=/; HttpOnly; SameSite=Lax"
        )
        self.send_header("Location", "/")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _authed(self):
        cookie_header = self.headers.get("Cookie", "")
        if not cookie_header:
            return False
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header)
        except Exception:
            return False
        morsel = cookie.get(WEB_SESSION_COOKIE)
        return bool(morsel and secrets.compare_digest(morsel.value, WEB_SESSION_TOKEN))

    def _deny(self):
        self._send(404, b"", "text/plain; charset=utf-8")

    def _send(self, status, body, content_type="application/json; charset=utf-8"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status=200, **payload):
        self._send(status, json.dumps(payload, ensure_ascii=False), "application/json; charset=utf-8")

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw or "{}")

    def do_GET(self):
        path = urlparse(self.path).path
        if path == WEB_LOGIN_PATH:
            self._login()
            return
        if not self._authed():
            self._deny()
            return
        if path == "/favicon.ico":
            self._send(204, b"", "image/x-icon")
            return
        if path == "/health":
            self._json(200, ok=True, time=get_tz_now())
            return
        if path in {"/", "/index.html"}:
            self._send(200, WEB_HTML, "text/html; charset=utf-8")
            return
        if path == "/api/state":
            if not self._authed():
                self._json(401, ok=False, error="需要管理Token")
                return
            self._json(200, ok=True, state=build_web_state())
            return
        self._json(404, ok=False, error="Not found")

    def do_POST(self):
        path = urlparse(self.path).path
        if not self._authed():
            self._deny()
            return
        if not path.startswith("/api/"):
            self._json(404, ok=False, error="Not found")
            return

        try:
            payload = self._read_json()
            if path == "/api/config":
                update_config_from_payload(coerce_config_payload(payload))
                self._json(200, ok=True, state=build_web_state())
            elif path == "/api/samples/add":
                name = str(payload.get("name", "")).strip()
                file_hash = str(payload.get("hash", "")).strip()
                note = str(payload.get("note", "")).strip()
                if not name or not file_hash:
                    raise ValueError("样本名称和Hash不能为空")
                ok = sample_mgr.add(name, file_hash, note)
                if not ok:
                    raise ValueError("样本已存在")
                self._json(200, ok=True, state=build_web_state())
            elif path == "/api/samples/delete":
                ok = sample_mgr.remove(str(payload.get("hash", "")).strip())
                self._json(200, ok=ok, state=build_web_state())
            elif path == "/api/samples/mark":
                ok = sample_mgr.set_handled(str(payload.get("hash", "")).strip(), bool(payload.get("handled")))
                self._json(200, ok=ok, state=build_web_state())
            elif path == "/api/samples/note":
                ok = sample_mgr.set_note(str(payload.get("hash", "")).strip(), str(payload.get("note", "")))
                self._json(200, ok=ok, state=build_web_state())
            elif path == "/api/check":
                file_hash = str(payload.get("hash", "")).strip().lower()
                samples = sample_mgr.get_all()
                if file_hash:
                    samples = [s for s in samples if s.get("hash", "").lower() == file_hash]
                    if not samples:
                        raise ValueError("样本不存在")
                results = run_sample_check(samples=samples, delay=0)
                email_summary = send_manual_check_emails(results)
                self._json(200, ok=True, results=results, email_summary=email_summary, state=build_web_state())
            elif path == "/api/emails/add":
                ok, msg = email_mgr.add(str(payload.get("address", "")), str(payload.get("name", "")), True)
                if not ok:
                    raise ValueError(msg)
                self._json(200, ok=True, state=build_web_state())
            elif path == "/api/emails/delete":
                ok = email_mgr.remove(str(payload.get("address", "")))
                self._json(200, ok=ok, state=build_web_state())
            elif path == "/api/emails/toggle":
                ok = email_mgr.set_enabled(str(payload.get("address", "")), bool(payload.get("enabled")))
                self._json(200, ok=ok, state=build_web_state())
            elif path == "/api/notify/delete":
                ok = remove_notify_target(str(payload.get("type", "")), str(payload.get("id", "")))
                self._json(200, ok=ok, state=build_web_state())
            elif path == "/api/email/test":
                send_test_email()
                self._json(200, ok=True)
            elif path == "/api/feishu/test":
                targets = get_notify_targets()
                if not targets:
                    raise ValueError("没有飞书通知目标")
                if client is None:
                    raise ValueError("飞书客户端未初始化，请检查开关和App ID/App Secret后重启程序")
                for target in targets:
                    send_text(target["type"], target["id"], f"✅ VT监控飞书测试消息 {get_tz_now()}")
                self._json(200, ok=True)
            else:
                self._json(404, ok=False, error="Not found")
        except Exception as e:
            print(f"[WEB] API error: {e}")
            self._json(400, ok=False, error=str(e))


def start_web_server():
    """启动Web管理界面"""
    if not is_section_enabled("web", True):
        print("[*] Web server disabled")
        return
    web_cfg = get_effective_config()["web"]
    host = str(web_cfg.get("host") or "0.0.0.0")
    port = int(CLI_ARGS.port or web_cfg.get("port") or 8080)
    server = ThreadingHTTPServer((host, port), WebHandler)
    display_host = "127.0.0.1" if host in {"0.0.0.0", "::"} else host
    print(f"[*] Web UI listening: {host}:{port}")
    print(f"[*] Web login URL: http://{display_host}:{port}{WEB_LOGIN_PATH}")
    if host == "0.0.0.0":
        print(f"[*] Remote login URL: http://<server-ip>:{port}{WEB_LOGIN_PATH}")
    server.serve_forever()


# ==================== 初始化 ====================

# 加载配置
load_config()

event_handler = None
if HAS_LARK:
    event_handler = (
        lark.EventDispatcherHandler.builder("", "")
        .register_p2_im_chat_access_event_bot_p2p_chat_entered_v1(do_p2_im_chat_access_event_bot_p2p_chat_entered_v1)
        .register_p2_im_chat_member_bot_added_v1(do_p2_im_chat_member_bot_added_v1)
        .register_p2_application_bot_menu_v6(do_p2_application_bot_menu_v6)
        .register_p2_im_message_receive_v1(do_p2_im_message_receive_v1)
        .register_p2_card_action_trigger(do_p2_card_action_trigger)
        .build()
    )


def get_feishu_credentials():
    """获取飞书凭据，兼容旧版配置和环境变量。"""
    cfg = get_effective_config()["feishu"]
    default_app_id = lark.APP_ID if HAS_LARK else ""
    default_app_secret = lark.APP_SECRET if HAS_LARK else ""
    app_id = cfg.get("app_id") or os.getenv("APP_ID") or default_app_id
    app_secret = cfg.get("app_secret") or os.getenv("APP_SECRET") or default_app_secret
    return app_id, app_secret


def init_feishu_client():
    """初始化飞书客户端"""
    global client, wsClient
    if not HAS_LARK:
        print("[*] lark_oapi not installed, Feishu disabled. Web and email still available")
        return False
    if not is_section_enabled("feishu", True):
        print("[*] Feishu disabled")
        return False
    app_id, app_secret = get_feishu_credentials()
    if not app_id or not app_secret:
        print("[*] Feishu App ID/Secret missing, Web and email still available")
        return False
    client = lark.Client.builder().app_id(app_id).app_secret(app_secret).build()
    wsClient = lark.ws.Client(app_id, app_secret, event_handler=event_handler, log_level=lark.LogLevel.DEBUG)
    return True


def main():
    print("=" * 40)
    print("  VT Sample Monitor Bot")
    print("=" * 40)
    print(f"[*] Config: {CONFIG_FILE}")
    print(f"[*] Samples: {SAMPLES_FILE}")
    print(f"[*] Results: {RESULT_FILE}")
    print(f"[*] Emails: {EMAILS_FILE}")
    print(f"[*] Notify targets: {len(get_notify_targets())}")
    print(f"[*] Message max age: {MESSAGE_MAX_AGE_SECONDS}s")
    for t in get_notify_targets():
        t_type = "Group" if t["type"] == "chat_id" else "User"
        print(f"    - {t_type}: {t['id'][:20]}...")
    
    threading.Thread(target=start_scheduler, daemon=True).start()
    threading.Thread(target=start_web_server, daemon=True).start()
    
    if init_feishu_client():
        print("[*] Starting Feishu WebSocket...")
        wsClient.start()
    else:
        print("[*] Running without Feishu WebSocket. Press Ctrl+C to stop.")
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            print("[*] Stopped")


if __name__ == "__main__":
    main()
