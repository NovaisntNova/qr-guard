# -*- coding: utf-8 -*-
"""
码检通 · 二维码扫码前置风险预检工具 (QR Guard)
================================================
挑战杯科技发明制作 B 类参赛原型

定位：在用户“扫码跳转之前”，先解析二维码内嵌内容，用本地规则做静态风险预检，
给出风险等级、评分与处置建议，避免直接打开钓鱼链接、恶意下载或敏感协议跳转。

特点：
- 核心分析仅依赖 Python 标准库，开箱即可运行；
- 支持粘贴二维码解码文本 / URL，也可选择二维码图片本地解码（需 opencv-python，可选）；
- 规则覆盖：协议类型、明文 HTTP、IP 直连、短链接、仿冒品牌域名、可疑后缀、
  URL 内嵌凭据、非标准端口、敏感路径关键词、域名随机性等；
- 提供图形界面 (tkinter)、命令行 (CLI) 与自检 (selftest) 三种用法。

免责声明：本工具为原型，本地规则仅作辅助提示，不构成对链接安全性的最终判定；
正式环境可接入威胁情报 / Safe Browsing 等在线信誉库做二次核验。
"""

from __future__ import annotations

import argparse
import json
import re
import socket
import sys
import datetime
from urllib.parse import urlparse, urlunparse

# ----------------------------------------------------------------------------
# 规则库（原型阶段为本地静态规则，后续可替换为可更新的威胁情报数据）
# ----------------------------------------------------------------------------

# 常见短链接服务域名：真实目的地被隐藏，需展开后再判断
SHORT_LINK_DOMAINS = {
    "t.cn", "url.cn", "dwz.cn", "bit.ly", "tinyurl.com", "t.ly", "cutt.ly",
    "goo.gl", "is.gd", "v.gd", "so.gd", "ow.ly", "rb.gy", "kko.om",
}

# 易被仿冒的品牌 / 机构关键词（出现在域名中时需重点核对官方域名）
BRAND_KEYWORDS = [
    "alipay", "weixin", "wechat", "taobao", "tmall", "icbc", "cmb", "ccb",
    "bank", "wallet", "10086", "10010", "gov", "police", "tax",
    "login", "signin", "account", "secure", "verify", "idcard",
]

# 被滥用于钓鱼 / 恶意站点较多的通用后缀（仅作加分项，不作唯一判决依据）
SUSPICIOUS_TLDS = {
    ".top", ".xyz", ".club", ".work", ".info", ".biz", ".pw", ".ru",
    ".tk", ".ml", ".ga", ".cf", ".gq", ".zip", ".review", ".stream",
}

# 路径 / 查询串中出现敏感操作时提示结合场景判断
SENSITIVE_KEYWORDS = [
    "login", "signin", "verify", "password", "passwd", "pay", "transfer",
    "recharge", "wallet", "bank", "card", "idcard", "kyc", "auth", "otp",
]

# 不应在普通扫码场景中出现的危险协议 / 载荷
DANGEROUS_SCHEMES = {"javascript", "data", "file", "vbscript"}
CAUTION_SCHEMES = {"tel", "sms", "smsto", "mailto", "wifi", "geo", "market", "intent"}

HIGH, MEDIUM, LOW, INFO = "高风险", "中风险", "低风险", "提示"
LEVEL_SCORE = {HIGH: 40, MEDIUM: 20, LOW: 8, INFO: 0}


def _registrable_domain(host: str) -> str:
    """取域名最后两段作为粗粒度注册域（原型够用，不处理 .com.cn 等二级后缀表）。"""
    host = host.lower().rstrip(".")
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _is_ip_literal(host: str) -> bool:
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return False


def _entropyish(label: str) -> float:
    """粗略衡量域名标签的随机程度：辅音占比 + 长度。"""
    if not label:
        return 0.0
    letters = re.findall(r"[a-z]", label)
    if not letters:
        return 0.0
    vowels = sum(ch in "aeiou" for ch in letters)
    consonant_ratio = 1 - vowels / len(letters)
    return consonant_ratio * min(len(label), 15) / 15


def analyze(payload: str) -> dict:
    """对二维码内嵌内容做静态预检，返回结构化结果字典。"""
    payload = (payload or "").strip()
    findings: list[dict] = []

    def add(level: str, rule: str, message: str, suggestion: str) -> None:
        findings.append({"level": level, "rule": rule, "message": message, "suggestion": suggestion})

    if not payload:
        return {
            "payload": payload, "scheme": "", "host": "", "score": 0,
            "level": "待检测", "findings": [{"level": INFO, "rule": "empty",
                "message": "未输入任何内容。", "suggestion": "粘贴二维码解码后的文本或链接后再检测。"}],
        }

    scheme = ""
    host = ""
    netloc = ""
    path = ""
    query = ""

    # 无协议前缀时补一个 http 便于解析；同时标记为“裸文本/裸域名”
    if "://" in payload:
        scheme = payload.split(":", 1)[0].lower()
        parsed = urlparse(payload)
        netloc = parsed.netloc
        host = parsed.hostname or ""
        path = parsed.path or ""
        query = parsed.query or ""
    elif re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", payload):
        scheme = payload.split(":", 1)[0].lower()
        # 危险 / 唤起类协议由下方专项规则判决，这里只兜底未识别的不透明协议
        if scheme not in DANGEROUS_SCHEMES and scheme not in CAUTION_SCHEMES:
            add(LOW, "scheme-opaque",
                f"内容使用非网页协议 “{scheme}:”，可能直接唤起系统功能或应用。",
                "确认该功能与当前扫码场景一致后再操作，不在陌生来源中填写账号、验证码或付款信息。")
    else:
        parsed = urlparse("http://" + payload)
        host = parsed.hostname or ""
        path = parsed.path or ""
        query = parsed.query or ""
        add(INFO, "plain-text", "内容为纯文本（未包含协议头），可能是网址、联系方式或文案。",
            "核对来源是否可信；若准备打开，请先补全为完整网址再判断。")

    lower_host = host.lower()

    # 1. 危险协议
    if scheme in DANGEROUS_SCHEMES:
        add(HIGH, "danger-scheme",
            f"检测到危险载荷协议 “{scheme}:”，可能在打开后执行脚本或读取本地文件。",
            "不要直接打开；如非本人预期内容，应放弃扫码并向发布方核实。")

    # 2. 邮件 / 电话 / WiFi / 短信等唤起类协议
    if scheme in CAUTION_SCHEMES:
        add(MEDIUM, "caution-scheme",
            f"内容会唤起系统 “{scheme}” 功能（拨号、短信、邮件、连 WiFi 等）。",
            "确认功能合理；连接陌生 WiFi、回复验证码短信时尤其谨慎。")

    # 3. 网页链接专项检查
    if scheme in ("http", "https", "") and host:
        # 明文 HTTP
        if scheme == "http":
            add(MEDIUM, "plain-http", "目标为明文 HTTP 链接，传输过程未加密，易被篡改或窃听。",
                "优先选择官方 HTTPS 站点；涉及登录、付款的页面应警惕。")

        # IP 直连
        if _is_ip_literal(lower_host):
            add(MEDIUM, "ip-host", "目标直接使用 IP 地址访问，无法通过域名信誉判断来源。",
                "核对该 IP 是否为已知官方服务；陌生 IP 的登录、付款页面不要填写信息。")

        # 短链接
        reg = _registrable_domain(lower_host)
        if reg in SHORT_LINK_DOMAINS:
            add(LOW, "short-link", "使用了短链接服务，真实落地地址被隐藏，跳转过程不可见。",
                "先在可信环境中展开短链接、查看最终域名后再决定是否访问；若同时伴随其他可疑特征，风险会升级。")

        # 可疑后缀
        tld = "." + lower_host.rsplit(".", 1)[-1] if "." in lower_host else ""
        if tld in SUSPICIOUS_TLDS:
            add(MEDIUM, "suspicious-tld", f"域名使用了常见于恶意站点的后缀 “{tld}”。",
                "结合发布方身份与页面内容综合判断，不要仅凭页面外观信任。")

        # 仿冒品牌关键词（按域名分隔符切分后整词匹配，避免 unionpay 类误报）
        host_tokens = set(re.split(r"[-.]", lower_host))
        hit_brands = [kw for kw in BRAND_KEYWORDS if kw in host_tokens]
        if hit_brands and reg not in {
            "alipay.com", "weixin.qq.com", "qq.com", "taobao.com", "tmall.com",
            "icbc.com.cn", "cmbchina.com", "ccb.com", "10086.cn", "10010.com",
        }:
            add(MEDIUM, "brand-impersonation",
                f"域名中包含品牌 / 敏感词 {hit_brands[:3]}，需警惕仿冒官方站点。",
                "核对浏览器地址栏的注册域名是否与官方完全一致，认准官方 App 内打开。")

        # URL 内嵌凭据
        if "@" in netloc:
            add(HIGH, "url-credential", "链接中内嵌了用户名/口令信息，属于典型伪装手法。",
                "不要访问该链接；正规服务不会在网址中携带账号密码。")

        # 非标准端口
        port = parsed.port
        if port and port not in (80, 443):
            add(LOW, "nonstandard-port", f"链接指向非标准端口 {port}。",
                "确认该端口服务属于预期目标，陌生端口服务谨慎访问。")

        # 敏感路径 / 查询关键词
        haystack = (path + "?" + query).lower()
        hit_words = [w for w in SENSITIVE_KEYWORDS if w in haystack]
        if hit_words:
            add(LOW, "sensitive-path",
                f"路径中包含 {hit_words[:3]} 等敏感操作关键词（登录、验证、付款等）。",
                "确认页面确实来自可信官方渠道，提交个人信息与验证码前再次核对域名。")

        # 域名随机性 / 长度异常
        labels = lower_host.split(".")
        longest = max(labels, key=len) if labels else ""
        if len(longest) >= 12 and _entropyish(longest) > 0.45:
            add(LOW, "random-domain", "域名主体较长且字符构成接近随机串，常见于批量注册的恶意域名。",
                "结合发布场景判断；无明确品牌含义的长域名应提高警惕。")

        # 连字符过多
        if lower_host.count("-") >= 3:
            add(LOW, "hyphen-heavy", "域名中连字符数量偏多，常被用于拼接仿冒域名。",
                "仔细对比官方域名拼写，注意字母被替换或追加的情况。")

    # 汇总评分；只要出现高风险项即直接判高风险
    score = min(100, sum(LEVEL_SCORE[f["level"]] for f in findings))
    if any(f["level"] == HIGH for f in findings) or score >= 60:
        level = HIGH
    elif score >= 20:
        level = MEDIUM
    elif score >= 8:
        level = LOW
    else:
        level = "安全"

    return {
        "payload": payload,
        "scheme": scheme or "—",
        "host": host or "—",
        "score": score,
        "level": level,
        "findings": findings,
        "checked_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def format_report(result: dict) -> str:
    """把分析结果渲染为纯文本报告。"""
    lines = []
    lines.append("=" * 46)
    lines.append(f"检测时间：{result['checked_at']}")
    lines.append(f"内嵌内容：{result['payload']}")
    lines.append(f"协议类型：{result['scheme']}    主机：{result['host']}")
    lines.append(f"风险评分：{result['score']}/100    风险等级：{result['level']}")
    lines.append("-" * 46)
    if not result["findings"]:
        lines.append("未发现明显风险特征。")
    for i, f in enumerate(result["findings"], 1):
        lines.append(f"[{i}] {f['level']}｜{f['rule']}")
        lines.append(f"    现象：{f['message']}")
        lines.append(f"    建议：{f['suggestion']}")
    lines.append("-" * 46)
    lines.append("提示：本报告基于本地静态规则生成，仅供风险预检参考；")
    lines.append("涉及付款、登录、提交证件信息前，请通过官方 App 或电话二次核实。")
    return "\n".join(lines)


# ----------------------------------------------------------------------------
# 可选：图片解码（依赖 opencv-python；未安装时仅使用粘贴输入）
# ----------------------------------------------------------------------------

def decode_image(path: str) -> str:
    try:
        import cv2  # type: ignore
    except ImportError:
        return ""
    img = cv2.imread(path)
    if img is None:
        return ""
    detector = cv2.QRCodeDetector()
    text, _, _ = detector.detectAndDecode(img)
    return text or ""


# ----------------------------------------------------------------------------
# 图形界面
# ----------------------------------------------------------------------------

def launch_gui() -> None:
    import tkinter as tk
    from tkinter import filedialog, messagebox

    root = tk.Tk()
    root.title("码检通 · 二维码扫码前置风险预检工具")
    root.geometry("860x640")

    tk.Label(root, text="① 粘贴二维码解码后的文本 / 链接，或选择二维码图片自动解码：",
             anchor="w").pack(fill="x", padx=12, pady=(12, 4))

    input_box = tk.Text(root, height=5, wrap="word")
    input_box.pack(fill="x", padx=12)

    btn_bar = tk.Frame(root)
    btn_bar.pack(fill="x", padx=12, pady=6)

    output = tk.Text(root, wrap="word", state="disabled")
    output.pack(fill="both", expand=True, padx=12, pady=(0, 12))

    def run_check() -> None:
        payload = input_box.get("1.0", "end").strip()
        result = analyze(payload)
        output.configure(state="normal")
        output.delete("1.0", "end")
        output.insert("1.0", format_report(result))
        output.configure(state="disabled")
        level_colors = {HIGH: "#c62828", MEDIUM: "#ef6c00", LOW: "#f9a825",
                        "安全": "#2e7d32", "提示": "#555555", "待检测": "#555555"}
        output.tag_config("level", foreground=level_colors.get(result["level"], "#000"))

    def open_image() -> None:
        path = filedialog.askopenfilename(
            filetypes=[("图片", "*.png *.jpg *.jpeg *.bmp"), ("全部文件", "*.*")])
        if not path:
            return
        text = decode_image(path)
        if not text:
            messagebox.showinfo("提示", "未能从图片中解码出二维码（或未安装 opencv-python），可直接粘贴内容。")
            return
        input_box.delete("1.0", "end")
        input_box.insert("1.0", text)

    def export_report() -> None:
        payload = input_box.get("1.0", "end").strip()
        result = analyze(payload)
        path = filedialog.asksaveasfilename(
            defaultextension=".txt", filetypes=[("文本报告", "*.txt"), ("JSON", "*.json")])
        if not path:
            return
        if path.lower().endswith(".json"):
            with open(path, "w", encoding="utf-8") as fp:
                json.dump(result, fp, ensure_ascii=False, indent=2)
        else:
            with open(path, "w", encoding="utf-8") as fp:
                fp.write(format_report(result))
        messagebox.showinfo("完成", "报告已导出。")

    tk.Button(btn_bar, text="开始预检", width=12, command=run_check).pack(side="left")
    tk.Button(btn_bar, text="选择图片解码", width=12, command=open_image).pack(side="left", padx=6)
    tk.Button(btn_bar, text="导出报告", width=12, command=export_report).pack(side="left", padx=6)
    tk.Button(btn_bar, text="清空", width=8,
              command=lambda: (input_box.delete("1.0", "end"),
                               (output.configure(state="normal"), output.delete("1.0", "end"),
                                output.configure(state="disabled")))).pack(side="right")

    root.mainloop()


# ----------------------------------------------------------------------------
# 自检：覆盖安全链接、钓鱼仿冒、短链接、危险协议等典型样本
# ----------------------------------------------------------------------------

def selftest() -> int:
    cases = [
        ("https://www.bnu.edu.cn/", "安全"),
        ("http://login-alipay.secure-verify.top/account/login?card=123", HIGH),
        ("https://bit.ly/3xYzAbc", LOW),
        ("javascript:alert(1)", HIGH),
        ("wifi:W:T:password;S:ssid;", MEDIUM),
        ("https://user:pass@evil-example.pw/path", HIGH),
    ]
    failures = 0
    for payload, expect in cases:
        r = analyze(payload)
        ok = r["level"] == expect
        failures += 0 if ok else 1
        print(f"[{'PASS' if ok else 'FAIL'}] {payload} -> {r['level']} ({r['score']})")
    print(f"\n自检完成：{len(cases) - failures}/{len(cases)} 通过")
    return failures


def main() -> None:
    parser = argparse.ArgumentParser(description="码检通 · 二维码扫码前置风险预检工具")
    parser.add_argument("--url", help="待检测的二维码内容 / 链接")
    parser.add_argument("--json", action="store_true", help="以 JSON 输出结果")
    parser.add_argument("--selftest", action="store_true", help="运行内置自检样本")
    args = parser.parse_args()

    if args.selftest:
        sys.exit(1 if selftest() else 0)
    if args.url:
        result = analyze(args.url)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(format_report(result))
        return
    launch_gui()


if __name__ == "__main__":
    main()
