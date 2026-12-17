#!/usr/bin/env python3
"""SDU 统一认证（CAS）自动登录，由 aTrust 门户完成设备绑定与客户端交接。

两种触发方式：
- 传入 URL 参数时（xdg-open / open_browser.sh 钩子调用）处理该 URL；
  主机名不属于 AUTO_LOGIN_SDU_DOMAINS 时直接退出。
- 不带参数时主动登录，地址取 AUTO_LOGIN_SDU_URL，
  默认 https://vpn.sdu.edu.cn/passport/v1/public/casLogin?lang=zh。

凭据取自环境变量 EC_USER / EC_PASS。
短信验证码有 TTY 时从终端交互读取，否则轮询 AUTO_LOGIN_SDU_SMS_FILE。
绑定时勾选「信任此设备」，之后同一浏览器 profile 可免验证码。
"""

import glob
import os
import re
import sys
import time
from urllib.parse import parse_qsl, urlencode, urlparse, urlsplit, urlunsplit

SDU_DOMAINS = os.environ.get(
    "AUTO_LOGIN_SDU_DOMAINS", "vpn.sdu.edu.cn,sdu.edu.cn"
).split(",")
PROFILE_DIR = os.environ.get("AUTO_LOGIN_SDU_PROFILE", "/root/.auto-login/sdu")
SMS_FILE = os.environ.get("AUTO_LOGIN_SDU_SMS_FILE", "/root/sms-code")
CHROMIUM = os.environ.get("AUTO_LOGIN_SDU_CHROMIUM", "/usr/bin/chromium")
WAIT_SECONDS = int(os.environ.get("AUTO_LOGIN_SDU_WAIT", "600"))
# SSO 成功后继续等待 aTrust 客户端交接的秒数
HANDOFF_WAIT = int(os.environ.get("AUTO_LOGIN_SDU_HANDOFF_WAIT", "60"))
SHOT_DIR = os.environ.get("AUTO_LOGIN_SDU_SHOT_DIR", "/root")

# 默认 headful，可在 VNC 中观察和接管；设为 1 则无头运行
HEADLESS = os.environ.get("AUTO_LOGIN_SDU_HEADLESS", "0") == "1"
# 调试日志（本地服务请求/响应、页面导航），默认关闭
DEBUG = os.environ.get("AUTO_LOGIN_SDU_DEBUG") == "1"
# 失败时截图到 SHOT_DIR，默认关闭
SHOT = os.environ.get("AUTO_LOGIN_SDU_SHOT") == "1"
LOGIN_BTN = "#index_login_btn"
USER_INPUT = "#un"
PASS_INPUT = "#pd"
SMS_INPUT = "#mcode"
SMS_BTN = "#second_valid_ok"
SEND_CODE = "#sendCode"
SAVE_DEVICE = "#saveDevice"
# aTrust 门户「终端未受信」页的绑定按钮（英文界面 Bind Now / 中文界面绑定）
TRUST_BIND_BTN = (
    "button.footer-btn.btn-common-style.ix-button-primary, "
    "button:has-text('Bind Now'), "
    "button:has-text('立即绑定')"
)
# aTrust 门户绑定设备时的短信验证页
TRUST_SMS_INPUT = "input.ix-input-inner:not([type='checkbox'])"
TRUST_SMS_OK = "button:has-text('OK'), button:has-text('确定')"
ERR_MSG = os.environ.get("AUTO_LOGIN_SDU_ERR_MSG", "#errormsg2, #errormsg")
# SDU 统一认证页默认渲染二维码/人脸登录，点此切回账号密码
ACCOUNT_TAB = "a[name='login_type'][type='account']"
# aTrust 抛出的 URL 不带 lang 参数（?lang= ），服务端返回 422，需补上
LANG_PARAM = os.environ.get("AUTO_LOGIN_SDU_LANG", "zh")
# aTrust 客户端日志目录，用于判断隧道是否建立
ATRUST_LOG_DIR = os.environ.get("AUTO_LOGIN_SDU_ATRUST_LOG_DIR", "/root/.aTrust/logs")
# 设备数已达上限时的页面提示关键字
DEVICE_LIMIT_KEYS = (
    "超过最大数量",
    "已达上限",
    "设备已达",
    "maximum number of",
    "device limit",
)


def log(msg):
    sys.stdout.write("[auto-login-sdu %s] %s\n" % (time.strftime("%H:%M:%S"), msg))
    sys.stdout.flush()


def tunnel_available(since):
    """扫描 aTrust 客户端日志，判断交接后隧道是否已建立。"""
    try:
        for path in glob.glob(os.path.join(ATRUST_LOG_DIR, "aTrustTray*.log")):
            try:
                if os.path.getmtime(path) < since - 5:
                    continue
                with open(path, "r", errors="replace") as f:
                    f.seek(0, os.SEEK_END)
                    size = f.tell()
                    f.seek(max(0, size - 2000000))
                    if '"tunnelStatus":"tunnelAvailable"' in f.read():
                        return path
            except OSError:
                continue
    except OSError:
        pass
    return None


def page_mentions_device_limit(page):
    """页面是否提示设备数已达上限。"""
    try:
        text = page.inner_text("body")
    except Exception:
        return None
    for key in DEVICE_LIMIT_KEYS:
        if key in text:
            return key
    return None


def extract_url(args):
    for arg in args:
        m = re.search(r"https?://[^\s'\"]+", arg)
        if m:
            return m.group(0)
    return None


def fix_url(url):
    """aTrust 抛出的 casLogin 链接语言参数为空，服务端会报 invalid_param。"""
    if "/passport/v1/public/casLogin" not in url:
        return url
    parts = urlsplit(url)
    query = parse_qsl(parts.query, keep_blank_values=True)
    if any(k == "lang" and v for k, v in query):
        return url
    query = [(k, v) for k, v in query if k != "lang"]
    query.append(("lang", LANG_PARAM))
    return urlunsplit(parts._replace(query=urlencode(query)))


def is_sdu(host):
    if not host:
        return False
    for domain in SDU_DOMAINS:
        domain = domain.strip()
        if domain and (host == domain or host.endswith("." + domain)):
            return True
    return False


def _read_code_from_stdin():
    """交互式从 stdin 读取验证码（有 TTY 时优先使用）。"""
    try:
        # 提示走 stderr：stdout 可能已被重定向到日志文件
        sys.stderr.write("请输入短信验证码（直接回车取消）: ")
        sys.stderr.flush()
        line = sys.stdin.readline()
    except (OSError, EOFError):
        return None
    if not line:
        return None
    code = line.strip()
    return code if re.fullmatch(r"\d{4,8}", code) else None


def _read_code_from_file():
    try:
        with open(SMS_FILE, "r") as f:
            code = f.read().strip()
    except OSError:
        return None
    if re.fullmatch(r"\d{4,8}", code):
        try:
            with open(SMS_FILE, "w"):
                pass
        except OSError:
            pass
        return code
    return None


def wait_sms_code():
    interactive = sys.stdin.isatty()
    if interactive:
        log("需要短信验证码：请在容器终端输入")
    else:
        log("需要短信验证码：请将验证码写入 %s" % SMS_FILE)

    deadline = time.time() + WAIT_SECONDS
    while time.time() < deadline:
        if interactive:
            code = _read_code_from_stdin()
        else:
            code = _read_code_from_file()
        if code:
            return code
        if interactive:
            # 输入为空/非法，视为取消
            return None
        time.sleep(2)
    return None


def main():
    url = extract_url(sys.argv[1:])
    if not url:
        # 不带参数时主动登录（不依赖 aTrust 抛出 URL）
        url = os.environ.get(
            "AUTO_LOGIN_SDU_URL",
            "https://vpn.sdu.edu.cn/passport/v1/public/casLogin?lang=" + LANG_PARAM,
        )
    if not is_sdu(urlparse(url).hostname):
        return 0

    # aTrust 可能连续抛多次相同 URL，多个实例会争抢同一个 CAS ticket
    # （表现为「当前页面已失效或已在浏览器其他标签页重复打开」），加文件锁串行化
    lock_path = os.path.join(os.path.dirname(PROFILE_DIR.rstrip("/")), "lock")
    os.makedirs(os.path.dirname(lock_path), exist_ok=True)
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            import fcntl

            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (ImportError, OSError):
            log("已有实例在运行，跳过本次")
            os.close(lock_fd)
            return 0

        return _run(url, lock_fd)
    finally:
        try:
            os.close(lock_fd)
        except OSError:
            pass


def wait_atrust_port(port=54630, timeout=180):
    """等待 aTrust 本地服务监听，主动模式下需要它在交接前就绪。"""
    import socket

    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2):
                log("aTrust 本地服务 %d 已就绪" % port)
                return True
        except OSError:
            time.sleep(3)
    log("等待 aTrust 本地服务 %d 超时" % port)
    return False


def _run(url, lock_fd):
    user = os.environ.get("EC_USER", "")
    password = os.environ.get("EC_PASS", "")
    if not user or not password:
        log("EC_USER / EC_PASS 未设置，跳过自动登录")
        return 2

    url = fix_url(url)
    wait_atrust_port()
    if not HEADLESS and not os.environ.get("DISPLAY"):
        # headful 需要 X display；容器内默认是 :1（tigervnc）
        os.environ["DISPLAY"] = os.environ.get("AUTO_LOGIN_SDU_DISPLAY", ":1")
        log("使用 DISPLAY=%s" % os.environ["DISPLAY"])
    from playwright.sync_api import sync_playwright

    log("打开 %s" % url)
    os.makedirs(PROFILE_DIR, exist_ok=True)
    # 上次进程被强杀时 chromium 会留下 SingletonLock，导致本次启动失败
    for lock in ("SingletonLock", "SingletonSocket", "SingletonCookie"):
        try:
            os.unlink(os.path.join(PROFILE_DIR, lock))
        except OSError:
            pass

    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(
            PROFILE_DIR,
            executable_path=CHROMIUM,
            headless=HEADLESS,
            ignore_https_errors=True,
            args=[
                "--no-sandbox",
                "--disable-dev-shm-usage",
                # aTrust 门户页登录后要向 127.0.0.1:54630 本地服务 POST 交接 ticket，
                # 本地服务未返回 CORS 头，同源策略会拦成 ERR_FAILED，故须放开
                "--disable-web-security",
                "--allow-insecure-localhost",
            ],
            viewport={"width": 1280, "height": 900},
        )
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        if DEBUG:
            # 调试：记录 5463x 本地服务请求/响应与页面导航，用于排查交接问题
            def _on_request(r):
                if "5463" not in r.url and "atrust" not in r.url.lower():
                    return
                body = ""
                try:
                    body = (r.post_data or "")[:500]
                except Exception:
                    pass
                log("REQ %s %s%s" % (r.method, r.url, (" BODY=" + body) if body else ""))

            def _on_response(resp):
                if "5463" not in resp.url:
                    return
                try:
                    txt = resp.text()[:300]
                except Exception as e:
                    txt = "<unreadable: %s>" % e
                log("RESP %s %s -> %s" % (resp.status, resp.url, txt))

            def _on_requestfailed(r):
                if "5463" not in r.url:
                    return
                log("REQFAIL %s %s %s" % (r.method, r.url, r.failure))

            page.on("request", _on_request)
            page.on("response", _on_response)
            page.on("requestfailed", _on_requestfailed)
            page.on(
                "framenavigated",
                lambda f: log("NAV %s" % f.url) if f == page.main_frame else None,
            )
        try:
            # 该页会持续加载资源，domcontentloaded 会超时，用 commit 只等导航提交
            page.goto(url, wait_until="commit", timeout=60000)
        except Exception as e:
            log("打开页面失败: %s" % e)
            _shot(page, "goto-failed")
            return 1

        # 等待页面稳定：登录表单出现，或者已直接进入业务页（TGC 有效）
        try:
            page.wait_for_selector(USER_INPUT, timeout=20000)
        except Exception:
            pass

        # 统一认证页可能默认显示扫码/人脸登录，切到账号密码
        if not (page.locator(USER_INPUT).count() and page.locator(USER_INPUT).is_visible()):
            if page.locator(ACCOUNT_TAB).count():
                log("切换到账号密码登录")
                try:
                    page.click(ACCOUNT_TAB)
                    page.wait_for_selector(USER_INPUT, timeout=15000)
                except Exception as e:
                    log("切换账号登录失败: %s" % e)

        if page.locator(USER_INPUT).count() and page.locator(USER_INPUT).is_visible():
            log("填写用户名密码")
            page.fill(USER_INPUT, user)
            page.fill(PASS_INPUT, password)
            page.click(LOGIN_BTN)
            log("已提交登录表单")
        else:
            log("未发现登录表单，可能已处于登录状态")

        deadline = time.time() + WAIT_SECONDS
        sms_sent = False
        logged_in_at = None
        bind_clicked = False
        sms_dumped = False
        limit_reported = None
        while time.time() < deadline:
            page.wait_for_timeout(2000)

            # aTrust 提示设备数已达上限（绑定新设备前需先解绑旧设备）
            limit_hit = page_mentions_device_limit(page)
            if limit_hit:
                if limit_hit != limit_reported:
                    limit_reported = limit_hit
                    log("绑定失败：设备数已达上限（页面提示「%s」），"
                        "请先在 aTrust 中解绑旧设备" % limit_hit)
                    _shot(page, "device-limit")
                time.sleep(10)
                continue

            # aTrust 门户提示「终端未受信」，需点 Bind Now 绑定设备
            try:
                if "page_auth_trust_terminal" in page.url and not bind_clicked:
                    if page.locator(TRUST_BIND_BTN).count():
                        bind_clicked = True
                        page.locator(TRUST_BIND_BTN).first.click()
                        log("点击 Bind Now 绑定设备")
                        continue
            except Exception as e:
                log("点击 Bind Now 失败: %s" % e)

            # 绑定设备流程：smsAuth 页（验证码已由服务端自动发送）
            try:
                if "smsAuth" in page.url and not sms_dumped:
                    sms_dumped = True
                    page.wait_for_timeout(2000)
                    log("进入短信绑定页，验证码已发送")
                    code = wait_sms_code()
                    if not code:
                        log("等待绑定验证码超时")
                        _shot(page, "smsauth-timeout")
                        return 1
                    filled = False
                    for sel in (
                        TRUST_SMS_INPUT,
                        "input.ix-input-inner",
                        ".cdk-overlay-container input",
                        "input:not([type='checkbox']):not([type='hidden'])",
                    ):
                        try:
                            loc = page.locator(sel)
                            if loc.count() and loc.first.is_visible():
                                page.fill(sel, code, timeout=8000)
                                log("验证码已填入（%s）" % sel)
                                filled = True
                                break
                        except Exception as e:
                            log("选择器 %s 失败: %s" % (sel, str(e).splitlines()[0][:60]))
                    if not filled:
                        _shot(page, "smsauth-nofield")
                        info = page.evaluate(
                            """() => Array.from(document.querySelectorAll('input'))
                                 .map(e=>({id:e.id,type:e.type,cls:String(e.className),
                                           vis: e.offsetParent!==null}))"""
                        )
                        log("未找到可填输入框，页面 input: %s" % info)
                        return 1
                    page.wait_for_timeout(800)
                    page.locator(TRUST_SMS_OK).first.click()
                    log("已提交绑定验证码")
                    continue
            except Exception as e:
                log("处理 smsAuth 失败: %s" % e)

            if page.locator(SMS_INPUT).count() and page.locator(SMS_INPUT).is_visible():
                if not sms_sent:
                    sms_sent = True
                    # 必须先点「获取验证码」，服务端才会下发短信（页面逻辑 POST device m=2）
                    if page.locator(SEND_CODE).count():
                        try:
                            page.click(SEND_CODE)
                            log("已点击获取验证码，等待短信")
                        except Exception as e:
                            log("点击获取验证码失败: %s" % e)
                    log("触发短信二次认证")
                code = wait_sms_code()
                if not code:
                    log("等待短信验证码超时")
                    _shot(page, "sms-timeout")
                    return 1
                page.fill(SMS_INPUT, code)
                # 勾选「信任此设备」以绑定当前浏览器指纹，后续免验证码
                if page.locator(SAVE_DEVICE).count():
                    try:
                        page.check(SAVE_DEVICE, force=True)
                        log("已勾选信任此设备")
                    except Exception as e:
                        log("勾选信任此设备失败: %s" % e)
                page.click(SMS_BTN)
                sms_sent = False
                continue

            if page.locator(ERR_MSG).count():
                try:
                    err = page.locator(ERR_MSG).inner_text().strip()
                except Exception:
                    err = ""
                if err:
                    log("登录失败: %s" % err)
                    _shot(page, "login-error")
                    return 1

            # 表单消失且 URL 已离开 CAS 登录页 → 认为 SSO 成功
            still_login = (
                page.locator(USER_INPUT).count()
                and page.locator(USER_INPUT).is_visible()
            )
            if not still_login and "cas/login" not in page.url:
                if logged_in_at is None:
                    logged_in_at = time.time()
                    log("SSO 登录成功: %s" % page.url)
                # 已进入门户应用中心说明认证完成
                if "#/app_center" in page.url:
                    log("已进入门户应用中心，登录完成")
                    return 0
                # 客户端日志确认隧道建立
                log_file = tunnel_available(logged_in_at)
                if log_file:
                    log("aTrust 隧道已建立（%s）" % log_file)
                    return 0
                if time.time() - logged_in_at > HANDOFF_WAIT:
                    log("等待客户端交接超时，最终 URL: %s" % page.url)
                    _shot(page, "handoff-timeout")
                    return 0
                continue

        log("等待登录结果超时: %s" % page.url)
        _shot(page, "timeout")
        return 1


def _shot(page, name):
    if not SHOT:
        return
    try:
        path = os.path.join(SHOT_DIR, "auto-login-sdu-%s.png" % name)
        page.screenshot(path=path)
        log("截图: %s" % path)
    except Exception as e:
        log("截图失败: %s" % e)


if __name__ == "__main__":
    sys.exit(main())