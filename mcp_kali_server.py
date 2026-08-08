#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Kali-MCP 主控服务器 (Python) - SSE 网络模式
适用场景：Kali 以 Root 运行，Windows 客户端通过 HTTP 连接
"""

import asyncio
import json
import base64
import re
import time
import os
import sys
import signal
import logging
import subprocess
import argparse
import hmac
import hashlib
import secrets
import threading
from queue import Queue, Full
from pathlib import Path
from typing import Dict, Optional, List, Any
from datetime import datetime
from enum import Enum
from contextlib import asynccontextmanager

# 第三方依赖
from mcp.server.fastmcp import FastMCP, Context
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel, Field
import uvicorn

# 所有文件与脚本同目录，直接用绝对路径，无需全局路径配置
Path(__file__).resolve().parent.joinpath("logs").mkdir(parents=True, exist_ok=True)


# ============ 异步日志处理器 ============
class AsyncLogHandler(logging.Handler):
    """异步文件日志处理器：通过后台线程写入，避免阻塞事件循环"""
    _SENTINEL = None  # 关闭信号哨兵

    def __init__(self, filename: str, mode: str = 'a', encoding: str = 'utf-8'):
        super().__init__()
        self._queue: Queue = Queue(maxsize=10000)
        self._file = open(filename, mode, encoding=encoding)
        self._thread = threading.Thread(target=self._writer_loop, daemon=True, name="AsyncLogWriter")
        self._thread.start()

    def _writer_loop(self):
        while True:
            record = self._queue.get()
            if record is self._SENTINEL:
                break
            try:
                self._file.write(self.format(record) + '\n')
                self._file.flush()
            except Exception:
                pass  # 日志失败不能影响主流程

    def emit(self, record):
        try:
            self._queue.put_nowait(record)
        except Full:
            pass  # 队列满丢弃，不阻塞

    def close(self):
        try:
            self._queue.put_nowait(self._SENTINEL)
        except Full:
            pass
        self._thread.join(timeout=2.0)
        try:
            self._file.close()
        finally:
            super().close()


# ============ 日志配置 ============
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        AsyncLogHandler(Path(__file__).resolve().parent / "logs" / "mcp.log"),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger("kali-mcp")

# ============ 数据模型 ============
class SessionStatus(str, Enum):
    RUNNING = "running"
    IDLE = "idle"
    PAUSED = "paused"
    TERMINATED = "terminated"

class Session(BaseModel):
    session_id: str
    tag: Optional[str] = None
    shell: str = "/bin/bash"
    cwd: str = "/root"
    status: SessionStatus = SessionStatus.IDLE
    pid: Optional[int] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    last_activity: datetime = Field(default_factory=datetime.utcnow)

# ============ 安全策略（Root 模式下更严格） ============
# 预编译 ANSI 转义序列正则，避免在 read_output 中重复编译
ANSI_ESCAPE_RE = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
# wait_for 尾部缓冲上限，超过则只保留最新 TAIL_BUFFER_LIMIT 字节用于匹配
TAIL_BUFFER_LIMIT = 10000

DANGEROUS_PATTERNS = [
    r"rm\s+-rf\s+/?\s*",
    r"rm\s+-rf\s+/\w+",
    r"dd\s+if=/dev/zero",
    r"mkfs\.",
    r">\s*/dev/sd[a-z]",
    r"chmod\s+777\s+/",
    r":\(\)\{\s*:\|:&\s*\};:",
    r"sudo\s+su\s*-",
    r"chown\s+-R\s+root:root\s+/",
    r"passwd\s+root",
    r"useradd\s+-o\s+-u\s+0",
]

DISALLOWED_COMMANDS = [
    "shutdown", "reboot", "halt", "poweroff",
    "kill -9", "pkill", "killall",
    "mkfs", "fdisk", "dd",
]

class SecurityPolicy:
    @staticmethod
    def is_dangerous(command: str) -> tuple[bool, str]:
        command_lower = command.lower().strip()
        for cmd in DISALLOWED_COMMANDS:
            if command_lower.startswith(cmd):
                return True, f"Disallowed command: {cmd}"
        for pattern in DANGEROUS_PATTERNS:
            if re.search(pattern, command, re.IGNORECASE):
                return True, f"Dangerous pattern: {pattern}"
        if "|" in command:
            for part in command.split("|"):
                is_danger, reason = SecurityPolicy.is_dangerous(part)
                if is_danger:
                    return True, f"Pipeline contains danger: {reason}"
        return False, ""

# ============ 密码认证 ============
class PasswordAuth:
    """基于 PBKDF2-HMAC-SHA256 的密码认证（仅内存保存哈希）"""
    ITERATIONS = 100000
    KEY_LEN = 32

    def __init__(self, password: str):
        self.salt = secrets.token_bytes(16)
        self.hash_hex = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode('utf-8'),
            self.salt,
            self.ITERATIONS,
            dklen=self.KEY_LEN
        ).hex()
        # 不保留明文 password 属性

    def verify(self, token: str) -> bool:
        if not token:
            return False
        computed = hashlib.pbkdf2_hmac(
            'sha256',
            token.encode('utf-8'),
            self.salt,
            self.ITERATIONS,
            dklen=self.KEY_LEN
        ).hex()
        return hmac.compare_digest(computed, self.hash_hex)

# 全局认证器（启动时按需初始化）
auth: Optional[PasswordAuth] = None


class TokenAuthMiddleware:
    """SSE 请求密码认证中间件（纯 ASGI 实现，不缓冲响应，兼容流式 SSE）"""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        # 非 HTTP 请求（如 lifespan）直接放行
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        # 未启用认证时直接放行
        if auth is None:
            await self.app(scope, receive, send)
            return
        # 放行 CORS 预检请求
        if scope.get("method") == "OPTIONS":
            await self.app(scope, receive, send)
            return
        # 从 ASGI scope 读取 Header（小写 bytes）与查询字符串
        headers = {k.decode("latin-1").lower(): v.decode("utf-8", errors="replace")
                   for k, v in scope.get("headers", [])}
        token = headers.get("x-kali-token")
        if not token:
            # 解析查询参数 ?token=
            qs = scope.get("query_string", b"").decode("utf-8", errors="replace")
            for pair in qs.split("&"):
                if pair.startswith("token="):
                    token = pair[6:]
                    break
        client_ip = (scope.get("client") or ["unknown"])[0]
        if not token or not auth.verify(token):
            logger.warning(f"认证失败，来自 {client_ip}")
            # 直接发送 401 响应，不经过下游 app
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"text/plain"), (b"content-length", b"12")]})
            await send({"type": "http.response.body", "body": b"Unauthorized"})
            return
        # 认证通过，原样转发（不包装响应体，SSE 流不受影响）
        await self.app(scope, receive, send)

# ============ Node.js PTY 引擎客户端 ============
# 输出队列默认容量，可通过环境变量 KALI_QUEUE_SIZE 调整
DEFAULT_QUEUE_SIZE = int(os.environ.get("KALI_QUEUE_SIZE", "2000"))


class PTYEngineClient:
    def __init__(self):
        self.process: Optional[asyncio.subprocess.Process] = None
        self._request_id = 0
        self._pending_requests: Dict[int, asyncio.Future] = {}
        self._reader_task: Optional[asyncio.Task] = None
        self._writer_task: Optional[asyncio.Task] = None
        self._output_handlers: Dict[str, asyncio.Queue] = {}
        self._write_queue: asyncio.Queue = asyncio.Queue()
        self._engine_ready = asyncio.Event()
        self._restart_lock = asyncio.Lock()
        self._running = False
        self._shutdown_event = asyncio.Event()
        # 记录每个会话上次丢弃警告的时间戳，用于去重避免刷屏
        self._last_drop_warn: Dict[str, float] = {}

    async def start(self):
        async with self._restart_lock:
            if self._running:
                return
            self._running = True
            self._shutdown_event.clear()
            try:
                proc = await asyncio.create_subprocess_exec("node", "--version", stdout=asyncio.subprocess.PIPE)
                stdout, _ = await proc.communicate()
                logger.info(f"Node.js version: {stdout.decode().strip()}")
            except FileNotFoundError:
                raise RuntimeError("Node.js not installed.")
            # PTY 引擎脚本与主服务同目录的 pty_engine/ 下
            pty_dir = Path(__file__).resolve().parent / "pty_engine"
            pty_script = pty_dir / "index.js"
            if not pty_script.exists():
                raise FileNotFoundError(f"PTY engine script not found: {pty_script}")
            logger.info(f"Starting PTY Engine: node {pty_script}")
            self.process = await asyncio.create_subprocess_exec(
                "node", str(pty_script),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(pty_dir),
                env=os.environ.copy(),
            )
            self._reader_task = asyncio.create_task(self._read_loop())
            self._writer_task = asyncio.create_task(self._write_loop())
            asyncio.create_task(self._log_stderr())
            try:
                await asyncio.wait_for(self._engine_ready.wait(), timeout=5.0)
                logger.info("PTY Engine started successfully")
            except asyncio.TimeoutError:
                logger.error("PTY Engine startup timeout")
                await self._terminate()
                raise RuntimeError("PTY Engine startup timeout")

    async def _log_stderr(self):
        if not self.process:
            return
        while self._running:
            try:
                line = await self.process.stderr.readline()
                if not line:
                    break
                logger.info(f"[PTY-Engine] {line.decode().strip()}")
            except Exception as e:
                logger.error(f"Stderr reader error: {e}")
                break

    async def _read_loop(self):
        if not self.process:
            return
        while self._running:
            try:
                line = await self.process.stdout.readline()
                if not line:
                    logger.warning("PTY Engine stdout closed")
                    break
                line = line.decode('utf-8').strip()
                if not line:
                    continue
                if not line.startswith('{'):
                    logger.debug(f"Non-JSON stdout: {line}")
                    continue
                message = json.loads(line)
                await self._handle_message(message)
            except json.JSONDecodeError:
                pass
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Read loop error: {e}")
                await asyncio.sleep(0.5)
        if self._running and not self._shutdown_event.is_set():
            logger.warning("PTY Engine crashed, restarting...")
            await self._restart_engine()

    async def _restart_engine(self):
        async with self._restart_lock:
            if not self._running or self._shutdown_event.is_set():
                return
            await self._terminate()
            for future in self._pending_requests.values():
                if not future.done():
                    future.set_exception(RuntimeError("PTY Engine restarted"))
            self._pending_requests.clear()
            for queue in self._output_handlers.values():
                while not queue.empty():
                    try:
                        queue.get_nowait()
                    except:
                        break
            self._output_handlers.clear()
            self._last_drop_warn.clear()
            try:
                await self.start()
                logger.info("PTY Engine restarted successfully")
            except Exception as e:
                logger.error(f"Failed to restart PTY Engine: {e}")
                asyncio.create_task(self._delayed_restart())

    async def _delayed_restart(self):
        await asyncio.sleep(5)
        if self._running and not self._shutdown_event.is_set():
            await self._restart_engine()

    async def _terminate(self):
        self._engine_ready.clear()
        if self._reader_task and not self._reader_task.done():
            self._reader_task.cancel()
            try:
                await self._reader_task
            except:
                pass
        if self._writer_task and not self._writer_task.done():
            self._writer_task.cancel()
            try:
                await self._writer_task
            except:
                pass
        if self.process:
            if self.process.returncode is None:
                try:
                    self.process.terminate()
                    await asyncio.wait_for(self.process.wait(), timeout=3.0)
                except:
                    self.process.kill()
                    await self.process.wait()
            self.process = None

    async def _write_loop(self):
        while self._running:
            try:
                data = await self._write_queue.get()
                if data is None:
                    break
                if self.process and self.process.stdin:
                    self.process.stdin.write(data.encode('utf-8'))
                    await self.process.stdin.drain()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Write loop error: {e}")
                await asyncio.sleep(0.1)

    async def _handle_message(self, message: dict):
        method = message.get("method")
        if method == "pty.ready":
            self._engine_ready.set()
            return
        if method == "pty.output":
            session_id = message["params"]["session_id"]
            data_b64 = message["params"]["data"]
            raw_bytes = base64.b64decode(data_b64)
            decoded = raw_bytes.decode('utf-8', errors='replace')
            if session_id in self._output_handlers:
                queue = self._output_handlers[session_id]
                # 队列满时丢弃最旧数据，保证最新输出可入队
                if queue.full():
                    try:
                        queue.get_nowait()  # 丢弃最旧
                        # 去重：每会话每 60 秒最多警告一次
                        now = time.time()
                        last = self._last_drop_warn.get(session_id, 0.0)
                        if now - last > 60.0:
                            logger.warning(f"Output queue full for {session_id}, dropping oldest")
                            self._last_drop_warn[session_id] = now
                    except asyncio.QueueEmpty:
                        pass
                try:
                    queue.put_nowait(decoded)
                except asyncio.QueueFull:
                    pass  # 极端竞态，忽略
            return
        if "id" in message:
            req_id = message["id"]
            future = self._pending_requests.pop(req_id, None)
            if future and not future.done():
                if "error" in message:
                    future.set_exception(Exception(message["error"]["message"]))
                else:
                    future.set_result(message.get("result"))

    async def send_request(self, method: str, params: Dict, timeout: float = 30.0) -> Dict:
        if not self._running or self._shutdown_event.is_set():
            raise RuntimeError("PTY Engine is not running")
        self._request_id += 1
        req_id = self._request_id
        request = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        future = asyncio.get_event_loop().create_future()
        self._pending_requests[req_id] = future
        data = json.dumps(request) + "\n"
        await self._write_queue.put(data)
        try:
            result = await asyncio.wait_for(future, timeout=timeout)
            return result
        except asyncio.TimeoutError:
            self._pending_requests.pop(req_id, None)
            raise TimeoutError(f"Request {method} timed out")

    async def register_output_queue(self, session_id: str) -> asyncio.Queue:
        queue = asyncio.Queue(maxsize=DEFAULT_QUEUE_SIZE)
        self._output_handlers[session_id] = queue
        return queue

    async def unregister_output_queue(self, session_id: str):
        queue = self._output_handlers.pop(session_id, None)
        if queue:
            while not queue.empty():
                try:
                    queue.get_nowait()
                except:
                    break

    async def close(self):
        self._shutdown_event.set()
        self._running = False
        await self._write_queue.put(None)
        await self._terminate()
        for future in self._pending_requests.values():
            if not future.done():
                future.set_exception(RuntimeError("Engine shutting down"))
        self._pending_requests.clear()

# ============ 生命周期管理（使用 lifespan） ============
@asynccontextmanager
async def lifespan(app):
    logger.info("=== Kali-MCP Server Starting (Root Mode) ===")
    await pty_engine.start()
    asyncio.create_task(_cleanup_idle_sessions())
    logger.info("Kali-MCP Server ready")
    yield
    logger.info("=== Kali-MCP Server Shutting Down ===")
    for session_id in list(sessions.keys()):
        try:
            await close_session(session_id, None)
        except Exception as e:
            logger.error(f"Error closing session {session_id}: {e}")
    await pty_engine.close()
    logger.info("Shutdown complete")
    # 显式关闭异步日志处理器，刷新队列并等待后台线程退出
    for h in list(logger.handlers):
        if isinstance(h, AsyncLogHandler):
            h.close()

# ============ 全局对象 ============
# 创建一个 TransportSecuritySettings 实例并传递给 FastMCP
# 保留宽松的 Host/Origin 配置以兼容远程访问，认证由 TokenAuthMiddleware 负责
transport_security = TransportSecuritySettings(
    enable_dns_rebinding_protection=False,
    allowed_hosts=["*"],
    allowed_origins=["*"],
)
mcp = FastMCP("Kali-Terminal-MCP", lifespan=lifespan, transport_security=transport_security)

pty_engine = PTYEngineClient()
sessions: Dict[str, Session] = {}
session_queues: Dict[str, asyncio.Queue] = {}

# ============ 后台清理任务 ============
async def _cleanup_idle_sessions():
    IDLE_TIMEOUT = 3600
    while True:
        await asyncio.sleep(60)
        now = datetime.utcnow()
        for sid, session in list(sessions.items()):
            if session.status == SessionStatus.TERMINATED:
                continue
            if (now - session.last_activity).total_seconds() > IDLE_TIMEOUT:
                logger.info(f"Cleaning idle session: {sid}")
                try:
                    await close_session(sid, None)
                except Exception as e:
                    logger.error(f"Failed to cleanup {sid}: {e}")

# ============ MCP 工具定义 ============

@mcp.tool()
async def create_session(
    session_id: str,
    ctx: Context,
    shell: str = "/bin/bash",
    cwd: str = "/root",
    rows: int = 80,
    cols: int = 120,
    tag: str = ""
) -> Dict[str, Any]:
    if session_id in sessions:
        raise ValueError(f"Session {session_id} already exists")
    if not Path(cwd).exists():
        raise ValueError(f"Directory {cwd} does not exist")
    try:
        result = await pty_engine.send_request("pty.spawn", {
            "session_id": session_id,
            "shell": shell,
            "cwd": cwd,
            "rows": rows,
            "cols": cols,
            "env": {
                "TERM": "xterm-256color",
                "LANG": "en_US.UTF-8",
                "HOME": "/root",
                "USER": "root",
                "PS1": "\\[\\033[01;31m\\]\\u@kali\\[\\033[00m\\]:\\[\\033[01;34m\\]\\w\\[\\033[00m\\]\\$ "
            }
        })
    except Exception as e:
        logger.error(f"Failed to spawn PTY: {e}")
        raise RuntimeError(f"PTY spawn failed: {e}")
    queue = await pty_engine.register_output_queue(session_id)
    session_queues[session_id] = queue
    session = Session(
        session_id=session_id,
        tag=tag,
        shell=shell,
        cwd=cwd,
        pid=result.get("pid"),
        status=SessionStatus.RUNNING
    )
    sessions[session_id] = session
    logger.info(f"Session {session_id} created (PID: {result.get('pid')})")
    return {"session_id": session_id, "pid": result.get("pid"), "status": "created"}

@mcp.tool()
async def send_line(session_id: str, line: str, ctx: Context) -> Dict[str, Any]:
    session = sessions.get(session_id)
    if not session or session.status == SessionStatus.TERMINATED:
        raise ValueError(f"Session {session_id} not found or terminated")
    is_danger, reason = SecurityPolicy.is_dangerous(line)
    if is_danger:
        logger.warning(f"Blocked dangerous command: {line} (reason: {reason})")
        raise PermissionError(f"Command blocked: {reason}")
    await pty_engine.send_request("pty.send_line", {"session_id": session_id, "line": line})
    session.last_activity = datetime.utcnow()
    return {"session_id": session_id, "command_sent": line, "status": "ok"}

@mcp.tool()
async def send_input(session_id: str, text: str, ctx: Context) -> Dict[str, Any]:
    session = sessions.get(session_id)
    if not session or session.status == SessionStatus.TERMINATED:
        raise ValueError(f"Session {session_id} not found or terminated")
    await pty_engine.send_request("pty.send_input", {"session_id": session_id, "text": text})
    session.last_activity = datetime.utcnow()
    return {"session_id": session_id, "sent": len(text), "status": "ok"}

@mcp.tool()
async def send_control(session_id: str, key: str, ctx: Context) -> Dict[str, Any]:
    valid_keys = {'c','d','z','up','down','left','right','tab','esc','enter','backspace'}
    if key not in valid_keys:
        raise ValueError(f"Invalid control key: {key}")
    session = sessions.get(session_id)
    if not session or session.status == SessionStatus.TERMINATED:
        raise ValueError(f"Session {session_id} not found or terminated")
    await pty_engine.send_request("pty.send_control", {"session_id": session_id, "key": key})
    session.last_activity = datetime.utcnow()
    return {"session_id": session_id, "control": key, "status": "ok"}

@mcp.tool()
async def read_output(
    session_id: str,
    ctx: Context,
    timeout: float = 1.0,
    lines: int = 0,
    raw: bool = False
) -> str:
    session = sessions.get(session_id)
    if not session or session.status == SessionStatus.TERMINATED:
        raise ValueError(f"Session {session_id} not found or terminated")
    queue = session_queues.get(session_id)
    if not queue:
        return ""
    outputs = []
    while not queue.empty():
        try:
            outputs.append(queue.get_nowait())
        except:
            break
    if not outputs and timeout > 0:
        try:
            new_item = await asyncio.wait_for(queue.get(), timeout=timeout)
            outputs.append(new_item)
        except asyncio.TimeoutError:
            pass
    elif outputs and timeout > 0:
        try:
            new_item = await asyncio.wait_for(queue.get(), timeout=min(timeout, 0.5))
            outputs.append(new_item)
        except:
            pass
    if not outputs:
        return ""
    combined = "".join(outputs)
    if not raw:
        combined = ANSI_ESCAPE_RE.sub('', combined)
        combined = combined.replace('\r\n', '\n').replace('\r', '\n')
    if lines > 0:
        all_lines = combined.splitlines()
        if len(all_lines) > lines:
            combined = "\n".join(all_lines[-lines:])
    if len(combined) > 50000:
        combined = combined[-50000:]
        combined = "[TRUNCATED]\n" + combined
    return combined

@mcp.tool()
async def wait_for(
    session_id: str,
    pattern: str,
    ctx: Context,
    timeout: int = 60,
    case_sensitive: bool = False
) -> Dict[str, Any]:
    session = sessions.get(session_id)
    if not session or session.status == SessionStatus.TERMINATED:
        raise ValueError(f"Session {session_id} not found or terminated")
    queue = session_queues.get(session_id)
    if not queue:
        return {"found": False, "error": "No output queue"}
    flags = 0 if case_sensitive else re.IGNORECASE
    regex = re.compile(pattern, flags)
    start_time = time.time()
    # 维护尾部缓冲，避免每次全量拼接累计输出
    tail_buffer = ""
    while time.time() - start_time < timeout:
        try:
            chunk = await asyncio.wait_for(queue.get(), timeout=min(1.0, timeout - (time.time() - start_time)))
        except asyncio.TimeoutError:
            continue
        tail_buffer += chunk
        if len(tail_buffer) > TAIL_BUFFER_LIMIT:
            tail_buffer = tail_buffer[-TAIL_BUFFER_LIMIT:]
        # 只在新增 chunk + 尾部缓冲上匹配
        search_text = chunk if len(tail_buffer) <= len(chunk) else tail_buffer
        if regex.search(search_text):
            return {"found": True, "matched": chunk[:200], "accumulated": tail_buffer[-2000:]}
    return {"found": False, "accumulated": tail_buffer[-500:], "error": f"Pattern '{pattern}' not found within {timeout}s"}

@mcp.tool()
async def get_screen(session_id: str, ctx: Context) -> Dict[str, Any]:
    session = sessions.get(session_id)
    if not session or session.status == SessionStatus.TERMINATED:
        raise ValueError(f"Session {session_id} not found or terminated")
    result = await pty_engine.send_request("pty.get_screen", {"session_id": session_id})
    return {
        "session_id": session_id,
        "content": result.get("content", ""),
        "cursor_row": result.get("cursor_row", 0),
        "cursor_col": result.get("cursor_col", 0),
        "rows": result.get("rows", 80),
        "cols": result.get("cols", 120)
    }

@mcp.tool()
async def resize_session(session_id: str, rows: int, cols: int, ctx: Context) -> Dict[str, Any]:
    session = sessions.get(session_id)
    if not session or session.status == SessionStatus.TERMINATED:
        raise ValueError(f"Session {session_id} not found or terminated")
    await pty_engine.send_request("pty.resize", {"session_id": session_id, "rows": rows, "cols": cols})
    return {"session_id": session_id, "rows": rows, "cols": cols, "status": "ok"}

@mcp.tool()
async def list_sessions(ctx: Context) -> List[Dict[str, Any]]:
    return [
        {
            "session_id": s.session_id,
            "tag": s.tag or "",
            "status": s.status.value,
            "pid": s.pid,
            "cwd": s.cwd,
            "created_at": s.created_at.isoformat(),
            "last_activity": s.last_activity.isoformat(),
            "idle_seconds": int((datetime.utcnow() - s.last_activity).total_seconds())
        }
        for s in sessions.values()
        if s.status != SessionStatus.TERMINATED
    ]

@mcp.tool()
async def close_session(session_id: str, ctx: Context) -> Dict[str, Any]:
    if session_id not in sessions:
        raise ValueError(f"Session {session_id} not found")
    session = sessions[session_id]
    if session.status == SessionStatus.TERMINATED:
        return {"session_id": session_id, "status": "already_closed"}
    try:
        await pty_engine.send_request("pty.close", {"session_id": session_id}, timeout=5.0)
    except Exception as e:
        logger.warning(f"Error closing PTY for {session_id}: {e}")
    session.status = SessionStatus.TERMINATED
    await pty_engine.unregister_output_queue(session_id)
    session_queues.pop(session_id, None)
    logger.info(f"Session {session_id} closed")
    return {"session_id": session_id, "status": "closed"}

# ============ MCP 资源（可选） ============
@mcp.resource("sessions://current")
async def get_current_sessions() -> str:
    summary = []
    for sid, s in sessions.items():
        if s.status != SessionStatus.TERMINATED:
            summary.append(f"{sid}: {s.status.value} (pid={s.pid}, cwd={s.cwd})")
    return "\n".join(summary) if summary else "No active sessions"

# ============ 主入口 ============
def parse_host(s: str) -> tuple[str, int]:
    """解析 host:port 字符串，格式错误抛 ValueError"""
    if ':' not in s:
        raise ValueError(f"无效的 --host 格式 '{s}'，应为 addr:port")
    host, _, port_str = s.rpartition(':')
    try:
        port = int(port_str)
    except ValueError:
        raise ValueError(f"无效的端口 '{port_str}'，必须为整数")
    if not (0 < port < 65536):
        raise ValueError(f"端口 {port} 越界，需在 1-65535")
    return host, port

def main():
    parser = argparse.ArgumentParser(description="Kali-MCP 远程终端服务器")
    parser.add_argument('--host', default='0.0.0.0:8000',
                        help='监听地址:端口，默认 0.0.0.0:8000')
    parser.add_argument('-t', '--token', default=None,
                        help='连接密码（不传则禁用认证）')
    args = parser.parse_args()

    global auth
    if args.token:
        auth = PasswordAuth(args.token)
        logger.info("密码认证已启用")
    else:
        logger.warning("认证已禁用，仅建议本地调试使用")

    try:
        host, port = parse_host(args.host)
    except ValueError as e:
        print(f"参数错误: {e}", file=sys.stderr)
        sys.exit(1)

    try:
        # 用认证中间件包装 SSE app
        app = TokenAuthMiddleware(mcp.sse_app())
        uvicorn.run(
            app,
            host=host,
            port=port,
            log_level="info",
            proxy_headers=False,
        )
    except KeyboardInterrupt:
        logger.info("Interrupted by user")
    except Exception as e:
        logger.error(f"Fatal error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
