"""WeCom callback-mode adapter for self-built enterprise applications.

Unlike the bot/websocket adapter in ``wecom.py``, this handles the standard
WeCom callback flow: WeCom POSTs encrypted XML to an HTTP endpoint, the
adapter decrypts it, queues the message for the agent, and immediately
acknowledges.  The agent's reply is delivered later via the proactive
``message/send`` API using an access-token.

Supports multiple self-built apps under one gateway instance, scoped by
``corp_id:user_id`` to avoid cross-corp collisions.
"""

from __future__ import annotations

import asyncio
import logging
import socket as _socket
import time
from typing import Any, Dict, List, Optional
from xml.etree import ElementTree as ET

try:
    from aiohttp import web

    AIOHTTP_AVAILABLE = True
except ImportError:
    web = None  # type: ignore[assignment]
    AIOHTTP_AVAILABLE = False

try:
    import httpx

    HTTPX_AVAILABLE = True
except ImportError:
    httpx = None  # type: ignore[assignment]
    HTTPX_AVAILABLE = False

from gateway.config import Platform, PlatformConfig
from gateway.platform_registry import PlatformEntry, platform_registry
from gateway.platforms.base import BasePlatformAdapter, MessageEvent, MessageType, SendResult
from gateway.platforms.wecom_crypto import WXBizMsgCrypt, WeComCryptoError

logger = logging.getLogger(__name__)

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8645
DEFAULT_PATH = "/wecom/callback"
ACCESS_TOKEN_TTL_SECONDS = 7200
MESSAGE_DEDUP_TTL_SECONDS = 300


def check_wecom_callback_requirements() -> bool:
    return AIOHTTP_AVAILABLE and HTTPX_AVAILABLE


class WecomCallbackAdapter(BasePlatformAdapter):
    def __init__(self, config: PlatformConfig):
        super().__init__(config, Platform.WECOM_CALLBACK)
        extra = config.extra or {}
        self._host = str(extra.get("host") or DEFAULT_HOST)
        self._port = int(extra.get("port") or DEFAULT_PORT)
        self._path = str(extra.get("path") or DEFAULT_PATH)
        self._apps: List[Dict[str, Any]] = self._normalize_apps(extra)
        # ── Multi-route support ──────────────────────────────────────────
        # Each entry in ``routes`` is a dict with:
        #   path        – URL path (e.g. "/wecom-app")
        #   token       – WeCom callback token
        #   encoding_aes_key – AES key
        #   corp_id     – corp id
        #   corp_secret – corp secret
        #   agent_id    – agent id
        #   name        – human-readable name
        # If ``routes`` is provided we register *all* of them on the same
        # aiohttp app so a single adapter can serve multiple WeCom apps on
        # different paths.  The legacy single-route config (path + apps)
        # still works for backward compatibility.
        self._routes: List[Dict[str, Any]] = []
        _raw_routes = extra.get("routes")
        if isinstance(_raw_routes, list) and _raw_routes:
            self._routes = [dict(r) for r in _raw_routes if isinstance(r, dict)]
        self._runner: Optional[web.AppRunner] = None
        self._site: Optional[web.TCPSite] = None
        self._app: Optional[web.Application] = None
        self._http_client: Optional[httpx.AsyncClient] = None
        self._message_queue: asyncio.Queue[MessageEvent] = asyncio.Queue()
        self._poll_task: Optional[asyncio.Task] = None
        self._seen_messages: Dict[str, float] = {}
        self._user_app_map: Dict[str, str] = {}
        self._access_tokens: Dict[str, Dict[str, Any]] = {}

    # ------------------------------------------------------------------
    # App normalisation
    # ------------------------------------------------------------------

    @staticmethod
    def _user_app_key(corp_id: str, user_id: str, agent_id: str = "") -> str:
        base = f"{corp_id}:{user_id}" if corp_id else user_id
        return f"{base}:{agent_id}" if agent_id else base

    @staticmethod
    def _normalize_apps(extra: Dict[str, Any]) -> List[Dict[str, Any]]:
        apps = extra.get("apps")
        if isinstance(apps, list) and apps:
            return [dict(app) for app in apps if isinstance(app, dict)]
        # Also normalise ``routes`` into the apps list so token refresh
        # and send() work out of the box.
        routes = extra.get("routes")
        if isinstance(routes, list) and routes:
            _out = []
            for r in routes:
                if not isinstance(r, dict):
                    continue
                _out.append({
                    "name": r.get("name") or r.get("path", "default"),
                    "corp_id": r.get("corp_id", ""),
                    "corp_secret": r.get("corp_secret", ""),
                    "agent_id": str(r.get("agent_id", "")),
                    "token": r.get("token", ""),
                    "encoding_aes_key": r.get("encoding_aes_key", ""),
                })
            return _out
        if extra.get("corp_id"):
            return [
                {
                    "name": extra.get("name") or "default",
                    "corp_id": extra.get("corp_id", ""),
                    "corp_secret": extra.get("corp_secret", ""),
                    "agent_id": str(extra.get("agent_id", "")),
                    "token": extra.get("token", ""),
                    "encoding_aes_key": extra.get("encoding_aes_key", ""),
                }
            ]
        return []

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def connect(self) -> bool:
        if not self._apps and not self._routes:
            logger.warning("[WecomCallback] No callback apps or routes configured")
            return False
        if not check_wecom_callback_requirements():
            logger.warning("[WecomCallback] aiohttp/httpx not installed")
            return False

        # Quick port-in-use check.
        try:
            with _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM) as sock:
                sock.settimeout(1)
                sock.connect(("127.0.0.1", self._port))
            logger.error("[WecomCallback] Port %d already in use", self._port)
            return False
        except (ConnectionRefusedError, OSError):
            pass

        try:
            # Tighter keepalive so idle CLOSE_WAIT drains promptly (#18451).
            from gateway.platforms._http_client_limits import platform_httpx_limits
            self._http_client = httpx.AsyncClient(timeout=20.0, limits=platform_httpx_limits())
            self._app = web.Application()
            self._app.router.add_get("/health", self._handle_health)

            # ── Register legacy single-path routes (backward compat) ─────
            # Only register legacy handlers when there is NO routes array.
            # When routes are present, every app gets its own path handler.
            if not self._routes and self._apps:
                self._app.router.add_get(self._path, self._handle_verify)
                self._app.router.add_post(self._path, self._handle_callback)

            # ── Register multi-route handlers ────────────────────────────
            for route in self._routes:
                _path = str(route.get("path", ""))
                if not _path:
                    continue
                # Bind the route dict to the handler via partial
                from functools import partial
                self._app.router.add_get(_path, partial(self._handle_verify_route, route=route))
                self._app.router.add_post(_path, partial(self._handle_callback_route, route=route))
                # Also merge route into _apps for token refresh / send
                _app_entry = {
                    "name": route.get("name") or _path,
                    "corp_id": route.get("corp_id", ""),
                    "corp_secret": route.get("corp_secret", ""),
                    "agent_id": str(route.get("agent_id", "")),
                    "token": route.get("token", ""),
                    "encoding_aes_key": route.get("encoding_aes_key", ""),
                }
                if _app_entry not in self._apps:
                    self._apps.append(_app_entry)

            self._runner = web.AppRunner(self._app)
            await self._runner.setup()
            self._site = web.TCPSite(self._runner, self._host, self._port)
            await self._site.start()
            self._poll_task = asyncio.create_task(self._poll_loop())
            self._mark_connected()
            logger.info(
                "[WecomCallback] HTTP server listening on %s:%s (paths: %s)",
                self._host, self._port,
                ", ".join(([self._path] if not self._routes else []) + [r.get("path", "") for r in self._routes]),
            )
            for app in self._apps:
                try:
                    await self._refresh_access_token(app)
                except Exception as exc:
                    logger.warning(
                        "[WecomCallback] Initial token refresh failed for app '%s': %s",
                        app.get("name", "default"), exc,
                    )
            return True
        except Exception:
            await self._cleanup()
            logger.exception("[WecomCallback] Failed to start")
            return False

    async def disconnect(self) -> None:
        self._running = False
        if self._poll_task:
            self._poll_task.cancel()
            try:
                await self._poll_task
            except asyncio.CancelledError:
                pass
            self._poll_task = None
        await self._cleanup()
        self._mark_disconnected()
        logger.info("[WecomCallback] Disconnected")

    async def _cleanup(self) -> None:
        self._site = None
        if self._runner:
            await self._runner.cleanup()
            self._runner = None
        self._app = None
        if self._http_client:
            await self._http_client.aclose()
            self._http_client = None

    # ------------------------------------------------------------------
    # Outbound: proactive send via access-token API
    # ------------------------------------------------------------------

    async def send(
        self,
        chat_id: str,
        content: str,
        reply_to: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> SendResult:
        app = self._resolve_app_for_chat(chat_id)
        # chat_id is "corp_id:user_id:agent_id" — extract just the user_id for touser
        parts = chat_id.split(":")
        touser = parts[1] if len(parts) >= 2 else chat_id
        try:
            token = await self._get_access_token(app)
            payload = {
                "touser": touser,
                "msgtype": "text",
                "agentid": int(str(app.get("agent_id") or 0)),
                "text": {"content": content[:2048]},
                "safe": 0,
            }
            url = f"https://qyapi.weixin.qq.com/cgi-bin/message/send?access_token={token}"
            logger.info(f"[WecomCallback] Sending to {touser} with agentid {payload['agentid']}")
            resp = await self._http_client.post(
                url,
                json=payload,
            )
            data = resp.json()
            if data.get("errcode") != 0:
                return SendResult(success=False, error=str(data))
            return SendResult(
                success=True,
                message_id=str(data.get("msgid", "")),
                raw_response=data,
            )
        except Exception as exc:
            logger.error(f"[WecomCallback] Send failed: {exc}")
            return SendResult(success=False, error=str(exc))

    def _resolve_app_for_chat(self, chat_id: str) -> Dict[str, Any]:
        """Pick the app associated with *chat_id*, falling back sensibly."""
        app_name = self._user_app_map.get(chat_id)
        if not app_name and ":" in chat_id:
            # Try without agent_id suffix (legacy format)
            parts = chat_id.rsplit(":", 1)
            if len(parts) == 2 and parts[1].isdigit():
                legacy_key = parts[0]
                app_name = self._user_app_map.get(legacy_key)
        if not app_name and ":" not in chat_id:
            # Legacy bare user_id — try to find a unique match.
            matching = [k for k in self._user_app_map if k.endswith(f":{chat_id}")]
            if len(matching) == 1:
                app_name = self._user_app_map.get(matching[0])
        # NEW: When chat_id has 3 parts (corp_id:user_id:agent_id),
        # try matching against the _user_app_map keys that end with the same agent_id.
        if not app_name:
            parts = chat_id.split(":")
            if len(parts) == 3:
                # chat_id = corp_id:user_id:agent_id
                target_suffix = f":{parts[2]}"
                matching = [k for k in self._user_app_map if k.endswith(target_suffix)]
                if len(matching) == 1:
                    app_name = self._user_app_map.get(matching[0])
        app = self._get_app_by_name(app_name) if app_name else None
        return app or self._apps[0]

    async def get_chat_info(self, chat_id: str) -> Dict[str, Any]:
        return {"name": chat_id, "type": "dm"}

    # ------------------------------------------------------------------
    # Inbound: HTTP callback handlers
    # ------------------------------------------------------------------

    async def _handle_health(self, request: web.Request) -> web.Response:
        return web.json_response({"status": "ok", "platform": "wecom_callback"})

    async def _handle_verify(self, request: web.Request) -> web.Response:
        """GET endpoint — WeCom URL verification handshake (legacy single-path)."""
        msg_signature = request.query.get("msg_signature", "")
        timestamp = request.query.get("timestamp", "")
        nonce = request.query.get("nonce", "")
        echostr = request.query.get("echostr", "")
        for app in self._apps:
            try:
                crypt = self._crypt_for_app(app)
                plain = crypt.verify_url(msg_signature, timestamp, nonce, echostr)
                return web.Response(text=plain, content_type="text/plain")
            except Exception:
                continue
        return web.Response(status=403, text="signature verification failed")

    async def _handle_verify_route(self, request: web.Request, route: Dict[str, Any]) -> web.Response:
        """GET endpoint for a specific route — WeCom URL verification handshake."""
        msg_signature = request.query.get("msg_signature", "")
        timestamp = request.query.get("timestamp", "")
        nonce = request.query.get("nonce", "")
        echostr = request.query.get("echostr", "")
        try:
            crypt = self._crypt_for_app(route)
            plain = crypt.verify_url(msg_signature, timestamp, nonce, echostr)
            return web.Response(text=plain, content_type="text/plain")
        except Exception:
            return web.Response(status=403, text="signature verification failed")

    async def _handle_callback(self, request: web.Request) -> web.Response:
        """POST endpoint — receive an encrypted message callback (legacy single-path)."""
        msg_signature = request.query.get("msg_signature", "")
        timestamp = request.query.get("timestamp", "")
        nonce = request.query.get("nonce", "")
        body = await request.text()

        for app in self._apps:
            try:
                decrypted = self._decrypt_request(
                    app, body, msg_signature, timestamp, nonce,
                )
                event = self._build_event(app, decrypted)
                if event is not None:
                    # Deduplicate: WeCom retries callbacks on timeout,
                    # producing duplicate inbound messages (#10305).
                    if event.message_id:
                        now = time.time()
                        if event.message_id in self._seen_messages:
                            if now - self._seen_messages[event.message_id] < MESSAGE_DEDUP_TTL_SECONDS:
                                logger.debug("[WecomCallback] Duplicate MsgId %s, skipping", event.message_id)
                                return web.Response(text="success", content_type="text/plain")
                            del self._seen_messages[event.message_id]
                        self._seen_messages[event.message_id] = now
                        # Prune expired entries when cache grows large
                        if len(self._seen_messages) > 2000:
                            cutoff = now - MESSAGE_DEDUP_TTL_SECONDS
                            self._seen_messages = {k: v for k, v in self._seen_messages.items() if v > cutoff}
                    # Record which app this user belongs to.
                    if event.source and event.source.user_id:
                        map_key = self._user_app_key(
                            str(app.get("corp_id") or ""), event.source.user_id,
                            str(app.get("agent_id") or ""),
                        )
                        self._user_app_map[map_key] = app["name"]
                    await self._message_queue.put(event)
                # Immediately acknowledge — the agent's reply will arrive
                # later via the proactive message/send API.
                return web.Response(text="success", content_type="text/plain")
            except WeComCryptoError:
                continue
            except Exception:
                logger.exception("[WecomCallback] Error handling message")
                break
        return web.Response(status=400, text="invalid callback payload")

    async def _handle_callback_route(self, request: web.Request, route: Dict[str, Any]) -> web.Response:
        """POST endpoint for a specific route — receive an encrypted message callback."""
        msg_signature = request.query.get("msg_signature", "")
        timestamp = request.query.get("timestamp", "")
        nonce = request.query.get("nonce", "")
        body = await request.text()

        try:
            decrypted = self._decrypt_request(
                route, body, msg_signature, timestamp, nonce,
            )
            event = self._build_event(route, decrypted)
            if event is not None:
                # Deduplicate
                if event.message_id:
                    now = time.time()
                    if event.message_id in self._seen_messages:
                        if now - self._seen_messages[event.message_id] < MESSAGE_DEDUP_TTL_SECONDS:
                            logger.debug("[WecomCallback] Duplicate MsgId %s, skipping", event.message_id)
                            return web.Response(text="success", content_type="text/plain")
                        del self._seen_messages[event.message_id]
                    self._seen_messages[event.message_id] = now
                    if len(self._seen_messages) > 2000:
                        cutoff = now - MESSAGE_DEDUP_TTL_SECONDS
                        self._seen_messages = {k: v for k, v in self._seen_messages.items() if v > cutoff}
                # Record which app this user belongs to.
                if event.source and event.source.user_id:
                    map_key = self._user_app_key(
                        str(route.get("corp_id") or ""), event.source.user_id,
                        str(route.get("agent_id") or ""),
                    )
                    self._user_app_map[map_key] = route.get("name", "")
                await self._message_queue.put(event)
            return web.Response(text="success", content_type="text/plain")
        except WeComCryptoError:
            return web.Response(status=400, text="invalid callback payload")
        except Exception:
            logger.exception("[WecomCallback] Error handling message")
            return web.Response(status=400, text="invalid callback payload")

    async def _poll_loop(self) -> None:
        """Drain the message queue and dispatch to the gateway runner."""
        while True:
            event = await self._message_queue.get()
            try:
                task = asyncio.create_task(self.handle_message(event))
                self._background_tasks.add(task)
                task.add_done_callback(self._background_tasks.discard)
            except Exception:
                logger.exception("[WecomCallback] Failed to enqueue event")

    # ------------------------------------------------------------------
    # XML / crypto helpers
    # ------------------------------------------------------------------

    def _decrypt_request(
        self, app: Dict[str, Any], body: str,
        msg_signature: str, timestamp: str, nonce: str,
    ) -> str:
        root = ET.fromstring(body)
        encrypt = root.findtext("Encrypt", default="")
        crypt = self._crypt_for_app(app)
        return crypt.decrypt(msg_signature, timestamp, nonce, encrypt).decode("utf-8")

    def _build_event(self, app: Dict[str, Any], xml_text: str) -> Optional[MessageEvent]:
        root = ET.fromstring(xml_text)
        msg_type = (root.findtext("MsgType") or "").lower()
        # Silently acknowledge lifecycle events.
        if msg_type == "event":
            event_name = (root.findtext("Event") or "").lower()
            if event_name in {"enter_agent", "subscribe"}:
                return None
        if msg_type not in {"text", "event"}:
            return None

        user_id = root.findtext("FromUserName", default="")
        corp_id = root.findtext("ToUserName", default=app.get("corp_id", ""))
        agent_id = str(app.get("agent_id", ""))
        scoped_chat_id = self._user_app_key(corp_id, user_id, agent_id)
        content = root.findtext("Content", default="").strip()
        if not content and msg_type == "event":
            content = "/start"
        msg_id = (
            root.findtext("MsgId")
            or f"{user_id}:{root.findtext('CreateTime', default='0')}"
        )
        source = self.build_source(
            chat_id=scoped_chat_id,
            chat_name=user_id,
            chat_type="dm",
            user_id=user_id,
            user_name=user_id,
        )
        return MessageEvent(
            text=content,
            message_type=MessageType.TEXT,
            source=source,
            raw_message=xml_text,
            message_id=msg_id,
        )

    def _crypt_for_app(self, app: Dict[str, Any]) -> WXBizMsgCrypt:
        return WXBizMsgCrypt(
            token=str(app.get("token") or ""),
            encoding_aes_key=str(app.get("encoding_aes_key") or ""),
            receive_id=str(app.get("corp_id") or ""),
        )

    def _get_app_by_name(self, name: Optional[str]) -> Optional[Dict[str, Any]]:
        if not name:
            return None
        for app in self._apps:
            if app.get("name") == name:
                return app
        return None

    # ------------------------------------------------------------------
    # Access-token management
    # ------------------------------------------------------------------

    async def _get_access_token(self, app: Dict[str, Any]) -> str:
        cached = self._access_tokens.get(app["name"])
        now = time.time()
        if cached and cached.get("expires_at", 0) > now + 60:
            return cached["token"]
        return await self._refresh_access_token(app)

    async def _refresh_access_token(self, app: Dict[str, Any]) -> str:
        resp = await self._http_client.get(
            "https://qyapi.weixin.qq.com/cgi-bin/gettoken",
            params={
                "corpid": app.get("corp_id"),
                "corpsecret": app.get("corp_secret"),
            },
        )
        data = resp.json()
        if data.get("errcode") != 0:
            raise RuntimeError(f"WeCom token refresh failed: {data}")
        token = data["access_token"]
        expires_in = int(data.get("expires_in", ACCESS_TOKEN_TTL_SECONDS))
        self._access_tokens[app["name"]] = {
            "token": token,
            "expires_at": time.time() + expires_in,
        }
        logger.info(
            "[WecomCallback] Token refreshed for app '%s' (corp=%s), expires in %ss",
            app.get("name", "default"),
            app.get("corp_id", ""),
            expires_in,
        )
        return token


async def _standalone_send(
    pconfig: PlatformConfig,
    chat_id: str,
    message: str,
    *,
    thread_id: Optional[str] = None,
    media_files=None,
    force_document: bool = False,
) -> Dict[str, Any]:
    """Send a WeCom callback message without a live gateway adapter.

    This is used by out-of-process callers such as ``hermes send`` when the
    gateway is not co-resident with the command process. The callback adapter
    still needs to obtain a fresh access token from WeCom, so this helper spins
    up a short-lived HTTP client, sends the message, and closes it again.
    """
    if media_files:
        return {"error": "WeCom callback standalone send does not support media attachments"}

    adapter = WecomCallbackAdapter(pconfig)
    try:
        if httpx is None:
            return {"error": "WeCom callback standalone send requires httpx"}

        from gateway.platforms._http_client_limits import platform_httpx_limits

        limits = platform_httpx_limits()
        if limits is not None:
            adapter._http_client = httpx.AsyncClient(timeout=20.0, limits=limits)
        else:
            adapter._http_client = httpx.AsyncClient(timeout=20.0)
        result = await adapter.send(
            chat_id=chat_id,
            content=message,
            metadata={"thread_id": thread_id} if thread_id else None,
        )
        if result.success:
            return {"success": True, "message_id": result.message_id}
        return {"error": result.error or "WeCom callback standalone send failed"}
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.debug("[WecomCallback] Standalone send failed", exc_info=True)
        return {"error": f"WeCom callback standalone send failed: {exc}"}
    finally:
        if adapter._http_client is not None:
            try:
                await adapter._http_client.aclose()
            except Exception:
                pass


platform_registry.register(
    PlatformEntry(
        name="wecom_callback",
        label="Wecom Callback",
        adapter_factory=lambda cfg: WecomCallbackAdapter(cfg),
        check_fn=check_wecom_callback_requirements,
        source="builtin",
        standalone_sender_fn=_standalone_send,
        install_hint="pip install aiohttp httpx",
    )
)
