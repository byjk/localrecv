#!/usr/bin/env python3
"""
LocalRecv - LocalSend Protocol Server in Python

A console script that implements the LocalSend protocol to receive files
automatically over the local network.

Usage:
    python localrecv.py [--name DEVICE_NAME] [--output-dir DIR] [--verbose]

Example:
    python localrecv.py --name "My Server" --output-dir ~/Downloads
"""

import argparse
import asyncio
import base64
import hashlib
import ipaddress
import json
import logging
import os
import socket
import ssl
import struct
import tempfile
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Dict, Optional, Set

from aiohttp import web
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID

# Constants
DEFAULT_PORT = 53317
MULTICAST_GROUP = "224.0.0.167"
MULTICAST_PORT = 53317
PROTOCOL_VERSION = "2.1"
DEVICE_TYPE = "server"
DEVICE_MODEL = "Python LocalRecv"
HAS_WEB_INTERFACE = False
DOWNLOAD_ENABLED = True

# Name generation arrays
COLOR_NAMES = [
    "Crimson",
    "Turquoise",
    "Lavender",
    "Emerald",
    "Amber",
    "Indigo",
    "Coral",
    "Silver",
    "Maroon",
    "Navy blue"
]

POKEMON_NAMES = [
    "Flametrix",
    "Aquarion",
    "Thornyte",
    "Voltiger",
    "Shadowisk",
    "Lumishell",
    "Frostail",
    "Terraclaw",
    "Mistwing",
    "Sparkodon"
]

# Setup logging
logger = logging.getLogger(__name__)
logger.setLevel(logging.WARNING)  # Default: only warnings and errors
handler = logging.StreamHandler()
handler.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s", datefmt="%Y-%m-%d %H:%M:%S"))
logger.addHandler(handler)


class CryptoUtils:
    """Cryptographic utilities for LocalSend protocol."""

    @staticmethod
    def generate_ed25519_keypair() -> tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey]:
        """Generate Ed25519 key pair."""
        private_key = ed25519.Ed25519PrivateKey.generate()
        public_key = private_key.public_key()
        return private_key, public_key

    @staticmethod
    def private_key_to_pem(private_key: ed25519.Ed25519PrivateKey) -> str:
        """Export private key to PEM format."""
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        return pem.decode("utf-8")

    @staticmethod
    def public_key_to_pem(public_key: ed25519.Ed25519PublicKey) -> str:
        """Export public key to PEM format."""
        pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return pem.decode("utf-8")

    @staticmethod
    def public_key_to_der(public_key: ed25519.Ed25519PublicKey) -> bytes:
        """Export public key to DER format."""
        return public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    @staticmethod
    def generate_self_signed_cert(
        private_key: ed25519.Ed25519PrivateKey,
        public_key: ed25519.Ed25519PublicKey,
        ip_addresses: list[str],
        common_name: str,
    ) -> tuple[str, str]:
        """
        Generate self-signed certificate for given IP addresses.

        Returns: (cert_pem, private_key_pem)
        """
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, common_name),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "LocalRecv"),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Device"),
            ]
        )

        # Build SAN (Subject Alternative Names) extension
        san_names = [x509.DNSName(common_name)]
        for ip in ip_addresses:
            try:
                san_names.append(x509.IPAddress(ipaddress.ip_address(ip)))
            except ValueError:
                pass

        cert_builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC))
            .not_valid_after(datetime.now(UTC) + timedelta(days=365))
            .add_extension(
                x509.SubjectAlternativeName(san_names),
                critical=False,
            )
        )

        # Sign certificate with Ed25519 (hash must be None for Ed25519)
        certificate = cert_builder.sign(private_key, None, default_backend())

        cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode("utf-8")
        key_pem = CryptoUtils.private_key_to_pem(private_key)

        return cert_pem, key_pem

    @staticmethod
    def generate_fingerprint(
        public_key: ed25519.Ed25519PublicKey,
        private_key: ed25519.Ed25519PrivateKey,
        salt: bytes,
    ) -> str:
        """
        Generate fingerprint token.

        Format: sha256.{hash_base64}.{salt_base64}.ed25519.{signature_base64}
        """
        public_key_der = CryptoUtils.public_key_to_der(public_key)
        hash_input = public_key_der + salt
        hash_bytes = hashlib.sha256(hash_input).digest()

        signature = private_key.sign(hash_bytes)

        hash_b64 = base64.b64encode(hash_bytes).decode("utf-8")
        salt_b64 = base64.b64encode(salt).decode("utf-8")
        signature_b64 = base64.b64encode(signature).decode("utf-8")

        return f"sha256.{hash_b64}.{salt_b64}.ed25519.{signature_b64}"

    @staticmethod
    def generate_timestamp_fingerprint(
        public_key: ed25519.Ed25519PublicKey,
        private_key: ed25519.Ed25519PrivateKey,
    ) -> str:
        """Generate fingerprint with timestamp-based salt (8 bytes, little-endian)."""
        timestamp = int(time.time())
        salt = struct.pack("<Q", timestamp)
        return CryptoUtils.generate_fingerprint(public_key, private_key, salt)

    @staticmethod
    def generate_nonce() -> str:
        """Generate random nonce (32 bytes)."""
        nonce = os.urandom(32)
        return base64.b64encode(nonce).decode("utf-8")

    @staticmethod
    def validate_nonce(nonce_b64: str) -> bool:
        """Validate nonce length (16-128 bytes after base64 decode)."""
        try:
            nonce = base64.b64decode(nonce_b64)
            return 16 <= len(nonce) <= 128
        except Exception:
            return False


class NetworkUtils:
    """Network utilities for interface discovery."""

    @staticmethod
    def get_local_ips() -> Set[str]:
        """
        Get all local IP addresses, filtering out VPN, virtual, and loopback interfaces.
        Returns only IPs from physical network interfaces suitable for multicast.
        """
        ips: Set[str] = set()
        
        # Prefixes to exclude (only truly problematic ones)
        # Note: We allow 10.x.x.x and 172.16.x.x as they are common home network ranges
        excluded_prefixes = {
            "127.",           # Loopback
            "169.254.",       # Link-local (APIPA)
            "172.17.",        # Docker default bridge
            "172.18.",        # Docker custom bridge
            "172.19.",        # Docker custom bridge
            "172.20.",        # Docker custom bridge
            "172.21.",        # Docker custom bridge
            "172.22.",        # Docker custom bridge
            "172.23.",        # Docker custom bridge
            "172.24.",        # Docker custom bridge
            "172.25.",        # Docker custom bridge
            "172.26.",        # Docker custom bridge
            "172.27.",        # Docker custom bridge
            "172.28.",        # Docker custom bridge
            "172.29.",        # Docker custom bridge
            "172.30.",        # Docker custom bridge
            "172.31.",        # Docker/VPN range
        }
        
        try:
            # Get hostname and resolve it
            hostname = socket.gethostname()
            addrinfos = socket.getaddrinfo(hostname, None)

            for addrinfo in addrinfos:
                ip = addrinfo[4][0]
                # Filter out IPv6 link-local and loopback
                if ":" in ip:
                    if ip.startswith("fe80:") or ip == "::1":
                        continue
                else:
                    # Skip excluded prefixes
                    if any(ip.startswith(prefix) for prefix in excluded_prefixes):
                        continue
                ips.add(ip)

            # Also try to get from socket directly (gets the primary interface IP)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                # Doesn't need to be reachable
                s.connect(("8.8.8.8", 80))
                primary_ip = s.getsockname()[0]
                # Only add if not in excluded prefixes
                if not any(primary_ip.startswith(prefix) for prefix in excluded_prefixes):
                    ips.add(primary_ip)
            except Exception:
                pass
            finally:
                s.close()

        except Exception as e:
            logger.warning(f"Error getting local IPs: {e}")

        return ips


class LocalSendServer:
    """LocalSend protocol server implementation."""

    @staticmethod
    def sanitize_filename(filename: str) -> str:
        """
        Sanitize filename to prevent path traversal attacks.
        
        Removes any directory components and ensures the filename
        is safe to use within the save directory.
        
        Args:
            filename: The filename to sanitize
            
        Returns:
            A safe filename containing only the basename
        """
        # Get only the basename, removing any path components
        safe_name = os.path.basename(filename)
        
        # If basename is empty after sanitization, use a default
        if not safe_name or safe_name in ('.', '..'):
            safe_name = f"file_{uuid.uuid4().hex[:8]}"
        
        # Additional check: ensure no path traversal characters remain
        if '..' in safe_name or '/' in safe_name or '\\' in safe_name:
            safe_name = f"file_{uuid.uuid4().hex[:8]}"
        
        return safe_name

    def __init__(self, name: str = "localrecv", port: int = DEFAULT_PORT, output_dir: Optional[str] = None):
        self.name = name
        self.port = port
        self.local_ips: Set[str] = set()
        self.private_key: Optional[ed25519.Ed25519PrivateKey] = None
        self.public_key: Optional[ed25519.Ed25519PublicKey] = None
        self.fingerprint: str = ""
        self.cert_pem: str = ""
        self.key_pem: str = ""

        # Nonce storage (client identifier -> nonce)
        self.received_nonces: Dict[str, str] = {}
        self.generated_nonces: Dict[str, str] = {}

        # Session storage (session_id -> session data)
        self.sessions: Dict[str, Dict[str, Any]] = {}

        # Running state
        self.running = True

        # Save directory (use specified output_dir or current working directory)
        if output_dir:
            self.save_dir = Path(output_dir).expanduser().resolve()
        else:
            self.save_dir = Path.cwd()

        # Ensure the save directory exists
        self.save_dir.mkdir(parents=True, exist_ok=True)

        # Multicast socket tracking for proper cleanup
        self.multicast_socket: Optional[socket.socket] = None
        self.joined_multicast_groups: list[tuple[str, int]] = []  # List of (ip, interface_ip) tuples

    def initialize_crypto(self):
        """Initialize cryptographic keys and certificates."""
        logger.info("Generating cryptographic keys...")
        self.private_key, self.public_key = CryptoUtils.generate_ed25519_keypair()
        self.fingerprint = CryptoUtils.generate_timestamp_fingerprint(
            self.public_key, self.private_key
        )
        logger.info(f"Fingerprint: {self.fingerprint[:50]}...")

    def initialize_certificates(self):
        """Generate self-signed certificates for all local IPs."""
        self.local_ips = NetworkUtils.get_local_ips()
        if not self.local_ips:
            logger.warning("No local IPs found, using 0.0.0.0")
            self.local_ips = {"0.0.0.0"}

        logger.info(f"Local IPs: {', '.join(self.local_ips)}")

        # Generate certificate with all local IPs in SAN
        self.cert_pem, self.key_pem = CryptoUtils.generate_self_signed_cert(
            self.private_key,
            self.public_key,
            list(self.local_ips),
            self.name,
        )
        logger.info("Self-signed certificate generated")

    def get_register_response(self) -> Dict[str, Any]:
        """Get register response DTO."""
        return {
            "alias": self.name,
            "version": PROTOCOL_VERSION,
            "deviceModel": DEVICE_MODEL,
            "deviceType": DEVICE_TYPE,
            "fingerprint": self.fingerprint,
            "hasWebInterface": HAS_WEB_INTERFACE,
        }

    def get_multicast_dto(self, announcement: bool = True) -> Dict[str, Any]:
        """Get multicast DTO."""
        return {
            "alias": self.name,
            "version": PROTOCOL_VERSION,
            "deviceModel": DEVICE_MODEL,
            "deviceType": DEVICE_TYPE,
            "fingerprint": self.fingerprint,
            "port": self.port,
            "protocol": "https",
            "download": DOWNLOAD_ENABLED,
            "announcement": announcement,
            "announce": announcement,
        }

    def get_client_identifier(self, request: web.Request) -> str:
        """Get client identifier from request."""
        # For HTTPS, extract from peer certificate
        if request.transport.get_extra_info("sslcontext"):
            peer_cert = request.transport.get_extra_info("peercert")
            if peer_cert:
                # Extract public key from certificate
                try:
                    cert_der = ssl.PEM_cert_to_DER_cert(peer_cert)
                    cert = x509.load_der_x509_certificate(cert_der, default_backend())
                    public_key_der = cert.public_key().public_bytes(
                        encoding=serialization.Encoding.DER,
                        format=serialization.PublicFormat.SubjectPublicKeyInfo,
                    )
                    return base64.b64encode(public_key_der).decode("utf-8")
                except Exception as e:
                    logger.debug(f"Could not extract public key from cert: {e}")

        # Fallback to IP address
        peername = request.transport.get_extra_info("peername")
        if peername:
            return peername[0]
        return "unknown"

    # HTTP Handlers

    async def handle_nonce(self, request: web.Request) -> web.Response:
        """Handle nonce exchange endpoint."""
        try:
            data = await request.json()
            client_nonce = data.get("nonce", "")

            if not CryptoUtils.validate_nonce(client_nonce):
                logger.warning(f"Invalid nonce received from {request.remote}")
                return web.json_response(
                    {"message": "Invalid nonce"}, status=400
                )

            client_id = self.get_client_identifier(request)

            # Store received nonce
            self.received_nonces[client_id] = client_nonce

            # Generate new nonce for client
            new_nonce = CryptoUtils.generate_nonce()
            self.generated_nonces[client_id] = new_nonce

            logger.info(f"Nonce exchange with {client_id}")

            return web.json_response({"nonce": new_nonce})

        except Exception as e:
            logger.error(f"Error in nonce handler: {e}")
            return web.json_response({"message": str(e)}, status=400)

    async def handle_info(self, request: web.Request) -> web.Response:
        """Handle info endpoint (GET request for server discovery)."""
        try:
            logger.info(f"Info request from {request.remote}")
            return web.json_response(self.get_register_response())

        except Exception as e:
            logger.error(f"Error in info handler: {e}")
            return web.json_response({"message": str(e)}, status=500)

    async def handle_register(self, request: web.Request) -> web.Response:
        """Handle register endpoint."""
        try:
            data = await request.json()
            logger.info(f"Register request from: {data.get('alias', 'unknown')}")

            return web.json_response(self.get_register_response())

        except Exception as e:
            logger.error(f"Error in register handler: {e}")
            return web.json_response({"message": str(e)}, status=400)

    async def handle_prepare_upload(self, request: web.Request) -> web.Response:
        """Handle prepare-upload endpoint."""
        try:
            data = await request.json()
            info = data.get("info", {})
            files = data.get("files", {})

            logger.info(
                f"Prepare upload from {info.get('alias', 'unknown')} with {len(files)} file(s)"
            )

            # Generate session ID
            session_id = str(uuid.uuid4())

            # Prepare file paths
            file_paths = {}
            for file_id, file_info in files.items():
                file_name = self.sanitize_filename(file_info.get("fileName", f"file_{file_id}"))
                file_paths[file_id] = file_name

            # Store session data
            self.sessions[session_id] = {
                "info": info,
                "files": files,
                "file_paths": file_paths,
                "created_at": time.time(),
            }

            logger.info(f"Session {session_id} prepared for {len(files)} file(s)")

            return web.json_response(
                {"sessionId": session_id, "files": file_paths}
            )

        except Exception as e:
            logger.error(f"Error in prepare-upload handler: {e}")
            return web.json_response({"message": str(e)}, status=400)

    async def handle_upload(self, request: web.Request) -> web.Response:
        """Handle file upload endpoint."""
        try:
            session_id = request.query.get("sessionId")
            file_id = request.query.get("fileId")

            if not session_id or not file_id:
                return web.json_response(
                    {"message": "Missing sessionId or fileId"}, status=400
                )

            if session_id not in self.sessions:
                return web.json_response({"message": "Invalid session"}, status=400)

            session = self.sessions[session_id]
            files = session["files"]
            file_paths = session["file_paths"]

            if file_id not in files:
                return web.json_response({"message": "Invalid file ID"}, status=400)

            file_info = files[file_id]
            file_name = file_paths[file_id]
            expected_size = file_info.get("size", 0)

            # Read file data
            reader = request.content
            file_data = await reader.read()

            actual_size = len(file_data)

            if expected_size > 0 and actual_size != expected_size:
                logger.warning(
                    f"File size mismatch for {file_name}: expected {expected_size}, got {actual_size}"
                )

            # Save file
            file_path = self.save_dir / file_name
            
            # Final security check: ensure the resolved path is within save_dir
            try:
                resolved_path = file_path.resolve()
                resolved_save_dir = self.save_dir.resolve()
                
                # Check if the resolved path starts with the save directory
                if not str(resolved_path).startswith(str(resolved_save_dir)):
                    logger.warning(
                        f"Path traversal attempt detected: {file_name} -> {resolved_path}"
                    )
                    return web.json_response(
                        {"message": "Invalid file path"}, status=400
                    )
            except Exception as e:
                logger.error(f"Error resolving file path: {e}")
                return web.json_response(
                    {"message": "Invalid file path"}, status=400
                )
            
            with open(file_path, "wb") as f:
                f.write(file_data)

            print(f"Received file: {file_name} ({actual_size} bytes)")

            # Clean up session if all files uploaded
            # For simplicity, we keep the session for now

            return web.Response(status=200)

        except Exception as e:
            logger.error(f"Error in upload handler: {e}")
            return web.json_response({"message": str(e)}, status=500)

    async def handle_cancel(self, request: web.Request) -> web.Response:
        """Handle cancel endpoint."""
        try:
            session_id = request.query.get("sessionId")

            if session_id and session_id in self.sessions:
                logger.info(f"Session {session_id} cancelled")
                del self.sessions[session_id]

            return web.Response(status=200)

        except Exception as e:
            logger.error(f"Error in cancel handler: {e}")
            return web.json_response({"message": str(e)}, status=400)

    # UDP Multicast

    async def multicast_listener(self):
        """Listen for UDP multicast messages."""
        logger.info(f"Starting UDP multicast listener on {MULTICAST_GROUP}:{MULTICAST_PORT}")

        # Create UDP socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        # Bind to multicast port
        try:
            sock.bind(("", MULTICAST_PORT))
        except OSError as e:
            logger.error(f"Failed to bind to UDP port {MULTICAST_PORT}: {e}")
            return

        # Join multicast group on all valid interfaces
        # This allows the server to receive multicast from any local network
        if self.local_ips:
            for ip in self.local_ips:
                try:
                    mreq = struct.pack(
                        "4sl",
                        socket.inet_aton(MULTICAST_GROUP),
                        socket.inet_aton(ip),  # ← Use specific interface IP
                    )
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                    self.joined_multicast_groups.append((MULTICAST_GROUP, ip))
                    logger.info(f"Joined multicast group {MULTICAST_GROUP} on {ip}")
                except Exception as e:
                    logger.debug(f"Could not join multicast group on {ip}: {e}")
        else:
            logger.warning("No local IPs available for multicast group join")

        sock.setblocking(False)

        # Store socket reference for cleanup
        self.multicast_socket = sock

        logger.info("UDP multicast listener started")

        try:
            while self.running:
                try:
                    # Use asyncio to wait for data
                    data, addr = await asyncio.get_event_loop().sock_recvfrom(sock, 65535)

                    try:
                        dto = json.loads(data.decode("utf-8"))

                        # Ignore our own announcements
                        if dto.get("fingerprint") == self.fingerprint:
                            continue

                        # Check if this is an announcement
                        is_announcement = dto.get("announcement") or dto.get("announce")

                        if is_announcement:
                            logger.debug(
                                f"Received announcement from {dto.get('alias', 'unknown')} at {addr[0]}"
                            )
                            # Respond via multicast as fallback
                            await self.send_multicast_response(addr[0])

                    except (json.JSONDecodeError, UnicodeDecodeError) as e:
                        logger.debug(f"Could not parse multicast message: {e}")

                except asyncio.CancelledError:
                    break
                except Exception as e:
                    logger.error(f"Error in multicast listener: {e}")
        finally:
            # Leave all multicast groups before closing socket
            self._leave_multicast_groups(sock)
            sock.close()
            self.multicast_socket = None
            logger.info("UDP multicast listener stopped")

    def _leave_multicast_groups(self, sock: socket.socket):
        """Leave all joined multicast groups to prevent routing table pollution."""
        for group_addr, interface_ip in self.joined_multicast_groups:
            try:
                mreq = struct.pack(
                    "4sl",
                    socket.inet_aton(group_addr),
                    socket.inet_aton(interface_ip),  # ← Use the specific interface IP
                )
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_DROP_MEMBERSHIP, mreq)
                logger.debug(f"Left multicast group {group_addr}")
            except Exception as e:
                logger.warning(f"Could not leave multicast group {group_addr}: {e}")
        self.joined_multicast_groups.clear()

    async def send_multicast_response(self, target_ip: str):
        """Send multicast response to target."""
        sock = None
        try:
            dto = self.get_multicast_dto(announcement=False)
            data = json.dumps(dto).encode("utf-8")

            # Create socket for sending
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            sock.sendto(data, (MULTICAST_GROUP, MULTICAST_PORT))

            logger.debug(f"Sent multicast response to {target_ip}")

        except Exception as e:
            logger.debug(f"Could not send multicast response: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass

    async def send_announcements(self):
        """Send multicast announcements periodically."""
        logger.info("Sending multicast announcements...")

        dto = self.get_multicast_dto(announcement=True)
        data = json.dumps(dto).encode("utf-8")

        # Send announcements at different intervals
        delays = [0.1, 0.5, 2.0]  # seconds

        for delay in delays:
            if not self.running:
                break

            await asyncio.sleep(delay)

            sock = None
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
                sock.sendto(data, (MULTICAST_GROUP, MULTICAST_PORT))

                logger.info(f"Announcement sent (delay: {delay}s)")

            except Exception as e:
                logger.warning(f"Could not send announcement: {e}")
            finally:
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass

    # Main Server

    @web.middleware
    async def logging_middleware(self, request: web.Request, handler):
        """Middleware to log all incoming requests."""
        client_ip = request.remote
        path = request.path
        method = request.method
        logger.info(f"Incoming request: {method} {path} from {client_ip}")
        try:
            response = await handler(request)
            logger.info(f"Response: {response.status} for {method} {path} from {client_ip}")
            return response
        except Exception as e:
            logger.error(f"Error handling {method} {path} from {client_ip}: {e}")
            raise

    async def start_http_server(self):
        """Start HTTPS server."""
        app = web.Application(middlewares=[self.logging_middleware])

        # API routes - v3 (current version)
        app.router.add_get("/api/localsend/v3/info", self.handle_info)
        app.router.add_post("/api/localsend/v3/nonce", self.handle_nonce)
        app.router.add_post("/api/localsend/v3/register", self.handle_register)
        app.router.add_post(
            "/api/localsend/v3/prepare-upload", self.handle_prepare_upload
        )
        app.router.add_post("/api/localsend/v3/upload", self.handle_upload)
        app.router.add_post("/api/localsend/v3/cancel", self.handle_cancel)

        # API routes - v2 (legacy, for backward compatibility)
        app.router.add_get("/api/localsend/v2/info", self.handle_info)
        app.router.add_post("/api/localsend/v2/register", self.handle_register)
        app.router.add_post(
            "/api/localsend/v2/prepare-upload", self.handle_prepare_upload
        )
        app.router.add_post("/api/localsend/v2/upload", self.handle_upload)
        app.router.add_post("/api/localsend/v2/cancel", self.handle_cancel)

        # API routes - v1 (legacy, for backward compatibility)
        app.router.add_get("/api/localsend/v1/info", self.handle_info)
        app.router.add_post("/api/localsend/v1/register", self.handle_register)
        app.router.add_post(
            "/api/localsend/v1/prepare-upload", self.handle_prepare_upload
        )
        app.router.add_post("/api/localsend/v1/upload", self.handle_upload)
        app.router.add_post("/api/localsend/v1/cancel", self.handle_cancel)

        # Create SSL context
        # Write certificates to temporary files for SSL context
        cert_file = None
        key_file = None
        try:
            with tempfile.NamedTemporaryFile(mode='w', suffix='.pem', delete=False) as f:
                f.write(self.cert_pem)
                cert_file = f.name
            with tempfile.NamedTemporaryFile(mode='w', suffix='.pem', delete=False) as f:
                f.write(self.key_pem)
                key_file = f.name

            ssl_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            ssl_context.load_cert_chain(
                certfile=cert_file,
                keyfile=key_file,
            )
            logger.info("SSL context created successfully")
        except Exception as e:
            logger.error(f"Failed to create SSL context: {e}")
            # Clean up temp files
            if cert_file and os.path.exists(cert_file):
                os.unlink(cert_file)
            if key_file and os.path.exists(key_file):
                os.unlink(key_file)
            raise

        try:
            runner = web.AppRunner(app)
            await runner.setup()

            site = web.TCPSite(
                runner, "0.0.0.0", self.port, ssl_context=ssl_context
            )
            await site.start()

            logger.info(f"HTTPS server started on 0.0.0.0:{self.port}")
            logger.info(f"Local IPs for certificate: {', '.join(self.local_ips)}")
            logger.info(f"Certificate SAN includes: {self.local_ips}")
            print(f"Device name: {self.name}")
            print(f"Files will be saved to: {self.save_dir}")
        except Exception as e:
            logger.error(f"Failed to start HTTPS server: {e}")
            raise

    async def run(self):
        """Run the server."""
        # Initialize crypto and certificates
        self.initialize_crypto()
        self.initialize_certificates()

        # Start tasks
        tasks = [
            asyncio.create_task(self.start_http_server()),
            asyncio.create_task(self.multicast_listener()),
            asyncio.create_task(self.send_announcements()),
        ]

        try:
            # Wait for shutdown signal
            while self.running:
                await asyncio.sleep(1)
        except asyncio.CancelledError:
            pass
        finally:
            # Ensure running flag is set to False
            self.running = False
            
            # Cancel all tasks
            for task in tasks:
                task.cancel()

            # Wait for tasks to complete
            await asyncio.gather(*tasks, return_exceptions=True)

            # Final cleanup of multicast socket if still open
            if self.multicast_socket:
                try:
                    self._leave_multicast_groups(self.multicast_socket)
                    self.multicast_socket.close()
                    self.multicast_socket = None
                except Exception as e:
                    logger.warning(f"Error during final socket cleanup: {e}")

            logger.info("Server stopped")


def generate_default_name() -> str:
    """Generate a random default name from color and pokemon names."""
    import random
    color = random.choice(COLOR_NAMES)
    pokemon = random.choice(POKEMON_NAMES)
    return f"{color} {pokemon}"


async def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="LocalRecv - LocalSend Protocol Server"
    )
    parser.add_argument(
        "--name",
        default=generate_default_name(),
        help="Device name to announce on network",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose output (show all INFO level logs)",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        default=None,
        help="Output directory for saving received files (default: current directory)",
    )

    args = parser.parse_args()

    # Set logging level based on verbose flag
    if args.verbose:
        logger.setLevel(logging.INFO)
    else:
        logger.setLevel(logging.WARNING)

    server = LocalSendServer(name=args.name, output_dir=args.output_dir)

    # Setup signal handlers for graceful shutdown
    def signal_handler():
        logger.info("Shutting down...")
        server.running = False

    import signal

    loop = asyncio.get_event_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, signal_handler)

    try:
        await server.run()
    except KeyboardInterrupt:
        signal_handler()
    finally:
        # Clean up signal handlers
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.remove_signal_handler(sig)


if __name__ == "__main__":
    asyncio.run(main())
