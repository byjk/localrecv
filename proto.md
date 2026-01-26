# LocalSend Protocol Documentation

## Overview

LocalSend is a cross-platform file sharing protocol that enables secure communication between devices over a local network. The protocol uses a combination of UDP multicast for device discovery and HTTP/HTTPS for file transfer, with TLS encryption and cryptographic authentication.

## Protocol Version

Current protocol version: **2.1**

| Protocol Version | App Version |
|-----------------|-------------|
| 1.0             | 1.0.0 - 1.8.0 |
| 1.0, 2.0        | 1.9.0 - 1.14.0 |
| 1.0, 2.1        | 1.15.0+ |

## Default Configuration

- **Default Port**: 53317
- **Multicast Group**: 224.0.0.167
- **Multicast Port**: 53317
- **Discovery Timeout**: 500ms

## Device Types

- `mobile` - Mobile devices (Android, iOS)
- `desktop` - Desktop computers (Windows, macOS, Linux)
- `web` - Web browser interface
- `headless` - Headless devices
- `server` - Server devices

## Protocol Types

- `http` - Unencrypted HTTP (not recommended)
- `https` - Encrypted HTTPS with TLS (recommended)

---

## 1. Device Discovery (UDP Multicast)

### Multicast Announcement

Devices announce their presence by sending UDP multicast messages to `224.0.0.167:53317`.

### MulticastDto Structure

```json
{
  "alias": "Device Name",
  "version": "2.1",
  "deviceModel": "Device Model",
  "deviceType": "desktop",
  "fingerprint": "sha256.hash_base64.salt_base64.ed25519.signature_base64",
  "port": 53317,
  "protocol": "https",
  "download": true,
  "announcement": true,
  "announce": true
}
```

### Fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `alias` | string | Yes | Human-readable device name |
| `version` | string | No | Protocol version (format: major.minor) |
| `deviceModel` | string | No | Device model identifier |
| `deviceType` | enum | No | Device type (mobile, desktop, web, headless, server) |
| `fingerprint` | string | Yes | Cryptographic token for device identification |
| `port` | integer | No | HTTP server port |
| `protocol` | enum | No | Protocol type (http, https) |
| `download` | boolean | No | Whether device accepts downloads |
| `announcement` | boolean | No | v1 flag for announcement messages |
| `announce` | boolean | No | v2 flag for announcement messages |

### Discovery Flow

```mermaid
sequenceDiagram
    participant A as Device A
    participant M as Multicast Group
    participant B as Device B

    A->>M: Send MulticastDto (announcement=true)
    M->>B: Receive announcement
    B->>A: POST /api/localsend/v3/register (TCP)
    alt TCP fails
        B->>M: Send MulticastDto (announcement=false)
        M->>A: Receive response
    end
```

### Announcement Behavior

When a device receives a multicast message with `announcement: true`:
1. Parse the MulticastDto
2. Respond via TCP POST to `/api/localsend/v3/register` (preferred)
3. If TCP fails, respond via UDP multicast with `announcement: false`

---

## 2. HTTP/HTTPS API (v3)

### Base Path

All API endpoints are under: `/api/localsend/v3`

### Common Headers

- `Content-Type: application/json`

### Common Response

```json
{
  "status": 200,
  "body": { ... }
}
```

### Error Response

```json
{
  "status": 400,
  "body": {
    "message": "Error description"
  }
}
```

---

### 2.1 Nonce Exchange

**Endpoint**: `POST /api/localsend/v3/nonce`

**Purpose**: Exchange nonces for replay protection and cryptographic security.

**Request Body**:

```json
{
  "nonce": "base64_encoded_nonce"
}
```

**Response**:

```json
{
  "nonce": "base64_encoded_nonce"
}
```

**Nonce Requirements**:
- Length: 16-128 bytes
- Randomly generated
- Base64 encoded

**Security Notes**:
- Server validates received nonce (16-128 bytes)
- Server generates new nonce for client
- Both nonces are stored for later verification

---

### 2.2 Register

**Endpoint**: `POST /api/localsend/v3/register`

**Purpose**: Register device information and exchange device details.

**Request Body** (RegisterDto):

```json
{
  "alias": "Device Name",
  "version": "2.1",
  "deviceModel": "Device Model",
  "deviceType": "desktop",
  "fingerprint": "sha256.hash_base64.salt_base64.ed25519.signature_base64",
  "port": 53317,
  "protocol": "https",
  "download": true,
  "hasWebInterface": false
}
```

**Response** (RegisterResponseDto):

```json
{
  "alias": "Server Name",
  "version": "2.1",
  "deviceModel": "Server Model",
  "deviceType": "server",
  "fingerprint": "sha256.hash_base64.salt_base64.ed25519.signature_base64",
  "hasWebInterface": false
}
```

**Note**: Response does not include `port` and `protocol` as they are already known.

---

### 2.3 Prepare Upload

**Endpoint**: `POST /api/localsend/v3/prepare-upload`

**Purpose**: Prepare the server for receiving files and get a session ID.

**Request Body** (PrepareUploadRequestDto):

```json
{
  "info": {
    "alias": "Sender Name",
    "version": "2.1",
    "deviceModel": "Sender Model",
    "deviceType": "desktop",
    "fingerprint": "sha256.hash_base64.salt_base64.ed25519.signature_base64",
    "port": 53317,
    "protocol": "https",
    "download": true
  },
  "files": {
    "file1": {
      "id": "unique-file-id-1",
      "fileName": "document.pdf",
      "size": 1048576,
      "fileType": "application/pdf",
      "sha256": "optional_hash_value",
      "preview": "optional_preview_data",
      "metadata": {
        "modified": "2024-01-01T00:00:00Z",
        "accessed": "2024-01-01T00:00:00Z"
      }
    }
  }
}
```

**Response** (PrepareUploadResponseDto):

```json
{
  "sessionId": "unique-session-id",
  "files": {
    "file1": "/path/to/save/file1"
  }
}
```

**FileDto Fields**:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `id` | string | Yes | Unique file identifier |
| `fileName` | string | Yes | Original filename |
| `size` | integer | Yes | File size in bytes |
| `fileType` | string | Yes | MIME type |
| `sha256` | string | No | SHA-256 hash of file |
| `preview` | string | No | Base64 encoded preview |
| `metadata` | object | No | File metadata (modified, accessed) |

---

### 2.4 Upload File

**Endpoint**: `POST /api/localsend/v3/upload`

**Query Parameters**:
- `sessionId` - Session ID from prepare-upload
- `fileId` - File ID from prepare-upload
- `token` - Device token for authentication

**Request Body**: Binary file data

**Response**: 200 OK on success

**Example**:
```
POST /api/localsend/v3/upload?sessionId=abc123&fileId=file1&token=xyz789
Content-Type: application/octet-stream

[binary file data]
```

---

### 2.5 Cancel Upload

**Endpoint**: `POST /api/localsend/v3/cancel`

**Query Parameters**:
- `sessionId` - Session ID to cancel

**Response**: 200 OK on success

**Example**:
```
POST /api/localsend/v3/cancel?sessionId=abc123
```

---

## 3. Security

### 3.1 TLS/SSL

LocalSend uses HTTPS with self-generated certificates:
- Each device generates its own TLS certificate on startup
- Certificate contains device information
- Public key is extracted from certificate for identification

### 3.2 Fingerprint (Token)

The fingerprint is a cryptographic token that identifies a device:

**Format**: `{hash_method}.{hash_base64}.{salt_base64}.{sign_method}.{signature_base64}`

**Components**:
- `hash_method`: Always "sha256"
- `hash_base64`: SHA256 hash of `public_key_der + salt`
- `salt_base64`: Base64 encoded salt (8 bytes for timestamp-based, variable for nonce-based)
- `sign_method`: "ed25519" or "rsa-pss"
- `signature_base64`: Ed25519/RSA-PSS signature of the hash

**Token Generation (Timestamp-based)**:
```python
salt = unix_timestamp_bytes(8)  # 8 bytes, little-endian
hash = sha256(public_key_der + salt)
signature = ed25519_sign(hash, private_key)
token = f"sha256.{base64(hash)}.{base64(salt)}.ed25519.{base64(signature)}"
```

**Token Generation (Nonce-based)**:
```python
salt = nonce_bytes(16-128)  # Received from nonce exchange
hash = sha256(public_key_der + salt)
signature = ed25519_sign(hash, private_key)
token = f"sha256.{base64(hash)}.{base64(salt)}.ed25519.{base64(signature)}"
```

**Token Verification**:
1. Parse token into components
2. Verify hash method is "sha256"
3. Verify sign method matches expected
4. Decode salt and validate (timestamp < 1 hour old, or matches nonce)
5. Recompute hash from public_key_der + salt
6. Verify hash matches
7. Verify signature with public key

### 3.3 Nonce Exchange

Purpose: Prevent replay attacks

Flow:
1. Client generates random nonce (16-128 bytes)
2. Client sends nonce to server via `/api/localsend/v3/nonce`
3. Server validates nonce length
4. Server stores received nonce
5. Server generates new nonce
6. Server returns new nonce to client
7. Client stores received nonce

Both nonces are used in subsequent token generation for authentication.

---

## 4. File Transfer Flow

```mermaid
sequenceDiagram
    participant S as Sender
    participant R as Receiver

    S->>R: POST /api/localsend/v3/nonce
    R->>S: Return nonce

    S->>R: POST /api/localsend/v3/prepare-upload
    Note over S,R: Include file info
    R->>S: Return sessionId and file paths

    loop For each file
        S->>R: POST /api/localsend/v3/upload?sessionId=...&fileId=...&token=...
        Note over S,R: Binary file data
        R->>S: 200 OK
    end
```

---

## 5. Legacy API (v2)

The v2 API is deprecated but may still be supported by some implementations.

**Endpoints**:
- `POST /api/localsend/v2/register`
- `POST /api/localsend/v2/prepare-upload`
- `POST /api/localsend/v2/upload`
- `POST /api/localsend/v2/cancel`

v2 does not include nonce exchange and uses a simpler fingerprint format.

---

## 6. WebRTC Signaling (Optional)

Some implementations support WebRTC for direct peer-to-peer file transfer.

**Signaling Server**: WebSocket endpoint at `/v1/ws`

**Connection**:
- Client sends `PeerRegisterDto` base64 encoded as query parameter `d`

**Messages**:
- `WsClientMessage::Update` - Update device info
- `WsClientMessage::Offer` - WebRTC SDP offer
- `WsClientMessage::Answer` - WebRTC SDP answer

**Server Messages**:
- `WsServerMessage::Hello` - Welcome with peer list
- `WsServerMessage::Join` - New peer joined
- `WsServerMessage::Left` - Peer left
- `WsServerMessage::Update` - Peer info updated
- `WsServerMessage::Offer` - Forward SDP offer
- `WsServerMessage::Answer` - Forward SDP answer
- `WsServerMessage::Error` - Error occurred

---

## 7. Implementation Notes

### Server Startup

1. Generate Ed25519 key pair
2. Generate self-signed TLS certificate
3. Compute fingerprint (timestamp-based)
4. Start UDP multicast listener on 224.0.0.167:53317
5. Start HTTP/HTTPS server on 0.0.0.0:53317
6. Send multicast announcement (3 times: 100ms, 500ms, 2000ms delays)

### Device Identification

Devices are identified by:
- IP address (for HTTP mode)
- Certificate public key (for HTTPS mode) - extracted from TLS handshake

### Network Requirements

- Allow inbound/outbound TCP and UDP on port 53317
- Disable AP isolation on router
- Configure network as "private" on Windows

---

## 8. Example Implementations

### Minimal Server Response (Register)

```python
{
    "alias": "My Python Server",
    "version": "2.1",
    "deviceModel": "Python Script",
    "deviceType": "server",
    "fingerprint": "sha256.abc123.def456.ed25519.ghi789",
    "hasWebInterface": False
}
```

### Prepare Upload Response

```python
{
    "sessionId": "session-uuid-1234",
    "files": {
        "file-id-1": "received_document.pdf",
        "file-id-2": "received_image.png"
    }
}
```

---

## 9. References

- Official LocalSend: https://localsend.org
- Protocol Repository: https://github.com/localsend/protocol
- GitHub: https://github.com/localsend/localsend
