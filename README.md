<h1 align="center">Flutter IoT Shield</h1>

<p align="center">
  <b>A security layer for Flutter apps that talk to BLE devices: X25519 key exchange, AES-256-GCM packets, replay protection, X.509 attestation, firmware verification and anomaly monitoring.</b>
</p>

<p align="center">
  <a href="https://pub.dev/packages/flutter_iot_shield"><img src="https://img.shields.io/pub/v/flutter_iot_shield?logo=dart&label=pub.dev" alt="pub version"></a>
  <a href="https://pub.dev/packages/flutter_iot_shield/score"><img src="https://img.shields.io/pub/points/flutter_iot_shield?logo=dart&label=pub%20points" alt="pub points"></a>
  <img src="https://img.shields.io/badge/Flutter-%3E%3D3.10-02569B?logo=flutter&logoColor=white" alt="Flutter >=3.10">
  <img src="https://img.shields.io/badge/Dart-%3E%3D3.0-0175C2?logo=dart&logoColor=white" alt="Dart >=3.0">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/Syf-Almjd/flutter_iot_shield" alt="License"></a>
  <img src="https://img.shields.io/github/last-commit/Syf-Almjd/flutter_iot_shield" alt="Last commit">
  <a href="https://github.com/Syf-Almjd/flutter_iot_shield/stargazers"><img src="https://img.shields.io/github/stars/Syf-Almjd/flutter_iot_shield?style=flat&logo=github" alt="Stars"></a>
</p>

---

## What it does

`flutter_iot_shield` ([pub.dev](https://pub.dev/packages/flutter_iot_shield)) gives a Flutter app that pairs with BLE smart devices (for example wearables) a ready-made set of security primitives, exposed through a single `IoTShield` singleton. It handles the app side of the problem: deciding whether a device can be trusted, establishing an encrypted session, protecting packets against replay, validating telemetry and firmware, and surfacing security events to your UI.

```dart
import 'package:flutter_iot_shield/flutter_iot_shield.dart';
```

## Features

| Capability | Where | Notes |
| --- | --- | --- |
| Key exchange and session keys | `SessionKeyManager`, `CryptoProvider` | X25519 ECDH, optional periodic key rotation (`sessionKeyRotation`) |
| Packet encryption | `SecurePacketEncryptor`, `IoTShield.encrypt` / `decrypt` | AES-256-GCM with 12-byte nonces, sequence numbers and MAC |
| Replay protection | `ReplayProtection` | Sliding-window sequence tracking, throws `ReplayAttackException` |
| Device identity | `DeviceAttestationManager`, `X509Certificate` | X.509 certificate parsing and challenge-response check |
| Device trust | `DeviceFingerprint`, `TrustManager`, `TrustLevel` | `trusted`, `firmwareChanged`, `suspicious` assessment before pairing |
| Secure pairing | `SecurePairingManager` | Pair-code validation and session establishment |
| Firmware verification | `FirmwareVerifier` | Package manifest check, anti-downgrade (anti-rollback) and Ed25519 signature verification |
| Telemetry validation | `HealthDataValidator`, `ChannelSanitizer` | Configurable ranges for heart rate, SpO2, HRV, stress and temperature; platform-channel input sanitization |
| Secure storage | `SecureDeviceStorage`, `SecureKeyStore` | Device identities stored via `flutter_secure_storage`, double-encrypted with `dart_secure` |
| Monitoring | `AnomalyDetector`, `SecurityEventBus` | Reconnection storms, device switching and scan-rate alerts on a `securityEvents` stream |

## Installation

```yaml
dependencies:
  flutter_iot_shield: ^1.2.2
```

```bash
flutter pub get
```

Requires Dart `>=3.0.0 <4.0.0` and Flutter `>=3.10.0`.

## Architecture

```mermaid
flowchart TD
    App["Consuming Flutter app"] <-->|"calls and security events"| Shield["IoTShield singleton"]

    subgraph Layer["Security layer (lib/src)"]
        Shield <--> Session["Secure session and pairing"]
        Shield <--> Anomaly["Anomaly detector and event bus"]
        Shield <--> Storage["Secure device storage and key store"]
        Shield <--> Validation["Health data validator and channel sanitizer"]
        Shield <--> Attest["Device attestation (X.509) and trust manager"]
        Shield <--> Firmware["Firmware verifier (Ed25519, anti-rollback)"]
        Session <--> Crypto["Crypto provider: X25519 + AES-256-GCM"]
        Session <--> Replay["Replay protection: sliding window"]
    end

    App <-->|"BLE transport (your code)"| Device["BLE smart device"]
```

Pairing and encrypted messaging:

```mermaid
sequenceDiagram
    participant App as Flutter app
    participant S as IoTShield
    participant D as BLE device
    App->>S: verifyDevice(deviceId, deviceInfo)
    S-->>App: TrustLevel
    App->>D: send challenge nonce
    D-->>App: public key, certificate, signature
    App->>S: pairDevice(...)
    S->>S: verify X.509 and signature, derive session key (X25519)
    S-->>App: SecureSession
    App->>S: encrypt(payload, deviceId, command, sequence)
    S-->>App: SecurePacket (AES-256-GCM)
    D-->>App: SecurePacket
    App->>S: decrypt(packet, deviceId)
    S->>S: replay window check, authenticate and decrypt
    S-->>App: plaintext or ReplayAttackException
```

### Project structure

```text
lib/
├── flutter_iot_shield.dart      # public barrel
└── src/
    ├── core/                    # IoTShield, config, logger, events, secure channel
    ├── crypto/                  # crypto provider, packet encryptor, session keys, secure random
    ├── attestation/             # device attestation, X.509 verifier
    ├── identity/                # device fingerprint, trust manager
    ├── pairing/  session/  replay/
    ├── firmware/  validation/  storage/  monitoring/
    └── exceptions/
example/                         # demo "security dashboard" app
test/                            # unit tests
```

## Usage

### Initialization

Initialize the [IoTShield](lib/src/core/iot_shield.dart) singleton once in your application initialization sequence (e.g., inside `main.dart`):

```dart
import 'package:flutter/material.dart';
import 'package:flutter_iot_shield/flutter_iot_shield.dart';

void main() async {
  WidgetsFlutterBinding.ensureInitialized();

  // Configure your credentials and settings
  final config = IoTShieldConfig(
    appId: 'com.yourcompany.smartwatch',
    verboseLogging: true,
    // Ed25519 public key (PEM) used to verify firmware OTA updates
    firmwarePublicKey: '-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----',
  );

  await IoTShield.instance.initialize(config);

  runApp(const MyApp());
}
```


### Device Trust Assessment

Assess the risk level of an advertising BLE device before pairing:

```dart
import 'package:flutter_iot_shield/flutter_iot_shield.dart';

final trustLevel = await IoTShield.instance.verifyDevice(
  deviceId: '00:11:22:33:AA:BB',
  deviceInfo: {
    'model': 'WatchPro_X1',
    'firmwareVersion': '1.2.0',
    'bleVersion': '5.2',
  },
);

if (trustLevel == TrustLevel.suspicious) {
  // Take action: disconnect or warn the user
  print('Security warning: Connected device has been flagged as suspicious.');
}
```


### ECDH Secure Channel & X.509 Attestation

Derive shared session keys and verify the cryptographic signature challenge using the device certificate:

```dart
import 'dart:typed_data';
import 'package:flutter_iot_shield/flutter_iot_shield.dart';

try {
  final session = await IoTShield.instance.pairDevice(
    '00:11:22:33:AA:BB',
    'WatchPro_X1',
    devicePublicKey: devicePublicKeyBytes,      // Raw public key bytes from device
    deviceCertificateDer: deviceCertDerBytes,    // X509 certificate DER bytes
    challengeResponse: challengeSignatureBytes,  // Device's signature over challenge
    challengeNonce: sentNonceBytes,             // Original nonce sent to device
  );
  
  print('Secure session established. Session ID: ${session.sessionId}');
} on AttestationException catch (e) {
  print('Device identity verification failed: $e');
}
```


### Symmetric Encryption & Decryption (AES-256-GCM)

Encrypt command payloads using AES-256-GCM and protect them against replay attacks:

```dart
import 'dart:typed_data';
import 'package:flutter_iot_shield/flutter_iot_shield.dart';

// 1. Encrypt outgoing command payload
final SecurePacket packet = await IoTShield.instance.encrypt(
  Uint8List.fromList([0x01, 0x02, 0x03]), // plaintext command bytes
  '00:11:22:33:AA:BB',
  command: 0x0A,
  sequence: 42, // strictly increasing sequence
);

// Transmit packet.encryptedPayload, packet.nonce (IV), and packet.mac over your BLE characteristic...

// 2. Decrypt incoming data packet from the device
try {
  final Uint8List plaintext = await IoTShield.instance.decrypt(
    packet, // parsed SecurePacket containing ciphertext, iv, and mac
    '00:11:22:33:AA:BB',
  );
  print('Decrypted bytes: $plaintext');
} on ReplayAttackException catch (e) {
  print('Security threat: Replay attack detected! $e');
}
```


### Real-Time Anomaly & Scan Rate Monitoring

The [AnomalyDetector](lib/src/monitoring/anomaly_detector.dart) monitors connection trends to emit alerts for reconnection storms, device switching, or high scanning activity:

```dart
import 'package:flutter_iot_shield/flutter_iot_shield.dart';

// Access the detector
final detector = IoTShield.instance.anomalyDetector;

// Record connection events
detector.recordConnect('00:11:22:33:AA:BB');
detector.recordDisconnect('00:11:22:33:AA:BB');

// Record scan events to track scanning frequency
detector.recordScanEvent();
```

To capture and act on security events globally, subscribe to the global stream:

```dart
IoTShield.instance.securityEvents.listen((SecurityEvent event) {
  if (event.severity == SecuritySeverity.critical) {
    print('CRITICAL SECURITY EVENT: ${event.message}');
    print('Metadata: ${event.metadata}');
  }
});
```


### Secure Firmware Verification

Ensure OTA firmware updates are authentic by checking digital signatures and enforcing anti-rollback version checks:

```dart
import 'dart:typed_data';
import 'package:flutter_iot_shield/flutter_iot_shield.dart';

final metadata = FirmwareMetadata(
  currentVersion: '1.1.0',
  hardwareId: 'WatchPro_X1',
);

final result = await IoTShield.instance.verifyFirmware(
  firmwareZipBytes,
  metadata,
);

if (result is FirmwareVerified) {
  print('Firmware image verification passed. Version: ${result.version}');
} else if (result is FirmwareRejected) {
  print('Firmware verification rejected: ${result.reason}');
}
```

## Tech stack

| Layer | Technology |
| --- | --- |
| Language / framework | Dart, Flutter |
| Cryptography | `cryptography` (X25519, AES-GCM, Ed25519), `pointycastle`, `archive` |
| Storage | `flutter_secure_storage`, `sqflite`, `path_provider` |
| App-level crypto helpers | `dart_secure` (author's package) |
| Testing | `flutter_test`, `mockito` |

## Development

```bash
git clone https://github.com/Syf-Almjd/flutter_iot_shield.git
cd flutter_iot_shield
flutter pub get
flutter test        # 8 unit tests
cd example && flutter run
```

## Status and limitations

Published on pub.dev (v1.2.2, see [CHANGELOG.md](CHANGELOG.md)). This library covers the application side only: it does not implement BLE scanning or transport, and it has not been independently security-audited. Review the code against your own threat model before relying on it for safety-critical devices.

## Contributing

Contributions are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).

## More projects

- [Ravel](https://github.com/Syf-Almjd/Ravel): zero-trust security gateway for LLM agents
- [agentic-clean-coded](https://github.com/Syf-Almjd/agentic-clean-coded): template where people and AI agents ship together
- [flutter_clean_coded](https://github.com/Syf-Almjd/flutter_clean_coded): feature-first Clean Architecture starter
- [dart_secure](https://github.com/Syf-Almjd/dart_secure): Flutter security toolkit on pub.dev

## Author

**Saif Almajd** - full-stack, Flutter and AI engineer.
[GitHub](https://github.com/Syf-Almjd) | [LinkedIn](https://www.linkedin.com/in/saif-almajd/)
