# DeceptiGuard AI: Intelligent Detection of Digital Scams and Social Engineering

**B.Tech Computer Science and Engineering — Capstone Project (CSE439)**
**School of Computer Science and Engineering, Lovely Professional University**

## 1. Project Overview
DeceptiGuard AI is a privacy-first, multi-modal mobile cybersecurity system built to detect digital scams and social engineering across SMS/chat messages, URLs/UPI links, images/QR codes, and voice calls. It pairs a Kotlin and Jetpack Compose Android client with a Python FastAPI threat-scoring backend, performs on-device PII redaction (PiiSanitizer) before external requests, and includes an on-device heuristic fallback (LocalHeuristics) when offline.

## 2. Core Detection Modules & Features
- SMS & Chat Shield: Captures incoming SMS (SmsReceiver) and messaging/WhatsApp/RCS notifications (RcsNotificationListenerService) with independent SMS and WhatsApp reading toggles, SHA-256 duplicate message blocking, and threat scoring.
- URL & UPI Inspector: Evaluates links and upi:// payloads for suspicious TLDs, URL shorteners, brand impersonation, lookalike domains, and collect/PIN lures.
- Image OCR & QR Scanner: Uses Google ML Kit text recognition and barcode scanning (ImageScannerEngine), plus floating screen overlay/capture (FloatingScannerService), to inspect screenshots, receipts, and QR codes.
- Voice Call Guard: Monitors call states (VoiceCallGuard) and evaluates caller metadata and vishing script cues (such as OTP/PIN demands, authority threats, or remote-access instructions).
- Privacy, Deduplication & Whitelisting: Masks sensitive fields locally (PiiSanitizer), deduplicates repeated events in Room SQLite (ThreatRepository / DeceptiGuardDatabase), and lets users mark false positives or whitelist trusted senders.

## 3. Repository Structure
- android-app/ — Kotlin and Jetpack Compose Android application (app/src/main/java/com/example/myapplication/).
- backend-api/ — Python FastAPI threat analysis service (main.py) and automated tests (tests/test_main.py).

## 4. How to Run the Project
### Backend API
cd backend-api
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
pytest -v
uvicorn main:app --host 0.0.0.0 --port 8000 --reload

### Android App
adb reverse tcp:8000 tcp:8000
cd android-app
.\gradlew :app:assembleDebug

## 5. Four-Member Team & Responsibilities
| Member | Name & Registration No. | Assigned Modules & Responsibilities |
| :--- | :--- | :--- |
| Member 1 | [Venkata Srinivas Bavireddy] ([12303940]) | Core state & storage (ThreatRepository, Room DB), Jetpack Compose UI, independent SMS/WhatsApp toggles, and alert flows |
| Member 2 | [Godasi Dinesh Satya Sivaram] ([12309598]) | SMS & notification capture (SmsReceiver, RcsNotificationListenerService), duplicate message suppression, BootReceiver, and ShieldForegroundService |
| Member 3 | [Musunuri J S V V Karthikeya] ([12310189]) | Privacy redaction (PiiSanitizer), ThreatAnalyzer, LocalHeuristics, FastAPI backend (main.py), and pytest tests |
| Member 4 | [Peddi Vardhan] ([12321808]) | Visual/screen & call modules (ImageScannerEngine, FloatingScannerService, ScreenCaptureActivity, VoiceCallGuard), Gradle setup, and QA |

## 6. Current Status & Notes
- Core Android and FastAPI analysis workflows, Room persistence, deduplication, and whitelisting are implemented.
- Android OS restrictions on raw downlink call audio limit live call-stream capture to call-state and transcript/note cue evaluation, and OEM background/notification settings (such as ColorOS) may require manual permission allowance during testing.
