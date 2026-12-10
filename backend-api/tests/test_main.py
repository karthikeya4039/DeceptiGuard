from fastapi.testclient import TestClient
from main import app

client = TestClient(app)


def test_health_endpoint():
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert client.get("/").json()["status"] == "ok"


def test_phishing_sms_with_shortener_and_credentials():
    resp = client.post(
        "/analyze/sms",
        json={
            "sender": "VK-SBIALERT",
            "message": "URGENT: Your SBI KYC is expired! Update at http://bit.ly/sbi-kyc and share OTP 882190.",
            "channel": "SMS",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] >= 80
    assert data["threat_score"] == data["score"]
    assert data["severity"] in {"HIGH", "CRITICAL"}
    assert len(data["reasons"]) >= 2


def test_safe_bank_otp_message():
    resp = client.post(
        "/analyze/sms",
        json={
            "sender": "HDFCBK",
            "message": "Your transaction verification code has been sent to your registered mobile number.",
            "channel": "SMS",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] < 50
    assert data["severity"] == "SAFE"


def test_link_brand_impersonation_and_tld():
    resp = client.post(
        "/analyze/link",
        json={"url": "http://sbi-kyc-update.xyz/login", "context": "URL"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] >= 80
    assert data["severity"] in {"HIGH", "CRITICAL"}
    assert data["normalized_target"] == "http://sbi-kyc-update.xyz/login"


def test_safe_official_domain_link():
    resp = client.post(
        "/analyze/link",
        json={"url": "https://onlinesbi.sbi/retail/login.htm", "context": "URL"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] < 50
    assert data["severity"] == "SAFE"


def test_android_qr_request_shape_and_response_compatibility():
    resp = client.post(
        "/analyze/qr",
        json={"url": "https://pay.example/merchant"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["normalized_target"] == "https://pay.example/merchant"
    assert data["threat_score"] == data["score"]


def test_upi_qr_parses_payee_amount_and_transaction_note():
    resp = client.post(
        "/analyze/qr",
        json={
            "payload": "upi://pay?pa=merchant%40okaxis&pn=Local%20Store&am=125.50&tn=Coffee",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] == 0
    assert data["signals"]["upi_payee_present"] == 1
    assert data["signals"]["upi_payee_name_present"] == 1
    assert data["signals"]["upi_amount_present"] == 1
    assert data["signals"]["upi_note_present"] == 1
    assert data["normalized_target"].startswith("upi://pay?")


def test_upi_pin_and_refund_lure_is_high_risk_in_qr_and_text():
    uri = (
        "upi://pay?pa=refund-claim%40unknown&tn=Enter%20UPI%20PIN%20to%20receive%20refund"
    )
    qr_resp = client.post("/analyze/qr", json={"payload": uri})
    text_resp = client.post("/analyze/text", json={"text": f"Scan this QR to receive refund: {uri}"})
    assert qr_resp.status_code == 200
    assert text_resp.status_code == 200
    for data in (qr_resp.json(), text_resp.json()):
        assert data["score"] >= 60
        assert data["signals"]["upi_collect_or_pin"] == 1
        assert data["threat_score"] == data["score"]


def test_url_domain_scoring_handles_trusted_subdomains_and_lookalikes():
    trusted = client.post(
        "/analyze/link",
        json={"url": "https://secure.accounts.sbi.co.in/retail/login"},
    ).json()
    lookalike = client.post(
        "/analyze/link",
        json={"url": "https://sbi-login.example.xyz/login"},
    ).json()
    path_brand_only = client.post(
        "/analyze/link",
        json={"url": "https://example.com/amazon/order"},
    ).json()
    assert trusted["score"] < 50
    assert lookalike["score"] >= 80
    assert lookalike["signals"]["brand_impersonation"] == 1
    assert path_brand_only["signals"]["brand_impersonation"] == 0


def test_punycode_apk_and_malformed_urls_are_scored_without_server_errors():
    punycode = client.post(
        "/analyze/link",
        json={"url": "https://xn--pple-43d.com/login"},
    )
    apk = client.post(
        "/analyze/link",
        json={"url": "https://downloads.example.com/app.apk"},
    )
    malformed = client.post("/analyze/link", json={"url": "http://[invalid"})
    assert punycode.status_code == 200
    assert punycode.json()["signals"]["punycode"] == 1
    assert apk.status_code == 200
    assert apk.json()["signals"]["apk_or_installer_link"] == 1
    assert malformed.status_code == 200
    assert malformed.json()["signals"]["malformed_url"] == 1


def test_whitespace_inputs_return_clean_client_errors():
    for path, body in (
        ("/analyze/sms", {"message": "   "}),
        ("/analyze/text", {"text": " \n "}),
        ("/analyze/link", {"url": "  "}),
        ("/analyze/qr", {"payload": " "}),
    ):
        resp = client.post(path, json=body)
        assert resp.status_code == 400
        assert "detail" in resp.json()


def test_missing_and_overlong_fields_return_validation_responses():
    cases = (
        ("/analyze/sms", {}),
        ("/analyze/text", {"text": "x" * 4001}),
        ("/analyze/link", {"url": "https://example.com/" + "x" * 2048}),
        ("/analyze/qr", {}),
    )
    for path, body in cases:
        resp = client.post(path, json=body)
        assert resp.status_code == 422
        assert "detail" in resp.json()


def test_legitimate_delivery_text_and_remote_access_lures():
    legitimate = client.post(
        "/analyze/text",
        json={"text": "Your parcel was delivered today. Track it in the official app."},
    ).json()
    malicious = client.post(
        "/analyze/sms",
        json={"message": "Install AnyDesk and QuickSupport so we can reverse your bank charge."},
    ).json()
    assert legitimate["severity"] == "SAFE"
    assert malicious["score"] >= 60
    assert malicious["signals"]["remote_or_apk"] == 1
