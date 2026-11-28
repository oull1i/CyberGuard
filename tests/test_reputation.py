from unittest.mock import Mock
from datetime import datetime, timedelta, timezone
from reputation import Reputation

def test_consent_and_key(monkeypatch):
    monkeypatch.delenv("WEB_RISK_API_KEY",raising=False)
    transport=Mock()
    client=Reputation(transport)
    assert client.lookup("https://example.com",key="test")["status"]=="not_requested"
    assert client.lookup("https://example.com",consent=True)["status"]=="not_configured"
    transport.assert_not_called()

def test_match_cache_and_privacy():
    expiry=(datetime.now(timezone.utc)+timedelta(minutes=10)).isoformat()
    transport=Mock(return_value={"threat":{"threatTypes":["SOCIAL_ENGINEERING"],"expireTime":expiry}})
    client=Reputation(transport)
    url="https://example.com"
    assert client.lookup(url,consent=True,key="test")["status"]=="match"
    assert client.lookup(url,consent=True,key="test")["cached"] is True
    assert transport.call_count==1
    assert "example.com" not in str(client.cache)

def test_no_match_and_error_not_safety_verdict():
    client=Reputation(Mock(return_value={}))
    assert client.lookup("https://example.com",consent=True,key="test")["status"]=="no_match"
    client=Reputation(Mock(side_effect=RuntimeError("private secret")))
    r=client.lookup("https://example.com",consent=True,key="test")
    assert r["status"]=="unavailable" and "secret" not in str(r)
