import io
from app import create_app

def test_web_ml_holdout_and_reputation_consent(monkeypatch):
    monkeypatch.delenv("WEB_RISK_API_KEY", raising=False)
    c=create_app({"TESTING":True,"RATE_LIMIT_ENABLED":False}).test_client()
    def csv(domain):
        return ("url,label\n"+f"https://a.{domain}.example,benign\nhttps://b.{domain}.example,benign\nhttp://c.{domain}.example/verify,phishing\nhttp://d.{domain}.example/password,phishing\n").encode()
    r=c.post("/api/ml/benchmark",data={"training":(io.BytesIO(csv("train")),"train.csv"),"holdout":(io.BytesIO(csv("test")),"test.csv")})
    assert r.status_code==200
    assert r.json["holdout_rows"]==4 and r.json["training_rows"]==4
    assert b"train.example" not in r.data
    assert c.post("/api/reputation",json={"url":"https://example.com"}).status_code==403
    assert c.post("/api/reputation",json={"url":"https://example.com","consent":True}).json["status"]=="not_configured"
    assert c.get("/api/reputation/status").json["configured"] is False
    assert c.get("/static/advanced.js").status_code==200
