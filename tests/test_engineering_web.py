import io
from app import create_app

def test_lab_page_and_api():
    c=create_app({"TESTING":True,"RATE_LIMIT_ENABLED":False}).test_client()
    page=c.get("/lab")
    assert page.status_code==200 and b"Evaluation Lab" in page.data
    response=c.post("/api/lab",data={"mode":"evaluate","csv":(io.BytesIO(b"url,label\nhttps://example.com,benign\nhttp://paypa1.example/verify/password,phishing\n"),"sample.csv")})
    assert response.status_code==200
    assert response.json["analyzed"]==2
    assert response.json["evaluation"]["production_high_threshold"]["tp"]==1
    assert b"paypa1.example" not in response.data

def test_lab_rejects_invalid_input():
    c=create_app({"TESTING":True,"RATE_LIMIT_ENABLED":False}).test_client()
    assert c.post("/api/lab",data={"mode":"evaluate","csv":(io.BytesIO(b"url,label\nhttps://example.com,unknown\n"),"bad.csv")}).status_code==400
    assert c.get("/static/engineering.js").status_code==200
