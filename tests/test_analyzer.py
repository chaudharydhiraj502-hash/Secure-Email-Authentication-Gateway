from app.analyzer import parse_headers

def test_pass_header():
    raw = open("samples/sample_headers_pass.txt", encoding="utf-8").read()
    result = parse_headers(raw)
    assert result["results"] == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert result["overall"] == "PASS"

def test_fail_header():
    raw = open("samples/sample_headers_fail.txt", encoding="utf-8").read()
    result = parse_headers(raw)
    assert result["results"]["spf"] == "fail"
    assert result["overall"] == "REVIEW"

def test_empty_header_rejected():
    import pytest
    with pytest.raises(ValueError):
        parse_headers("")
