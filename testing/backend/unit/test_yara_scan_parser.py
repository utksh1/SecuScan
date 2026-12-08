from plugins.yara_scan.parser import parse


def test_yara_scan_parser_handles_blank_and_whitespace_output():
    for raw in ("", "   \n\t\n  "):
        result = parse(raw)
        assert result == {"findings": [], "count": 0, "matches": []}


def test_yara_scan_parser_handles_malformed_and_noisy_lines():
    raw = "\n   \nmalformed_single_token\nMirai_MRX3_ARM7_Zkd /tmp/sample.elf\n   weird_noise   \n"
    result = parse(raw)

    assert result["count"] == 3
    assert result["matches"] == [
        {"rule": "malformed_single_token", "path": "unknown_target"},
        {"rule": "Mirai_MRX3_ARM7_Zkd", "path": "/tmp/sample.elf"},
        {"rule": "weird_noise", "path": "unknown_target"},
    ]

    valid = result["findings"][1]
    assert valid["title"] == "YARA Match: Mirai_MRX3_ARM7_Zkd"
    assert valid["category"] == "Binary Forensics"
    assert valid["severity"] == "high"
    assert valid["metadata"]["rule"] == "Mirai_MRX3_ARM7_Zkd"
    assert valid["metadata"]["path"] == "/tmp/sample.elf"
