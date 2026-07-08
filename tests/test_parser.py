import base64

from app import parser


def test_extract_candidates_keeps_only_clean_urls_from_markdown_and_yaml():
    text = """
    # Free configs
    - name: sample
      server: example.com
      url: "vless://uuid@example.com:443?security=reality#demo",
    text with [trojan](trojan://pass@example.net:443?allowInsecure=1).
    ordinary https://example.com/docs link should not become a config
    """

    assert parser._extract_candidates(text) == [
        "vless://uuid@example.com:443?security=reality#demo",
        "trojan://pass@example.net:443?allowInsecure=1",
    ]


def test_extract_candidates_decodes_subscription_lines():
    encoded = base64.b64encode(b"ss://YWVzLTEyOC1nY206cGFzc0@example.org:443#node\n").decode()

    assert parser._extract_candidates(encoded) == [
        "ss://YWVzLTEyOC1nY206cGFzc0@example.org:443#node"
    ]


def test_source_filter_skips_service_paths_but_keeps_content_files():
    assert not parser._looks_like_source_file(".github/workflows/mirror.yml")
    assert not parser._looks_like_source_file("docs/.gitlab/pipeline.yaml")
    assert parser._looks_like_source_file("README.md")
    assert parser._looks_like_source_file("Clash/BLACK_VLESS_RUS.yaml")
