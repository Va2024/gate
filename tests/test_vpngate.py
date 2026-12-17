import base64

import pytest

import vpngate
from vpngate import ConfigError, Node


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def make_config(**overrides):
    values = dict(
        vpngate_api="http://example.invalid/api",
        vpngate_mirror="https://example.invalid/mirror.json",
        worker_base="https://worker.example.com/check?sstp=vpn:vpn@",
        concurrency=4,
        check_timeout=5.0,
        deadline_s=60.0,
        http_timeout=5.0,
        max_check_nodes=0,
        public_dir="/tmp/public",
        template_html="/tmp/index.html",
        edge_hosts=("a.example.com:443", "b.example.com:443"),
        optimal_api="",
        nodes_url="https://owner.github.io/repo/nodes.txt",
        min_success_ratio=0.0,
        max_residential_per_country=20,
        max_datacenter_per_country=10,
    )
    values.update(overrides)
    return vpngate.Config(**values)


# ---------------------------------------------------------------------------
# 配置归一化
# ---------------------------------------------------------------------------
def test_normalize_worker_full_url_kept():
    url = "https://abc.workers.dev/check?sstp=vpn:vpn@"
    assert vpngate.normalize_worker_base(url) == url


def test_normalize_worker_bare_host():
    assert (
        vpngate.normalize_worker_base("abc.workers.dev")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_missing_query():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev/check")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_incomplete_sstp_value():
    result = vpngate.normalize_worker_base("https://abc.workers.dev/check?sstp=")
    assert result.endswith("sstp=vpn:vpn@")


def test_normalize_worker_placeholder_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://你的域名/check?sstp=vpn:vpn@")
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://YOUR_GITHUB_USERNAME.github.io")


def test_normalize_worker_query_without_path():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev?sstp=vpn:vpn@")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_empty_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("")


# ---------------------------------------------------------------------------
# 端点归一化（含 IPv6）
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("1.2.3.4:443", "1.2.3.4:443"),
        ("example.com", "example.com:443"),
        ("example.com:8443", "example.com:8443"),
        ("2001:db8::1", "[2001:db8::1]:443"),
        ("[2001:db8::1]:8443", "[2001:db8::1]:8443"),
        ("1.2.3.4:443#备注", "1.2.3.4:443"),
        ("1.2.3.4:99999", None),
        ("", None),
        ("bad host", None),
    ],
)
def test_normalize_endpoint(raw, expected):
    assert vpngate.normalize_endpoint(raw) == expected


def test_parse_edge_hosts_dedupes_and_skips_invalid():
    result = vpngate.parse_edge_hosts("a.com:443, a.com:443, b.com:8443, bad host")
    assert result == ["a.com:443", "b.com:8443"]


# ---------------------------------------------------------------------------
# CSV / 镜像解析
# ---------------------------------------------------------------------------
HEADER = (
    "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,"
    "TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64"
)


def test_parse_csv_reads_header_and_skips_star_rows():
    tcp_config = b64("proto tcp\nremote 219.100.37.153 443\n")
    udp_config = b64("proto udp\nremote 219.100.37.154 1194\n")
    text = "\n".join(
        [
            "*",
            HEADER,
            f"public-vpn-153,219.100.37.153,123456,45,1000000,Japan,JP,10,100,100,100,2weeks,op,,{tcp_config}",
            "*",
            f"public-vpn-154,219.100.37.154,999,80,1000000,Japan,JP,1,1,1,1,2weeks,op,,{udp_config}",
            "#",
        ]
    )
    rows = vpngate.parse_csv(text)
    assert len(rows) == 2
    assert rows[0]["host"] == "public-vpn-153"
    assert rows[0]["country_short"] == "JP"
    assert rows[0]["ping"] == 45

    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-153.opengw.net"
    assert nodes[0].port == 443


def test_to_sstp_nodes_keeps_full_domain_and_skips_missing_proto():
    rows = [
        {
            "host": "public-vpn-9.vpngate.net",
            "ip": "1.1.1.1",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("remote 1.1.1.1 443\n"),
        },
        {
            "host": "public-vpn-10",
            "ip": "1.1.1.2",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("proto tcp\nremote 1.1.1.2 443\n"),
        },
    ]
    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-10.opengw.net"


def test_parse_mirror_json_reads_servers():
    data = [
        {
            "servers": [
                {
                    "hostname": "public-vpn-1",
                    "ip": "1.1.1.1",
                    "countrylong": "Japan",
                    "countryshort": "JP",
                    "ping": "12",
                    "score": "999",
                    "openvpn_configdata_base64": b64("proto tcp\nremote 1.1.1.1 443\n"),
                }
            ]
        },
        1700000000000,
    ]
    rows = vpngate.parse_mirror_json(data)
    assert len(rows) == 1
    assert rows[0]["ping"] == 12
    assert vpngate.to_sstp_nodes(rows)[0].port == 443


# ---------------------------------------------------------------------------
# 去重 / 排序 / 分类
# ---------------------------------------------------------------------------
def test_dedupe_and_prioritize():
    nodes = [
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1),
        Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP", ping=None, score=5),
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1),
        Node("c.opengw.net", 443, "1.1.1.3", "Japan", "JP", ping=20, score=3),
    ]
    unique = vpngate.dedupe_nodes(nodes)
    assert len(unique) == 3
    ordered = vpngate.prioritize(unique)
    assert [n.host for n in ordered] == ["c.opengw.net", "b.opengw.net", "a.opengw.net"]


def test_classify_prefers_worker_flag():
    assert vpngate.classify_network("GOOGLE LLC", False) == "residential"
    assert vpngate.classify_network("NTT EAST", True) == "datacenter"
    assert vpngate.classify_network("", None) == "unknown"


def test_classify_falls_back_to_org_keywords():
    assert vpngate.classify_network("Google LLC", None) == "datacenter"
    assert vpngate.classify_network("NTT EAST", None) == "residential"
    assert vpngate.classify_network(None, None) == "unknown"


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sample_data():
    return {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "count": 3,
                "residential": 2,
                "datacenter": 1,
                "unknown": 0,
                "nodes": [
                    {"host": "a.opengw.net", "port": 443, "residential": "residential", "latency_ms": 30},
                    {"host": "b.opengw.net", "port": 443, "residential": "residential", "latency_ms": 50},
                    {"host": "c.opengw.net", "port": 443, "residential": "datacenter", "latency_ms": 10},
                ],
            }
        }
    }


def test_build_nodes_text_caps_and_formats():
    cfg = make_config(max_residential_per_country=1, max_datacenter_per_country=1)
    text = vpngate.build_nodes_text(sample_data(), ["a.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("a.example.com:443#日本-住宅-01$sstp://vpn:vpn@a.opengw.net:443")
    assert lines[1].startswith("a.example.com:443#日本-机房-01$sstp://vpn:vpn@c.opengw.net:443")


def test_build_nodes_text_sanitizes_remark_and_dedupes_links():
    data = {"countries": {"XX": {"code": "XX", "name": "Bad#Name$X", "nodes": [
        {"host": "a.opengw.net", "port": 443, "residential": "unknown", "latency_ms": 5},
        {"host": "a.opengw.net", "port": 443, "residential": "unknown", "latency_ms": 5},
    ]}}}
    cfg = make_config()
    text = vpngate.build_nodes_text(data, ["edge.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 1
    assert "#" in lines[0]
    remark = lines[0].split("#", 1)[1].split("$", 1)[0]
    assert "#" not in remark and "$" not in remark


def test_build_nodes_text_requires_edge_pool():
    with pytest.raises(ConfigError):
        vpngate.build_nodes_text(sample_data(), [], make_config())


def test_build_outputs_stats_and_country_grouping():
    results = [
        {"host": "a.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "residential", "latency_ms": 40, "worker_error": False},
        {"host": "b.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "datacenter", "latency_ms": 10, "worker_error": False},
        {"host": "c.opengw.net", "port": 443, "success": False, "country": "Japan", "country_code": "JP",
         "residential": "unknown", "latency_ms": None, "worker_error": True},
    ]
    data = vpngate.build_outputs(
        results=results,
        raw_count=10,
        sstp_count=8,
        source="vpngate.net/api/iphone",
        worker_host="worker.example.com",
        duration_s=12.34,
        timed_out=0,
    )
    assert data["schema_version"] == vpngate.SCHEMA_VERSION
    assert data["stats"]["success"] == 2
    assert data["stats"]["failed"] == 1
    assert data["stats"]["worker_errors"] == 1
    assert data["stats"]["countries"] == 1
    group = data["countries"]["JP"]
    assert group["count"] == 2
    assert group["residential"] == 1
    assert group["datacenter"] == 1
    assert group["nodes"][0]["host"] == "a.opengw.net"
    assert "available" not in data


def test_atomic_write_text(tmp_path):
    target = tmp_path / "out" / "nodes.txt"
    vpngate.atomic_write_text(str(target), "line1\nline2\n")
    assert target.read_text(encoding="utf-8") == "line1\nline2\n"
    assert list(target.parent.glob("*.tmp-*")) == []


def test_filter_healthy_edge_hosts_drops_dead_and_falls_back(monkeypatch):
    monkeypatch.setattr(
        vpngate,
        "probe_edge_endpoint",
        lambda ep, host, session: ep == "good.example.com:443",
    )
    session = vpngate.make_session()
    kept = vpngate.filter_healthy_edge_hosts(
        ["dead.example.com:443", "good.example.com:443"],
        "check5.example.com",
        session,
    )
    assert kept == ["good.example.com:443"]

    monkeypatch.setattr(vpngate, "probe_edge_endpoint", lambda ep, host, session: False)
    fallback = vpngate.filter_healthy_edge_hosts(
        ["dead1.example.com:443", "dead2.example.com:443"],
        "check5.example.com",
        session,
    )
    assert fallback == ["dead1.example.com:443", "dead2.example.com:443"]


def test_quality_ranking_prefers_stable_high_bandwidth_and_clean_nodes():
    data = {
        "countries": {
            "KR": {
                "code": "KR",
                "name": "韩国",
                "count": 3,
                "residential": 3,
                "datacenter": 0,
                "unknown": 0,
                "nodes": [
                    # Fast latency but 3-min uptime & 2 Mbps -> penalized
                    {"host": "flaky.opengw.net", "port": 443, "residential": "residential",
                     "latency_ms": 1200, "uptime": 180_000, "speed": 2_000_000, "is_clean": True},
                    # Slightly slower latency but 48h uptime & 250 Mbps -> promoted to #1
                    {"host": "rock.opengw.net", "port": 443, "residential": "residential",
                     "latency_ms": 1500, "uptime": 172_800_000, "speed": 250_000_000, "is_clean": True},
                    # Dirty IP -> demoted after clean IPs
                    {"host": "dirty.opengw.net", "port": 443, "residential": "residential",
                     "latency_ms": 500, "uptime": 172_800_000, "speed": 300_000_000, "is_clean": False},
                ],
            }
        }
    }
    text = vpngate.build_nodes_text(data, ["asia.example.com:443"], make_config())
    lines = text.strip().splitlines()
    assert "rock.opengw.net" in lines[0]
    assert "flaky.opengw.net" in lines[1]
    assert "dirty.opengw.net" in lines[2]


def test_geo_edge_pool_routes_americas_to_us_pool():
    data = {
        "countries": {
            "KR": {
                "code": "KR",
                "name": "韩国",
                "count": 1,
                "nodes": [{"host": "kr.opengw.net", "port": 443, "residential": "residential", "latency_ms": 800}],
            },
            "US": {
                "code": "US",
                "name": "美国",
                "count": 1,
                "nodes": [{"host": "us.opengw.net", "port": 443, "residential": "residential", "latency_ms": 900}],
            },
        }
    }
    text = vpngate.build_nodes_text(
        data,
        ["hk.example.com:443"],
        make_config(),
        us_edge_hosts=["sjc.example.com:443"],
    )
    lines = text.strip().splitlines()
    kr_line = next(ln for ln in lines if "kr.opengw.net" in ln)
    us_line = next(ln for ln in lines if "us.opengw.net" in ln)
    assert kr_line.startswith("hk.example.com:443#韩国-住宅-01$")
    assert us_line.startswith("sjc.example.com:443#美国-住宅-01$")


def test_classify_handles_fallback_lookup_orgs():
    assert vpngate.classify_network("SoftEther Corporation", None) == "datacenter"
    assert vpngate.classify_network("Korea Telecom", None) == "residential"
    assert vpngate.classify_network("Sony Network Communications Inc.", None) == "residential"
    assert vpngate.classify_network("Singtel", None) == "residential"
    assert vpngate.classify_network("HKBN Enterprise Solutions", None) == "residential"


def test_residential_only_and_allowed_countries_filter_strictly():
    data = {
        "countries": {
            "RU": {
                "code": "RU", "name": "俄罗斯", "count": 1,
                "nodes": [{"host": "ru1.opengw.net", "port": 443, "residential": "residential", "latency_ms": 500}],
            },
            "KR": {
                "code": "KR", "name": "韩国", "count": 1,
                "nodes": [
                    {"host": "kr1.opengw.net", "port": 995, "residential": "residential", "latency_ms": 4200,
                     "exit": {"is_datacenter": False, "org": "Korea Telecom"}},
                ],
            },
            "JP": {
                "code": "JP", "name": "日本", "count": 3,
                "nodes": [
                    {"host": "public-vpn-99.opengw.net", "port": 443, "residential": "residential", "latency_ms": 1000,
                     "exit": {"is_datacenter": False, "org": "SoftEther"}},
                    {"host": "jp-dc.opengw.net", "port": 443, "residential": "datacenter", "latency_ms": 800,
                     "exit": {"is_datacenter": True, "org": "Amazon"}},
                    {"host": "jp-res.opengw.net", "port": 1500, "residential": "residential", "latency_ms": 3900,
                     "exit": {"is_datacenter": False, "org": "KDDI CORPORATION"}},
                ],
            },
        }
    }
    cfg = make_config(
        allowed_countries=("JP", "KR", "HK", "SG", "US"),
        residential_only=True,
        max_datacenter_per_country=0,
        max_latency_ms=3500,
        min_per_country=2,
    )
    text = vpngate.build_nodes_text(data, ["cf.090227.xyz:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 2
    assert lines[0] == "cf.090227.xyz:443#日本-住宅-01$sstp://vpn:vpn@jp-res.opengw.net:1500"
    assert lines[1] == "cf.090227.xyz:443#韩国-住宅-01$sstp://vpn:vpn@kr1.opengw.net:995"
    assert "public-vpn" not in text and "ru1" not in text and "机房" not in text


def test_is_obvious_datacenter_node():
    assert vpngate.is_obvious_datacenter_node(
        Node("public-vpn-104.opengw.net", 443, "219.100.37.58", "Japan", "JP", operator="Daiyuu Nobori")
    )
    assert not vpngate.is_obvious_datacenter_node(
        Node("vpn413896691.opengw.net", 1472, "59.129.41.98", "Japan", "JP", operator="PC-10-16-2023's owner")
    )


def test_parse_vpngate_web_sstp_extracts_scarce_countries():
    html = """
    <table>
      <tr>
        <td><img src="x">United States</td>
        <td>47.194.69.234</td>
        <td>10</td><td>50 Mbps</td><td>1</td>
        <td>MS-SSTP: vpn952692674.opengw.net:1866</td>
      </tr>
      <tr>
        <td>Japan</td>
        <td>1.2.3.4</td>
        <td>10</td><td>50 Mbps</td><td>1</td>
        <td>MS-SSTP: vpn111.opengw.net:443</td>
      </tr>
      <tr>
        <td>Singapore</td>
        <td>118.189.1.2</td>
        <td>5</td><td>100 Mbps</td><td>1</td>
        <td>MS-SSTP: sg-home.opengw.net</td>
      </tr>
    </table>
    """
    nodes = vpngate.parse_vpngate_web_sstp(html, {"US", "HK", "SG"})
    assert [(n.country_code, n.host, n.port) for n in nodes] == [
        ("US", "vpn952692674.opengw.net", 1866),
        ("SG", "sg-home.opengw.net", 443),
    ]


def test_scarce_pool_keeps_recent_expires_old_and_adds_new():
    now = 1_800_000_000.0
    prev_payload = {
        "scarce_pool": [
            {"host": "us-recent.opengw.net", "port": 1939, "country_code": "US", "last_seen_ts": now - 3600},
            {"host": "us-expired.opengw.net", "port": 1254, "country_code": "US", "last_seen_ts": now - 30 * 3600},
        ],
        "countries": {
            "HK": {
                "nodes": [
                    {
                        "host": "hk-live.opengw.net", "port": 443, "country_code": "HK",
                        "residential": "residential", "is_clean": True,
                        "exit": {"is_datacenter": False, "org": "HKBN"},
                    }
                ]
            }
        },
    }
    extracted = vpngate.extract_prev_scarce_pool(prev_payload, {"US", "HK", "SG"}, 24.0, now)
    assert {x["host"] for x in extracted} == {"us-recent.opengw.net", "hk-live.opengw.net"}

    results = [
        {
            "host": "sg-new.opengw.net", "port": 1443, "country_code": "SG", "country": "Singapore",
            "success": True, "residential": "residential", "is_clean": True,
            "exit": {"is_datacenter": False, "org": "Singtel"},
        },
        {
            "host": "us-dc.opengw.net", "port": 443, "country_code": "US", "country": "United States",
            "success": True, "residential": "datacenter", "is_clean": True,
            "exit": {"is_datacenter": True, "org": "Amazon"},
        },
    ]
    updated = vpngate.update_scarce_pool(extracted, results, {"US", "HK", "SG"}, 24.0, now)
    hosts = {x["host"] for x in updated}
    assert hosts == {"us-recent.opengw.net", "hk-live.opengw.net", "sg-new.opengw.net"}
    assert "us-dc.opengw.net" not in hosts
