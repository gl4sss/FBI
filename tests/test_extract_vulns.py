"""알려진 취약점 대조 (SCP-10, SCP-11, NFR-07).

버전이 식별된 공개 구성요소의 이름과 버전만 보내 묻는다. 자바스크립트 라이브러리는 OSV,
네이티브 구성요소는 NVD이다. 시험은 가짜 응답을 쓴다.
"""

from __future__ import annotations

import json
import urllib.parse

import pytest

from fbi.config import CONFIG_FILENAME
from fbi.extract.net import check_url
from fbi.extract.vulns import (
    META_VULN_DATA,
    NVD_API,
    NVD_INTERVAL_SECONDS,
    OSV_API,
    SOURCE_LOCAL,
    SOURCE_ONLINE,
    Library,
    identify_libraries,
    is_affected,
    load_osv,
    match_known_vulnerabilities,
    query_nvd,
    query_osv,
    version_key,
)
from fbi.models.records import FindingKind, RequestType
from fbi.project import create_project, open_project
from fbi.userreq.requests import OPTION_SKIP, OPTION_SUPPLIED

BUSYBOX = "fw.bin!/rootfs/bin/busybox"
INFOS = {
    BUSYBOX: {
        "component": {
            "name": "BusyBox",
            "version": "1.30.1",
            "cpe": "busybox:busybox",
            "evidence": "파일 이름이 `busybox`에 해당한다. 본문에 버전 표기가 있다",
        }
    },
    "fw.bin!/rootfs/sbin/busybox.static": {
        "component": {
            "name": "BusyBox",
            "version": "1.30.1",
            "cpe": "busybox:busybox",
            "evidence": "x",
        }
    },
    "fw.bin!/rootfs/usr/lib/libcrypto.so.1.0.0": {
        "component": {
            "name": "OpenSSL",
            "version": "1.0.2K",
            "cpe": "openssl:openssl",
            "evidence": "x",
        }
    },
    "fw.bin!/rootfs/www/js/jquery.min.js": {
        "component": {
            "name": "jQuery",
            "version": "1.12.4",
            "npm": "jquery",
            "cdnjs": "jquery",
            "evidence": "머리 주석의 버전 표기",
        }
    },
    # 버전을 모르는 것, CPE가 없는 것, 값이 이상한 것은 묻지 않는다.
    "fw.bin!/rootfs/lib/libc.so.0": {"component": {"name": "uClibc", "evidence": "x"}},
    "fw.bin!/rootfs/usr/sbin/uhttpd": {
        "component": {"name": "uHTTPd", "version": "2023.06", "evidence": "x"}
    },
    "fw.bin!/rootfs/usr/sbin/odd": {
        "component": {"name": "Odd", "version": "v1; rm -rf", "cpe": "a:b", "evidence": "x"}
    },
    "fw.bin!/rootfs/usr/sbin/evil": {
        "component": {"name": "Evil", "version": "1.0", "cpe": "../x:y z", "evidence": "x"}
    },
    "fw.bin!/rootfs/usr/sbin/httpd": {"elf": {"arch": "mips-be-32"}},
}


def fill(project) -> None:
    for path, info in INFOS.items():
        project.store.record_file(path, "0" * 64, "elf", f"raw/{path.replace('!/', '/')}", 10)
        project.store.set_file_info(path, info)


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        fill(p)
        yield p


def cve(cve_id: str, text: str, modified: str = "2024-01-02T00:00:00.000") -> dict:
    return {
        "cve": {
            "id": cve_id,
            "lastModified": modified,
            "descriptions": [{"lang": "es", "value": "otro"}, {"lang": "en", "value": text}],
        }
    }


class FakeServers:
    """OSV와 NVD의 응답을 흉내 낸다. 받은 요청을 적어 둔다."""

    def __init__(self, *, nvd_page: int = 2000, fail: str | None = None) -> None:
        self.requests: list[tuple[str, dict | None]] = []
        self.nvd_page = nvd_page
        self.fail = fail
        self.cves = {
            "cpe:2.3:a:busybox:busybox:1.30.1:*:*:*:*:*:*:*": [
                cve("CVE-2021-0001", "BusyBox wget does not validate certificates."),
                cve("CVE-2022-0002", "BusyBox awk use after free.", "2024-05-06T00:00:00.000"),
                cve("CVE-2023-0003", "BusyBox ash stack overflow."),
            ],
            "cpe:2.3:a:openssl:openssl:1.0.2k:*:*:*:*:*:*:*": [],
        }

    def __call__(self, url: str, body: dict | None = None) -> dict:
        check_url(url)
        self.requests.append((url, body))
        if self.fail and self.fail in url:
            raise OSError("Connection refused")
        if url == f"{OSV_API}/v1/querybatch":
            results = []
            for query in body["queries"]:
                assert set(query) <= {"package", "version", "page_token"}
                hit = query["package"] == {"name": "jquery", "ecosystem": "npm"}
                if hit and "page_token" not in query:
                    results.append({"vulns": [{"id": "GHSA-aaaa-0001"}], "next_page_token": "t2"})
                elif hit:
                    results.append({"vulns": [{"id": "GHSA-bbbb-0002"}]})
                else:
                    results.append({})
            return {"results": results}
        if url.startswith(f"{OSV_API}/v1/vulns/"):
            vuln_id = url.rsplit("/", 1)[1]
            return {
                "id": vuln_id,
                "summary": f"jQuery XSS ({vuln_id})",
                "modified": "2024-03-04T00:00:00Z",
                "affected": [],
            }
        if url.startswith(NVD_API):
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            assert set(query) == {"cpeName", "resultsPerPage", "startIndex"}
            found = self.cves.get(query["cpeName"][0], [])
            start = int(query["startIndex"][0])
            return {
                "totalResults": len(found),
                "vulnerabilities": found[start : start + self.nvd_page],
            }
        raise AssertionError(f"예상하지 못한 주소: {url}")


def known(project) -> list[tuple[str, str, str]]:
    return [
        (f.known_vuln.library, f.known_vuln.version, f.known_vuln.vuln_id)
        for f in project.store.list_findings(FindingKind.KNOWN_VULN)
    ]


# ---------------------------------------------------------------- 식별 (SCP-13)


def test_only_components_with_a_name_and_a_plain_version_are_looked_up(project):
    libraries = identify_libraries(project)
    assert [(lib.name, lib.version, lib.ecosystem, lib.package, lib.cpe) for lib in libraries] == [
        ("BusyBox", "1.30.1", None, None, "busybox:busybox"),
        ("Evil", "1.0", None, None, None),  # CPE로 쓸 수 없는 값은 버린다
        ("OpenSSL", "1.0.2K", None, None, "openssl:openssl"),
        ("jQuery", "1.12.4", "npm", "jquery", None),
        ("uHTTPd", "2023.06", None, None, None),
    ]
    # 같은 구성요소가 여러 파일에 있어도 한 번만 묻는다. 근거에는 처음 본 파일을 적는다.
    assert libraries[0].evidence.startswith(f"`{BUSYBOX}`: 파일 이름이")


# ---------------------------------------------------------------- 서버 조회


def test_osv_is_asked_by_package_name_and_version_only():
    jquery = Library("jQuery", "1.12.4", "x", "npm", "jquery")
    other = Library("Lodash", "4.17.0", "x", "npm", "lodash")
    servers = FakeServers()
    ids, records = query_osv([jquery, other], servers)
    assert ids == {jquery: ["GHSA-aaaa-0001", "GHSA-bbbb-0002"], other: []}  # 쪽 넘김을 따라간다
    assert sorted(records) == ["GHSA-aaaa-0001", "GHSA-bbbb-0002"]
    first_url, first_body = servers.requests[0]
    assert first_url == f"{OSV_API}/v1/querybatch"
    assert first_body == {
        "queries": [
            {"package": {"name": "jquery", "ecosystem": "npm"}, "version": "1.12.4"},
            {"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.0"},
        ]
    }


def test_osv_answer_of_the_wrong_length_is_an_error():
    lib = Library("jQuery", "1.12.4", "x", "npm", "jquery")
    with pytest.raises(ValueError, match="결과 수"):
        query_osv([lib], lambda url, body=None: {"results": []})


def test_nvd_is_asked_by_cpe_one_component_at_a_time_with_a_pause():
    busybox = Library("BusyBox", "1.30.1", "x", cpe="busybox:busybox")
    openssl = Library("OpenSSL", "1.0.2K", "x", cpe="openssl:openssl")
    servers = FakeServers(nvd_page=2)
    pauses: list[float] = []
    ids, records = query_nvd([busybox, openssl], servers, pauses.append)
    assert ids == {busybox: ["CVE-2021-0001", "CVE-2022-0002", "CVE-2023-0003"], openssl: []}
    assert records["CVE-2022-0002"] == {
        "id": "CVE-2022-0002",
        "summary": "BusyBox awk use after free.",  # 영어 설명을 고른다
        "modified": "2024-05-06T00:00:00.000",
    }
    urls = [url for url, _ in servers.requests]
    assert len(urls) == 3  # busybox 두 쪽, openssl 한 쪽
    names = [urllib.parse.parse_qs(urllib.parse.urlsplit(u).query)["cpeName"][0] for u in urls]
    assert names == [
        "cpe:2.3:a:busybox:busybox:1.30.1:*:*:*:*:*:*:*",
        "cpe:2.3:a:busybox:busybox:1.30.1:*:*:*:*:*:*:*",
        "cpe:2.3:a:openssl:openssl:1.0.2k:*:*:*:*:*:*:*",  # 버전은 소문자로
    ]
    assert all(body is None for _, body in servers.requests)
    # 키 없이 물을 수 있는 횟수를 넘지 않게, 첫 요청 뒤로는 사이를 둔다.
    assert pauses == [NVD_INTERVAL_SECONDS, NVD_INTERVAL_SECONDS]


# ---------------------------------------------------------------- 대조와 등록 (SCP-10, SCP-11)


def test_known_vulnerabilities_are_registered_as_their_own_kind(project):
    servers = FakeServers()
    summary = match_known_vulnerabilities(project, servers, lambda seconds: None)
    assert (summary.libraries, summary.unchecked) == (5, 2)  # CPE도 생태계도 없는 둘은 못 묻는다
    assert (summary.source, summary.error, summary.request) == (SOURCE_ONLINE, None, None)
    assert summary.registered == 5 and summary.records == 5
    assert sorted(known(project)) == [
        ("BusyBox", "1.30.1", "CVE-2021-0001"),
        ("BusyBox", "1.30.1", "CVE-2022-0002"),
        ("BusyBox", "1.30.1", "CVE-2023-0003"),
        ("jQuery", "1.12.4", "GHSA-aaaa-0001"),
        ("jQuery", "1.12.4", "GHSA-bbbb-0002"),
    ]
    finding = project.store.list_findings(FindingKind.KNOWN_VULN)[0]
    assert finding.category == "알려진 취약점" and finding.location == []
    assert finding.rationale.startswith("BusyBox 1.30.1: BusyBox ")
    assert BUSYBOX in finding.known_vuln.version_evidence  # 버전을 식별한 근거
    assert finding.origin.stage == "S1"
    # 버전 표기만으로 대조했음을 밝힌다. 도달 여부는 확인하지 않았다 (ESC-16).
    assert "버전 표기만으로 대조했다" in finding.unverified[0]
    # 부실 코드와는 따로 센다.
    assert project.store.list_findings(FindingKind.SLOPPY) == []
    data = project.store.get_meta(META_VULN_DATA)  # RPT-01: 출처와 기준 시각
    assert data["source"] == SOURCE_ONLINE and data["records"] == 5 and data["unchecked"] == 2
    assert data["newest_modified"] == "2024-05-06T00:00:00.000" and data["checked_at"]


def test_nothing_about_the_firmware_but_names_and_versions_is_sent(project):
    """NFR-02, NFR-07."""
    servers = FakeServers()
    match_known_vulnerabilities(project, servers, lambda seconds: None)
    sent = json.dumps(servers.requests, ensure_ascii=False)
    for private in ("fw.bin", "rootfs", "httpd", "busybox.static", "mips"):
        assert private not in sent
    hosts = {urllib.parse.urlsplit(url).hostname for url, _ in servers.requests}
    assert hosts == {"api.osv.dev", "services.nvd.nist.gov"}


def test_running_again_registers_nothing_twice(project):
    """OPS-02."""
    match_known_vulnerabilities(project, FakeServers(), lambda seconds: None)
    before = known(project)
    again = match_known_vulnerabilities(project, FakeServers(), lambda seconds: None)
    assert again.registered == 0 and known(project) == before


def test_failed_lookup_becomes_a_request_and_registers_nothing(project):
    summary = match_known_vulnerabilities(project, FakeServers(fail="nvd.nist.gov"), lambda s: None)
    assert summary.error == "OSError: Connection refused" and summary.registered == 0
    assert known(project) == []
    (request,) = project.requests.pending()
    assert request.type is RequestType.MATERIAL and not request.blocking  # REQ-08
    assert request.options == [OPTION_SUPPLIED, OPTION_SKIP]
    assert request.error_text == "OSError: Connection refused"  # REQ-04
    assert "버전이 식별된 공개 구성요소가 5개" in request.reason

    # 다음 실행에서 조회가 되면 요청은 거둔다.
    summary = match_known_vulnerabilities(project, FakeServers(), lambda seconds: None)
    assert summary.withdrawn == request.id and summary.registered == 5
    assert project.requests.pending() == []


def test_declined_request_is_not_raised_again(project):
    match_known_vulnerabilities(project, FakeServers(fail="osv.dev"), lambda seconds: None)
    (request,) = project.requests.pending()
    project.requests.respond(request.id, OPTION_SKIP)
    summary = match_known_vulnerabilities(project, FakeServers(fail="osv.dev"), lambda s: None)
    assert summary.error and summary.request is None and project.requests.pending() == []


def test_without_identified_components_nobody_is_asked(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        servers = FakeServers()
        summary = match_known_vulnerabilities(p, servers, lambda seconds: None)
        assert summary.libraries == 0 and servers.requests == []
        assert p.requests.pending() == []


# ---------------------------------------------------------------- 로컬 데이터


OSV_RECORD = {
    "id": "GHSA-local-0001",
    "summary": "jQuery < 3.0.0 XSS",
    "modified": "2023-01-01T00:00:00Z",
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "jquery"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "3.0.0"}]}],
        }
    ],
}


def test_version_ranges_of_local_records_are_compared():
    old = Library("jQuery", "1.12.4", "x", "npm", "jquery")
    new = Library("jQuery", "3.6.0", "x", "npm", "jquery")
    other = Library("Lodash", "1.0.0", "x", "npm", "lodash")
    native = Library("BusyBox", "1.30.1", "x", cpe="busybox:busybox")
    assert is_affected(old, OSV_RECORD) and not is_affected(new, OSV_RECORD)
    assert not is_affected(other, OSV_RECORD) and not is_affected(native, OSV_RECORD)
    listed = {
        "affected": [{"package": {"ecosystem": "npm", "name": "jquery"}, "versions": ["3.6.0"]}]
    }
    assert is_affected(new, listed) and not is_affected(old, listed)
    assert version_key("1.9.0") < version_key("1.10.0") < version_key("1.10.0-1")
    assert version_key("3.0.0-rc1") < version_key("3.0.0")


def local_project(tmp_path, config: str):
    root = tmp_path / "projects"
    data = tmp_path / "osv"
    data.mkdir()
    (data / "a.json").write_text(json.dumps(OSV_RECORD), encoding="utf-8")
    (data / "b.json").write_text(json.dumps([{"id": "X", "affected": []}, {"no": "id"}]), "utf-8")
    (data / "broken.json").write_text("{", encoding="utf-8")
    with create_project(root, "demo") as p:
        (p.directory / CONFIG_FILENAME).write_text(
            config.replace("DATA", str(data)), encoding="utf-8"
        )
    project = open_project(root, "demo")
    fill(project)
    return project, data


def test_local_osv_data_is_used_instead_of_the_servers(tmp_path):
    project, data = local_project(tmp_path, '[tools]\nvuln_data = "DATA"\n')
    with project:
        assert [r["id"] for r in load_osv(data)] == ["GHSA-local-0001", "X"]
        servers = FakeServers()
        summary = match_known_vulnerabilities(project, servers, lambda seconds: None)
        assert servers.requests == [] and summary.source == SOURCE_LOCAL
        assert known(project) == [("jQuery", "1.12.4", "GHSA-local-0001")]
        # 로컬 파일로는 네이티브 구성요소를 대조하지 못한다. 그 수를 숨기지 않는다.
        assert summary.unchecked == 4
        assert project.store.get_meta(META_VULN_DATA)["unchecked"] == 4


def test_local_only_setting_without_data_asks_for_it(tmp_path):
    project, _ = local_project(tmp_path, '[tools]\nvuln_lookup = "local"\n')
    with project:
        servers = FakeServers()
        summary = match_known_vulnerabilities(project, servers, lambda seconds: None)
        assert servers.requests == [] and summary.request is not None and known(project) == []
        assert "tools.vuln_lookup" in summary.request.reason
        assert "tools.vuln_data" in summary.request.todo


def test_network_is_refused_in_tests(project):
    """conftest가 실제 조회를 막는다. 막힌 조회는 요청으로 남는다."""
    summary = match_known_vulnerabilities(project, sleep=lambda seconds: None)
    assert summary.error and "네트워크를 쓰지 않는다" in summary.error
