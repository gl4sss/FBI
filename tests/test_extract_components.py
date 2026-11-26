"""S1 구성요소 식별과 참조 해시 대조 (SCP-01, SCP-13, NFR-07).

공개 구성요소를 그대로 넣은 파일만 해시로 가려 제외한다. 일치하지 않거나 참조가 없는 파일은
아무것도 정하지 않고 범위 선정에 넘긴다.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import tarfile

import pytest

from fbi.config import CONFIG_FILENAME
from fbi.extract.components import (
    collect,
    component_rules,
    find_references,
    find_rootfs,
    identify_js,
    identify_native,
    js_rules,
    read_release,
)
from fbi.extract.hashref import (
    REASON_PREFIX,
    STATUS_MATCH,
    STATUS_MISMATCH,
    STATUS_NONE,
    cdnjs_reference,
    ipk_file_hashes,
    load_hash_lists,
    openwrt_feed_urls,
    parse_package_index,
    run_hash_check,
    sri_sha512,
)
from fbi.extract.inventory import add_target, load_entries, run_inventory
from fbi.extract.net import ALLOWED_HOSTS, check_url
from fbi.models.records import Scope
from fbi.project import create_project, open_project
from helpers import inner, make_elf, make_firmware

BUSYBOX = make_elf(tail=b"\x00BusyBox v1.36.1 (2024-01-01 00:00:00 UTC) multi-call binary.\x00")
DNSMASQ = make_elf(imported=("recvfrom", "bind"), tail=b"\x00dnsmasq-2.90\x00vendor patch\x00")
HTTPD = make_elf(
    big=True, imported=("system", "recv", "bind", "listen", "nvram_get"), needed=("libnvram.so",)
)
JQUERY = (
    "/*! jQuery v3.6.0 | (c) OpenJS Foundation and other contributors */\n!function(e,t){}();\n"
)
JQUERY_OLD = "/*!\n * jQuery JavaScript Library v1.12.4\n */\nvar vendor_patch = 1;\n"
RELEASE = (
    "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.5'\nDISTRIB_TARGET='ramips/mt7621'\n"
    "DISTRIB_ARCH='mipsel_24kc'\nDISTRIB_DESCRIPTION='OpenWrt 23.05.5 r24106'\n"
)
STATUS = (
    "Package: busybox\nVersion: 1.36.1-1\nStatus: install ok installed\n\n"
    "Package: dnsmasq\nVersion: 2.90-2\nStatus: install ok installed\n\n"
    "Package: base-files\nVersion: 1554\nStatus: install ok installed\n\n"
    "Package: bad name!\nVersion: 1\n"
)
FILES = {
    "rootfs/etc/openwrt_release": RELEASE,
    "rootfs/usr/lib/opkg/status": STATUS,
    "rootfs/usr/lib/opkg/info/busybox.list": "/bin/busybox\n",
    "rootfs/usr/lib/opkg/info/dnsmasq.list": "/usr/sbin/dnsmasq\n/etc/dnsmasq.conf\n",
    "rootfs/usr/lib/opkg/info/base-files.list": "/etc/banner\n",
    "rootfs/bin/busybox": BUSYBOX,
    "rootfs/usr/sbin/dnsmasq": DNSMASQ,
    "rootfs/etc/dnsmasq.conf": "# vendor defaults\nno-resolv\n",
    "rootfs/etc/banner": "OpenWrt\n",
    "rootfs/usr/sbin/httpd": HTTPD,
    "rootfs/etc/init.d/rcS": "#!/bin/sh\n/usr/sbin/httpd -p 80 &\n/usr/sbin/dnsmasq\n",
    "rootfs/etc/inittab": "::sysinit:/etc/init.d/rcS\n::respawn:/usr/sbin/httpd\n",
    "rootfs/www/js/jquery.min.js": JQUERY,
    "rootfs/www/js/jquery-1.12.4.js": JQUERY_OLD,
}
BASE = "https://downloads.openwrt.org/releases/23.05.5"
TARGET_FEED = f"{BASE}/targets/ramips/mt7621/packages"
BASE_FEED = f"{BASE}/packages/mipsel_24kc/base"


def make_ipk(files: dict[str, bytes]) -> bytes:
    """OpenWrt의 패키지 파일. gzip으로 묶은 tar 안에 `data.tar.gz`가 있다."""

    def tar_gz(members: dict[str, bytes]) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        return buffer.getvalue()

    data = tar_gz({f"./{name}": content for name, content in files.items()})
    return tar_gz({"./debian-binary": b"2.0\n", "./data.tar.gz": data, "./control.tar.gz": b""})


def index_text(packages: list[tuple[str, str, bytes]]) -> str:
    stanzas = []
    for name, version, ipk in packages:
        stanzas.append(
            f"Package: {name}\nVersion: {version}\nDepends: libc\n"
            f"Filename: {name}_{version}_mipsel_24kc.ipk\nSize: {len(ipk)}\n"
            f"SHA256sum: {hashlib.sha256(ipk).hexdigest()}\n"
            "Description:  A package\n with a second line\n"
        )
    return "\n".join(stanzas)


class FakeNet:
    """주소 → 응답. 목록에 없는 주소는 연결 실패로 흉내 낸다."""

    def __init__(self, pages: dict[str, bytes]) -> None:
        self.pages = pages
        self.seen: list[str] = []

    def __call__(self, url: str) -> bytes:
        check_url(url)  # 허용한 상대가 아니면 여기서 걸린다
        self.seen.append(url)
        if url not in self.pages:
            raise OSError(f"404: {url}")
        return self.pages[url]


def sri(text: str) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(text.encode()).digest()).decode()


def default_net() -> FakeNet:
    busybox_ipk = make_ipk({"bin/busybox": BUSYBOX})
    dnsmasq_ipk = make_ipk(
        {"usr/sbin/dnsmasq": make_elf(tail=b"upstream"), "etc/dnsmasq.conf": b"# upstream\n"}
    )
    index = index_text([("busybox", "1.36.1-1", busybox_ipk), ("dnsmasq", "2.90-2", dnsmasq_ipk)])
    return FakeNet(
        {
            f"{BASE_FEED}/Packages": gzip.compress(index.encode()),  # 압축된 목록도 읽는다
            f"{TARGET_FEED}/Packages": b"",
            f"{BASE_FEED}/busybox_1.36.1-1_mipsel_24kc.ipk": busybox_ipk,
            f"{BASE_FEED}/dnsmasq_2.90-2_mipsel_24kc.ipk": dnsmasq_ipk,
            "https://api.cdnjs.com/libraries/jquery/3.6.0?fields=sri": json.dumps(
                {"sri": {"jquery.min.js": sri(JQUERY), "jquery.js": sri("other")}}
            ).encode(),
            "https://api.cdnjs.com/libraries/jquery/1.12.4?fields=sri": json.dumps(
                {"sri": {"jquery.js": sri("the upstream file")}}
            ).encode(),
        }
    )


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        add_target(p, make_firmware(tmp_path / "fw.zip", FILES))
        run_inventory(p)
        yield p


def hashes(project) -> dict[str, dict]:
    infos = project.store.file_infos()
    return {
        path.split("rootfs/", 1)[1]: info.get("hash", {})
        for path, info in infos.items()
        if "rootfs/" in path
    }


def scope_of(project, suffix: str) -> tuple[str | None, str | None]:
    path = inner(project, suffix)
    row = next(r for r in project.store.list_files() if r["container_path"] == path)
    return row["scope"], row["reason"]


# ---------------------------------------------------------------- 이름과 버전 (SCP-13)


def test_native_component_is_named_by_file_name_and_versioned_by_its_strings():
    rules = component_rules()
    found = identify_native("busybox", BUSYBOX, rules)
    assert (found["name"], found["version"], found["cpe"]) == (
        "BusyBox",
        "1.36.1",
        "busybox:busybox",
    )
    assert "BusyBox v1.36.1" in found["evidence"]
    ssl = identify_native("libcrypto.so.1.1", b"...OpenSSL 1.1.1w  11 Sep 2023...", rules)
    assert (ssl["name"], ssl["version"]) == ("OpenSSL", "1.1.1w")
    ssh = identify_native("dropbear", b"SSH-2.0-dropbear_2022.83\r\n", rules)
    assert (ssh["name"], ssh["version"]) == ("Dropbear SSH", "2022.83")
    # 버전 표기가 없으면 이름만 안다. CPE가 없는 구성요소도 있다.
    libc = identify_native("libc.so.6", b"no banner", rules)
    assert libc["name"] == "C 표준 라이브러리" and "version" not in libc and "cpe" not in libc
    # 목록에 없는 이름은 식별하지 않는다. 본문에 남의 버전 표기가 있어도 그렇다 (SCP-02).
    assert identify_native("httpd", b"BusyBox v1.36.1", rules) is None
    assert identify_native("vendor_busybox_helper", BUSYBOX, rules) is None


def test_javascript_library_is_identified_by_banner_or_file_name():
    rules = js_rules()
    found = identify_js("jquery.min.js", JQUERY, rules)
    assert (found["name"], found["version"], found["npm"], found["cdnjs"]) == (
        "jQuery",
        "3.6.0",
        "jquery",
        "jquery",
    )
    by_name = identify_js("jquery-1.12.4.min.js", "!function(){}();", rules)
    assert by_name["version"] == "1.12.4" and "파일 이름" in by_name["evidence"]
    # 머리 주석의 버전이 파일 이름보다 믿을 만하다.
    both = identify_js("jquery-1.0.0.js", JQUERY, rules)
    assert both["version"] == "3.6.0" and "머리 주석" in both["evidence"]
    assert identify_js("app.js", "function login() {}", rules) is None
    assert identify_js("jquery.cookie.js", "// a plugin", rules) is None


def test_release_file_is_read_as_plain_values():
    release = read_release(RELEASE)
    assert release["DISTRIB_RELEASE"] == "23.05.5" and release["DISTRIB_ARCH"] == "mipsel_24kc"
    assert release["DISTRIB_DESCRIPTION"] == "OpenWrt 23.05.5 r24106"


def test_root_filesystem_is_found_through_the_package_records(project):
    (root,) = find_rootfs(project, load_entries(project))
    assert root.prefix == "fw.zip!/fw.zip.d/rootfs/"
    assert root.release["DISTRIB_RELEASE"] == "23.05.5"
    # 이름이나 버전이 이상한 패키지는 버린다. 바깥에 보낼 값이기 때문이다.
    assert root.packages == {"busybox": "1.36.1-1", "dnsmasq": "2.90-2", "base-files": "1554"}
    assert root.owners == {
        "bin/busybox": "busybox",
        "usr/sbin/dnsmasq": "dnsmasq",
        "etc/dnsmasq.conf": "dnsmasq",
        "etc/banner": "base-files",
    }


def test_references_show_who_names_an_executable(project):
    references = find_references(project, load_entries(project))
    httpd = references[inner(project, "usr/sbin/httpd")]
    assert httpd == ["fw.zip.d/rootfs/etc/init.d/rcS", "fw.zip.d/rootfs/etc/inittab"]
    assert "fw.zip.d/rootfs/etc/init.d/rcS" in references[inner(project, "usr/sbin/dnsmasq")]
    assert "fw.zip.d/rootfs/etc/inittab" not in references[inner(project, "usr/sbin/dnsmasq")]
    # busybox의 이름은 패키지 관리자의 기록에만 나온다. 시작 스크립트는 그것을 적지 않았다.
    busybox = references.get(inner(project, "bin/busybox"), [])
    assert all("/opkg/" in path for path in busybox)
    # 자기 자신에 나오는 이름은 세지 않는다.
    assert "fw.zip.d/rootfs/etc/init.d/rcS" not in references.get(inner(project, "init.d/rcS"), [])


def test_identification_is_collected_per_file_and_is_stable(project):
    infos = collect(project)
    httpd = infos[inner(project, "usr/sbin/httpd")]
    assert httpd["elf"]["arch"] == "mips-be-32" and httpd["elf"]["needed"] == ["libnvram.so"]
    assert httpd["elf"]["notable_imports"] == ["system", "bind", "listen", "recv", "nvram_get"]
    assert httpd["reference_count"] == 2 and "component" not in httpd
    busybox = infos[inner(project, "bin/busybox")]
    assert busybox["component"]["version"] == "1.36.1"
    assert busybox["package"] == {"manager": "opkg", "name": "busybox", "version": "1.36.1-1"}
    assert infos[inner(project, "jquery.min.js")]["component"]["cdnjs"] == "jquery"
    assert project.store.file_infos() == infos
    assert collect(project) == infos  # 다시 모아도 같다
    # 식별은 범위를 정하지 않는다.
    assert scope_of(project, "bin/busybox") == (None, None)


def test_setuid_bit_is_recorded(project):
    path = project.directory / "evidence" / "raw/fw.zip/fw.zip.d/rootfs/usr/sbin/httpd"
    path.chmod(0o4755)
    if not path.stat().st_mode & 0o4000:
        pytest.skip("이 파일 시스템은 setuid 비트를 두지 못한다")
    run_inventory(project)
    infos = collect(project)
    assert infos[inner(project, "usr/sbin/httpd")]["setuid"] is True
    assert "setuid" not in infos[inner(project, "bin/busybox")]


# ---------------------------------------------------------------- 참조의 형식


def test_local_hash_lists_are_read_in_sha256sum_format(tmp_path):
    digest = hashlib.sha256(BUSYBOX).hexdigest()
    (tmp_path / "known.txt").write_text(
        f"{digest}  busybox 1.36.1\n{digest.upper()} *duplicate\nnot a hash line\n",
        encoding="utf-8",
    )
    known = load_hash_lists(("known.txt", "missing.txt"), tmp_path)
    assert known == {digest: "busybox 1.36.1 (known.txt)"}
    assert load_hash_lists((str(tmp_path / "known.txt"),), tmp_path / "elsewhere") == known


def test_package_index_and_package_contents_are_parsed():
    ipk = make_ipk({"bin/busybox": BUSYBOX, "etc/x.conf": b"a\n"})
    index = parse_package_index(index_text([("busybox", "1.36.1-1", ipk)]))
    assert index == {
        ("busybox", "1.36.1-1"): (
            "busybox_1.36.1-1_mipsel_24kc.ipk",
            hashlib.sha256(ipk).hexdigest(),
        )
    }
    assert ipk_file_hashes(ipk) == {
        "bin/busybox": hashlib.sha256(BUSYBOX).hexdigest(),
        "etc/x.conf": hashlib.sha256(b"a\n").hexdigest(),
    }
    # 파일 이름이 경로처럼 생긴 항목은 받지 않는다. 주소에 넣을 값이기 때문이다.
    bad = "Package: x\nVersion: 1\nFilename: ../../x.ipk\nSHA256sum: " + "0" * 64 + "\n"
    assert parse_package_index(bad) == {}


def test_feed_addresses_are_built_only_from_a_plain_release():
    label, feeds = openwrt_feed_urls(read_release(RELEASE))
    assert label == "OpenWrt 23.05.5 (mipsel_24kc)"
    assert feeds[0] == f"{TARGET_FEED}" and feeds[1] == BASE_FEED and len(feeds) == 6
    for url in feeds:
        check_url(f"{url}/Packages")
    plain = {"DISTRIB_ID": "OpenWrt", "DISTRIB_RELEASE": "23.05.5", "DISTRIB_ARCH": "mipsel_24kc"}
    # 벤더가 고친 판본, 개발판, 이상한 값은 묻지 않는다. 펌웨어에서 온 글을 주소에 넣지 않는다.
    assert openwrt_feed_urls(plain | {"DISTRIB_ID": "VendorOS"}) is None
    assert openwrt_feed_urls(plain | {"DISTRIB_RELEASE": "SNAPSHOT"}) is None
    assert openwrt_feed_urls(plain | {"DISTRIB_RELEASE": "23.05.5/../../x"}) is None
    assert openwrt_feed_urls(plain | {"DISTRIB_ARCH": "a/b"}) is None
    assert openwrt_feed_urls({}) is None
    _, without_target = openwrt_feed_urls(plain | {"DISTRIB_TARGET": "../evil"})
    assert len(without_target) == 5 and all("evil" not in url for url in without_target)


def test_only_the_fixed_hosts_may_be_contacted():
    """NFR-07: 상대는 고정되어 있다. 펌웨어에서 나온 주소로는 통신하지 않는다."""
    assert ALLOWED_HOSTS == {
        "api.osv.dev",
        "services.nvd.nist.gov",
        "downloads.openwrt.org",
        "api.cdnjs.com",
    }
    check_url("https://api.cdnjs.com/libraries/jquery/3.6.0?fields=sri")
    for url in (
        "http://api.cdnjs.com/libraries/jquery",  # 평문
        "https://update.vendor.example/fw.bin",
        "https://api.cdnjs.com.evil.example/x",
        "https://api.cdnjs.com:8443/x",
        "https://user@evil.example/x",
        "file:///etc/passwd",
    ):
        with pytest.raises(ValueError, match="허용하지 않은 주소"):
            check_url(url)


def test_network_is_refused_in_tests():
    from fbi.extract import hashref, net

    with pytest.raises(OSError):
        net.http_get("https://api.cdnjs.com/libraries/jquery/3.6.0?fields=sri")
    with pytest.raises(OSError):
        hashref.http_get("https://api.cdnjs.com/libraries/jquery/3.6.0?fields=sri")


def test_cdnjs_names_and_versions_are_checked_before_they_go_into_an_address(tmp_path):
    from fbi.extract.hashref import _Cache

    net = default_net()
    cache = _Cache(tmp_path / "cache")
    assert cdnjs_reference("jquery", "3.6.0", net, cache) == sorted([sri(JQUERY), sri("other")])
    assert (
        cdnjs_reference("jquery", "3.6.0", net, cache) and len(net.seen) == 1
    )  # 두 번 묻지 않는다
    assert cdnjs_reference("../x", "1.0", net, cache) is None
    assert cdnjs_reference("jquery", "1.0?x=y", net, cache) is None
    assert len(net.seen) == 1
    assert sri_sha512(JQUERY.encode()) == sri(JQUERY)


# ---------------------------------------------------------------- 대조


def test_only_files_identical_to_the_public_distribution_are_excluded(project):
    collect(project)
    net = default_net()
    summary = run_hash_check(project, net)
    found = hashes(project)
    # 일치: 공개 배포판을 그대로 넣었다. 검토에서 뺀다.
    assert found["bin/busybox"]["status"] == STATUS_MATCH
    assert (
        "OpenWrt 23.05.5 (mipsel_24kc)의 패키지 busybox 1.36.1-1" in found["bin/busybox"]["source"]
    )
    scope, reason = scope_of(project, "bin/busybox")
    assert scope == Scope.EXCLUDED and reason.startswith(REASON_PREFIX) and "busybox" in reason
    assert found["www/js/jquery.min.js"] == {
        "status": STATUS_MATCH,
        "source": "cdnjs의 jquery 3.6.0",
    }
    assert scope_of(project, "jquery.min.js")[0] == Scope.EXCLUDED
    # 불일치: 고쳤을 수도, 다시 컴파일했을 수도 있다. 여기서는 정하지 않는다.
    for name in ("usr/sbin/dnsmasq", "etc/dnsmasq.conf", "www/js/jquery-1.12.4.js"):
        assert found[name]["status"] == STATUS_MISMATCH, name
        assert scope_of(project, name) == (None, None)
    # 참조 없음: 견줄 상대가 없다. 역시 정하지 않는다.
    assert found["usr/sbin/httpd"] == {"status": STATUS_NONE}
    assert found["etc/banner"] == {"status": STATUS_NONE}  # 패키지가 목록에 없다
    assert scope_of(project, "usr/sbin/httpd") == (None, None)
    assert (summary.matched, summary.mismatched) == (2, 3)
    assert summary.sources == ["OpenWrt 23.05.5 (mipsel_24kc)", "cdnjs"]
    # 닿지 않는 피드는 기록만 하고 넘어간다.
    assert len(summary.errors) == 4 and all("Packages" in e for e in summary.errors)


def test_only_names_and_versions_leave_the_machine(project):
    """NFR-02: 펌웨어의 내용은 보내지 않는다. 주소에는 판본, 아키텍처, 이름, 버전만 든다."""
    collect(project)
    net = default_net()
    run_hash_check(project, net)
    for url in net.seen:
        assert url.startswith(("https://downloads.openwrt.org/", "https://api.cdnjs.com/"))
        assert "rootfs" not in url and "httpd" not in url and "fw.zip" not in url
    # 파일이 목록에 없는 패키지(base-files)는 내려받지 않는다.
    assert not any("base-files" in url for url in net.seen)


def test_references_are_cached_between_runs(project):
    collect(project)
    net = default_net()
    run_hash_check(project, net)
    first = len(net.seen)
    again = default_net()
    run_hash_check(project, again)
    # 받아 둔 목록과 패키지는 다시 받지 않는다. 닿지 않았던 피드만 다시 묻는다.
    assert not any(url.endswith(".ipk") or "cdnjs" in url for url in again.seen)
    assert len(again.seen) < first


def test_package_whose_hash_differs_from_the_index_is_not_trusted(project):
    collect(project)
    net = default_net()
    net.pages[f"{BASE_FEED}/busybox_1.36.1-1_mipsel_24kc.ipk"] = make_ipk({"bin/busybox": b"evil"})
    summary = run_hash_check(project, net)
    assert any("패키지의 해시가 목록과 다르다" in e for e in summary.errors)
    assert hashes(project)["bin/busybox"] == {"status": STATUS_NONE}
    assert scope_of(project, "bin/busybox") == (None, None)


def test_unreachable_sources_decide_nothing(project):
    collect(project)
    summary = run_hash_check(project, FakeNet({}))
    assert summary.matched == summary.mismatched == 0 and summary.errors
    assert {h["status"] for h in hashes(project).values() if h} == {STATUS_NONE}
    assert scope_of(project, "bin/busybox") == (None, None)


def test_vendor_release_is_never_looked_up(tmp_path):
    files = dict(FILES)
    files["rootfs/etc/openwrt_release"] = RELEASE.replace("'OpenWrt'", "'VendorWrt'")
    with create_project(tmp_path / "projects", "demo") as p:
        add_target(p, make_firmware(tmp_path / "fw.zip", files))
        run_inventory(p)
        collect(p)
        net = default_net()
        run_hash_check(p, net)
        assert not any("openwrt" in url for url in net.seen)
        assert hashes(p)["bin/busybox"] == {"status": STATUS_NONE}


def configured(tmp_path, text: str):
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        (p.directory / CONFIG_FILENAME).write_text(text, encoding="utf-8")
        digest = hashlib.sha256(HTTPD).hexdigest()
        (p.directory / "known.sha256").write_text(f"{digest}  vendor-sdk httpd 1.0\n", "utf-8")
    project = open_project(root, "demo")
    add_target(project, make_firmware(tmp_path / "fw.zip", FILES))
    run_inventory(project)
    collect(project)
    return project


def test_local_only_setting_asks_nobody(tmp_path):
    with configured(
        tmp_path, '[tools]\nhash_lookup = "local"\nhash_lists = ["known.sha256"]\n'
    ) as p:
        net = default_net()
        summary = run_hash_check(p, net)
        assert net.seen == []
        assert summary.sources == ["로컬 해시 목록"] and summary.matched == 1
        assert hashes(p)["usr/sbin/httpd"] == {
            "status": STATUS_MATCH,
            "source": "로컬 해시 목록의 vendor-sdk httpd 1.0 (known.sha256)",
        }
        assert scope_of(p, "usr/sbin/httpd")[0] == Scope.EXCLUDED
        assert hashes(p)["bin/busybox"] == {"status": STATUS_NONE}


def test_local_list_comes_before_the_online_sources(tmp_path):
    with configured(tmp_path, '[tools]\nhash_lists = ["known.sha256"]\n') as p:
        summary = run_hash_check(p, default_net())
        assert summary.sources[0] == "로컬 해시 목록" and summary.matched == 3


def test_files_already_classified_are_left_alone(project):
    collect(project)
    path = inner(project, "bin/busybox")
    project.store.set_file_scope(path, Scope.IN_SCOPE, "사용자가 검토하기로 함")
    run_hash_check(project, default_net())
    assert scope_of(project, "bin/busybox") == (Scope.IN_SCOPE, "사용자가 검토하기로 함")
