"""Run the Linux machine installer in a fresh, disconnected Docker filesystem.

Pass the path of a Linux koi executable built for the container. The parent
streams exactly this file and the executable into Docker. No host mounts,
network access, package installation or privileged container are needed.
"""
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile


def run(binary):
    if not binary.is_file():
        raise FileNotFoundError(binary)
    with subprocess.Popen(
        [
            "docker", "run", "--rm", "--network=none", "-i", "-w", "/work",
            "rust:1.92-bookworm", "sh", "-ec",
            "tar xf - && chmod 755 koi && python3 -B -c 'import contract; contract.exercise()'",
        ],
        stdin=subprocess.PIPE,
    ) as child:
        with child.stdin as stream, tarfile.open(mode="w|", fileobj=stream) as archive:
            archive.add(binary.resolve(), arcname="koi", recursive=False)
            archive.add(Path(__file__).resolve(), arcname="contract.py", recursive=False)
        if child.wait():
            raise SystemExit("isolated installation test failed")


def exercise():
    if not Path("/.dockerenv").exists() or Path.cwd() != Path("/work"):
        raise RuntimeError("must run in the disposable Docker filesystem")
    koi = Path("/work/koi")
    trace = Path("/work/invocations")
    reject = Path("/work/reject")
    package = Path("/usr/bin/koi")
    assert not package.exists()
    shutil.copy2(koi, package)

    def invoke(exe, *args, ok=True):
        result = subprocess.run([exe, *args], capture_output=True, text=True, timeout=90)
        assert (result.returncode == 0) == ok, (args, result.stdout, result.stderr)
        return result.stdout

    def recorder(name):
        path = Path(name)
        assert not path.exists()
        # Discovery probes for unrelated OS services are read-only. No
        # firewall or resolver is active in this container.
        path.write_text(
            '#!/bin/sh\n'
            'case "$*" in\n'
            '  "is-active --quiet firewalld"|"is-active --quiet nftables"|"is-active --quiet systemd-resolved") exit 3;;\n'
            'esac\n'
            'echo "$0 $*" >> /work/invocations\n'
            '[ ! -e /work/reject ]\n'
        )
        path.chmod(0o755)

    def preview(exe, *args):
        output = invoke(exe, "install", "--machine", *args)
        return output.split("--- Service definition preview ---\n")[1].split("\nPass ")[0].strip()

    def apply(exe, *args, ok=True):
        return invoke(exe, "install", "--machine", "--apply", *args, ok=ok)

    def remove(ok=True):
        return invoke(koi, "uninstall", "--machine", "--apply", ok=ok)

    for backend, script, tools, status in [
        ("systemd", "/etc/systemd/system/koi.service", ["/usr/bin/systemctl"], "is-active"),
        ("OpenRC", "/etc/init.d/koi", ["/sbin/rc-service", "/sbin/rc-update"], "koi status"),
        ("runit", "/etc/sv/koi/run", ["/usr/bin/sv"], "sv check"),
    ]:
        native = Path(script)
        for tool in tools:
            recorder(tool)
        if backend == "systemd":
            Path("/run/systemd/system").mkdir(parents=True)
        if backend == "runit":
            Path("/var/service").mkdir(parents=True, exist_ok=True)
            Path("/etc/sv/koi/supervise").mkdir(parents=True)
        native.parent.mkdir(parents=True, exist_ok=True)
        trace.write_text("")
        native.write_text("operator")
        apply(package, ok=False)
        assert native.read_text() == "operator" and not trace.read_text()
        native.unlink()
        apply(koi, ok=False)  # Conflicting standalone + package.
        if backend != "systemd":
            invoke(package, "install", "--machine", "--service-user", "svc", ok=False)
        else:
            assert "User=svc" in preview(package, "--service-user", "svc")
            apply(package, "--service-user", "svc", ok=False)
        assert not trace.read_text()
        expected = preview(package, "--relaxed")
        assert "/usr/bin/koi" in expected
        reject.touch()
        apply(package, "--relaxed", ok=False)
        reject.unlink()
        apply(package, "--relaxed")
        assert native.read_text().strip() == expected
        assert not Path("/usr/local/bin/koi").exists()
        assert status in trace.read_text()
        original = native.read_bytes()
        native.write_bytes(original + b"# edited")
        before = trace.read_text()
        remove(ok=False)
        assert before == trace.read_text()
        native.write_bytes(original)
        extra = native.parent / "local.conf"
        extra.write_text("unmanaged")
        remove()
        remove()
        assert extra.read_text() == "unmanaged" and not native.exists() and package.is_file()
        extra.unlink()
        for tool in tools:
            Path(tool).unlink()
        if backend == "systemd":
            Path("/run/systemd/system").rmdir()
        print(backend, "package, preview, refusal, retry and removal passed", flush=True)

    package.unlink()
    recorder("/usr/bin/sv")
    expected = preview(koi)
    apply(koi)
    native = Path("/etc/sv/koi/run")
    assert native.read_text().strip() == expected
    binary = Path("/usr/local/bin/koi")
    assert binary.exists()
    binary.write_text("independent")
    remove(ok=False)
    assert binary.read_text() == "independent" and native.is_file()
    shutil.copy2(koi, binary)
    remove()
    assert not binary.exists()
    print("runit standalone ownership and teardown passed")


if __name__ == "__main__":
    run(Path(sys.argv[1]))
