"""Time Koi's in-process readiness updates in a release build with a controlled clock.

Usage: python readiness_bench.py PATH_TO_KOI_REPOSITORY
Requires Cargo, rustc and cached locked dependencies. No live services or probes.
"""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

RUST = r"""
use koi::kernel::{Kernel, clock::ManualClock, grant::CallerContext};
use koi_wire::{
    ExposurePolicy, Lifetime, Locality, OfferSpec, ReadinessMode, ReadinessReport,
    ReplaceOffersRequest,
};
fn main() {
    for n in [10, 100, 250, 500, 1000] {
        let clock = ManualClock::new(1000);
        let kernel = Kernel::with_clock(clock.clone());
        let op = CallerContext::local_operator();
        let offers = (0..n)
            .map(|i| OfferSpec {
                stable_id: i.to_string(),
                generation: "g1".into(),
                service_name: i.to_string(),
                kind: "_http._tcp".into(),
                host: "lab".into(),
                address: "127.0.0.1".into(),
                port: 8080 + i,
                locality: Locality::Loopback,
                network_scope: "lan".into(),
                scheme: "http".into(),
                project: "demo".into(),
                exposure: ExposurePolicy::LocalOnly,
                lifetime: Lifetime::Session,
                readiness: ReadinessMode::Reported,
                origin: "app".into(),
            })
            .collect();
        kernel
            .replace_offers(
                &op,
                ReplaceOffersRequest {
                    owner: "app".into(),
                    offers,
                },
            )
            .unwrap();
        let reports: Vec<_> = kernel
            .store()
            .endpoints
            .snapshot()
            .rows
            .iter()
            .map(|e| ReadinessReport {
                endpoint_id: e.endpoint_id.clone(),
                generation: "g1".into(),
                observer: "demo".into(),
                kind: "http".into(),
                ok: true,
                detail: "200".into(),
                ttl_ms: 60000,
            })
            .collect();
        for r in &reports {
            kernel.report_readiness(&op, r.clone()).unwrap();
        }
        let init = kernel.status().revision;
        for _ in 0..25 {
            clock.advance_ms(1000);
            kernel.tick();
        }
        let delta = kernel.status().revision - init;
        let mut times = vec![];
        let mut sweep = 0.;
        for i in 0..n.max(51) {
            let r = reports[(i % n) as usize].clone();
            clock.advance_ms(1);
            let t = std::time::Instant::now();
            kernel.report_readiness(&op, r).unwrap();
            let ms = t.elapsed().as_secs_f64() * 1000.;
            if i < n {
                sweep += ms;
            }
            times.push(ms);
        }
        times.sort_by(f64::total_cmp);
        println!(
            "{n} endpoints, idle revision delta {delta}, median {:.4} ms/report, sweep {sweep:.3} ms",
            times[times.len() / 2]
        );
    }
}
"""


def main(root):
    output = subprocess.check_output([
        "cargo", "build", "-p", "koi", "--lib", "--release", "--locked",
        "--offline", "--message-format=json-render-diagnostics"
    ], cwd=root)
    libs, dirs = {}, set()
    for line in output.splitlines():
        item = json.loads(line)
        if item["reason"] == "compiler-artifact":
            for lib in item["filenames"]:
                dirs.add(str(Path(lib).parent))
                if lib.endswith(".rlib"):
                    libs[item["target"]["name"]] = lib

    with TemporaryDirectory() as tmp:
        # Cargo may put each library in its own fingerprint directory.
        rsp = Path(tmp) / "deps.rsp"
        rsp.write_text("".join(f"-Ldependency={d}\n" for d in sorted(dirs)), encoding="utf8")
        exe = Path(tmp) / ("timings.exe" if sys.platform == "win32" else "timings")
        args = ["rustc", "--edition=2024", "-O", "--crate-name", "timings", "-o", str(exe)]
        for name in ("koi", "koi_wire"):
            args += ["--extern", f"{name}={libs[name]}"]
        subprocess.run(args + ["@" + str(rsp), "-"], input=RUST.encode(), cwd=root, check=True)
        subprocess.run([str(exe)], cwd=tmp, check=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
