"""Capture real suitescan runs: a healthy host and an expired-certificate host."""
import os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def main():
    env = dict(os.environ, SUITESCAN_FORCE_COLOR="1")
    def run(*argv):
        out = subprocess.run([sys.executable, os.path.join(ROOT, "suitescan.py")] + list(argv),
                             env=env, capture_output=True, text=True)
        return out.stdout + (out.stderr or "")
    good = run("github.com")
    bad = run("expired.badssl.com")
    open(os.path.join(ROOT, "docs", "healthy.txt"), "w").write(good)
    open(os.path.join(ROOT, "docs", "expired.txt"), "w").write(bad)
    print("captured")

if __name__ == "__main__":
    main()
