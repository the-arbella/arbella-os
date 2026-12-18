#!/usr/bin/env python3
"""The product's old name (mastersos) may not come back: check-tree.sh item 86, run from the top of the repository.

Every tracked file and path is scanned. What may stay is listed here, each with its reason; nothing else is let through.
Prints file:line of each other use and exits 1; `--self-test` checks the scan itself.
"""
import re
import subprocess
import sys

# History: designs, plans, measurements and acceptance records say what things were called then
SKIP = re.compile(
    r"(docs/plans|docs/specs|lab|spikes)/"
    r"|image/lab/[a-z-]+-acceptance\.md$"
    r"|core/agent/tests/fixtures/shim/pcrlock-log-15\.7\.json$"  # a boot log measured on a machine
    r"|image/patches/authd-oidc/"  # carried patches: identifiers, test names and marker lines inside them
    r"|image/tests/old-name-check\.py$"
)

# Signed settings and the settings server use these until the self-hosted format replaces them
PROTOCOL = [
    r"mastersos-(?:bundle|heartbeat|keyprobe|escrow-recipients?|kit)-v1",  # prefixes of signed messages
    r"mastersos-wifi:",  # what the UUID of a Wi-Fi connection is derived from
    r"(?i:x-mastersos-(?:device-secret|device|fetch-token|version))",  # headers
    r"(?i:mastersos_claims)",  # settings key, its lint codes and its feature flag
    r"(?i:mastersoskit)",  # a wrong prefix in the school key file's tests (the right one is masterskit)
    r"client_id(?:\\?\")?\s*[=:]\s*\\?\"mastersos(?:/[^\"\\]*)?\\?\"|client_id=mastersos\b",  # sign-in client, push client
    r"\"mastersos/s(?:[/.][^\"]*)?\"",  # push topics
    r"schools/[^\s\"'`]*?/mastersos(?=[/\"`])",  # the server's routes
    r"--platform mastersos\b|\bmastersos (?:enable|fetch-token)\b",  # the server's own command line
    r"\b(?:__)?mastersos\.exit\b|\b__mastersos\b",  # the object schools' inject scripts call
]
# Names outside this repository: certificates, keys, buckets, roles, secrets, accounts
OUTSIDE = [
    r"MastersOS (?:lab )?(?:Secure Boot|PCR|updates)|MastersOS lab test CA",
    r"mastersos-release-keys",  # directory in the key archive, its file name, bucket and stack
    r"mastersos-os-ci-publisher|mastersos-os-111122223333|mastersos-publish\b",
    r"secrets\.MASTERSOS_[A-Z0-9_]+|^ +MASTERSOS_DENYLIST:$",
    r"\d{4}-\d\d-\d\d-[a-z0-9-]*mastersos[a-z0-9-]*\.md",  # titles of historical documents
    r"mastersos@\d+\.|chown -R mastersos:",  # account on the build host
]
# Read by, or defined in, the carried broker patches (their contents are fixed)
PATCHES = [
    r"MASTERSOS_AUTH_CODE",
    # Until the agent switch-over (plan Task 6) rewrites the agent's broker-patch writer and its tests:
    r"# mastersos: (?:allowed domains|issuer profile) required \(patch 000[67]\)",
    r"mastersos(?:DomainsFile|FactsFile|RequiredMarker|WriteFactsFile)",
]
# Only in some files
ONLY = [
    (r"core/agent/src/push\.rs$", r"(?<=USERNAME: &str = )\"mastersos\""),  # the token's issuer on the server
    (r"(?:kiosk-platform|kiosk-extension)/.*\.js$",  # the inject object's variable and parameter
     r"(?<=const )mastersos(?= = )|(?<=\(function \()mastersos(?=\))|(?<=call\(window, )mastersos(?=\))|(?<== )mastersos(?=;)"
     r"|(?<=one parameter, )mastersos(?=,)"),
    (r".*\.md$", r"MASTERSOS_(?:OS_BUCKET|OS_CDN|OS_PUBLISH_ROLE|RELEASE_KEYS_AGE_B64|AGE_PASSPHRASE|LAB_KEYS_B64)\b"),  # secrets
]
ANY = re.compile("|".join(f"(?:{p})" for p in PROTOCOL + OUTSIDE + PATCHES), re.M)
OLD = re.compile(r"mastersos", re.I)


def scan(path, text):
    """Lines of `text` with the old name where it is not allowed, as file:line: text."""
    if SKIP.match(path):
        return []
    bad = [f"{path}: the path has the old name"] if OLD.search(path) else []
    if text is None or not OLD.search(text):
        return bad
    rest = ANY.sub("", text)
    for where, pattern in ONLY:
        if re.match(where, path):
            rest = re.sub(pattern, "", rest)
    for n, (line, left) in enumerate(zip(text.split("\n"), rest.split("\n")), 1):
        if OLD.search(left):
            bad.append(f"{path}:{n}: {line.strip()[:140]}")
    return bad


def self_test():
    bad = [
        ("core/agent/src/a.rs", 'const DIR: &str = "/var/lib/mastersos";'),
        ("core/agent/src/a.rs", "use mastersos_bundle::Seed;"),
        ("core/agent/src/a.rs", 'const USERNAME: &str = "mastersos";'),
        ("core/cli/src/a.rs", 'std::env::var("MASTERSOS_HOME")'),
        ("core/bundle/src/a.rs", 'b"mastersos-other-v1\\n"'),
        ("image/mkosi.conf", "ImageId=MastersOS"),
        ("image/mkosi.conf", "# MastersOS is an operating system"),
        ("image/mkosi.extra/usr/lib/systemd/system/mastersos-update.service", ""),
        ("README.md", "MastersOS Secure Boot 2026 is the certificate of MastersOS"),
    ]
    good = [
        ("core/bundle/src/a.rs", 'b"mastersos-bundle-v1\\n" "X-Mastersos-Version" mastersos_claims'),
        ("core/agent/src/push.rs", 'pub const USERNAME: &str = "mastersos";'),
        ("docs/plans/a.md", "/var/lib/mastersos"),
        ("image/docs/keys.md", "CN `MastersOS Secure Boot 2026`, `MASTERSOS_LAB_KEYS_B64`"),
    ]
    wrong = [f"not reported: {p}: {t}" for p, t in bad if not scan(p, t)]
    wrong += [f"reported: {line}" for p, t in good for line in scan(p, t)]
    return wrong


def main():
    out = self_test()
    if "--self-test" not in sys.argv[1:]:
        for path in subprocess.run(["git", "ls-files", "-z"], check=True, capture_output=True).stdout.decode().split("\0"):
            if not path:
                continue
            try:
                text = open(path, encoding="utf-8").read()
            except (UnicodeDecodeError, IsADirectoryError, FileNotFoundError):
                text = None
            out += scan(path, text)
    print("\n".join(out))
    return 1 if out else 0


sys.exit(main())
