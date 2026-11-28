#!/usr/bin/env python3

import argparse
import urllib.request
import re
import ipaddress
import json
import hashlib
import tempfile
import os
from collections import Counter
from pathlib import Path
from datetime import datetime, timezone

VERSION = "1.1.0"

BASE = Path(__file__).resolve().parent
OUTPUT = BASE / "output"
CONFIG = BASE / "config"

SOURCE = (
    "https://raw.githubusercontent.com/"
    "limbopro/Adblock4limbo/main/Adblock4limbo.list"
)

MIN_RULES = 100
MAX_CHANGE = 0.20
MAX_DOWNLOAD = 5 * 1024 * 1024

REVIEW_DOMAINS = {
    "playersb.com",
    "mm9842.com",
    "fanza.cc",
    "addthis.com",
    "amung.us",
    "www.govshenzhen.cn",
    "jspassport.ssl.qhimg.com",
    "mqtt.zhihu.com",
    "appcloud2.in.zhihu.com",
    "vcardsdkservice.vivo.com.cn",
    "webp2p.letv.com",
}

SHARED_SERVICES = {
    "cloudfront.net",
    "amazonaws.com",
    "myqcloud.com",
    "aliyuncs.com",
    "akamaized.net",
    "akamaihd.net",
    "jsdelivr.net",
    "azureedge.net",
    "azurefd.net",
    "githubusercontent.com",
    "github.io",
    "cloudflare.net",
    "fastly.net",
    "googleusercontent.com",
}

PROTECTED_DOMAINS = {
    "google.com",
    "youtube.com",
    "googlevideo.com",
    "gstatic.com",
    "googleapis.com",
    "apple.com",
    "icloud.com",
    "microsoft.com",
    "live.com",
    "office.com",
    "github.com",
    "netflix.com",
    "nflxvideo.net",
    "amazon.com",
    "paypal.com",
    "chase.com",
}

DOMAIN_PATTERN = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}"
    r"[a-z0-9])?\.)+[a-z0-9-]{2,63}$",
    re.I,
)


def matches_domain(domain, parent):
    return domain == parent or domain.endswith("." + parent)


def valid_domain(domain):
    try:
        ipaddress.ip_address(domain)
        return False
    except ValueError:
        pass

    return (
        len(domain) <= 253
        and bool(DOMAIN_PATTERN.fullmatch(domain))
    )


def load_config(filename):
    path = CONFIG / filename

    if not path.exists():
        return set()

    domains = set()

    for line in path.read_text().splitlines():
        line = line.strip().lower().rstrip(".")

        if not line or line.startswith("#"):
            continue

        if not valid_domain(line):
            raise RuntimeError(
                f"Invalid domain in {filename}: {line}"
            )

        domains.add(line)

    return domains


def intersects(domain, rule, protected):
    return any(
        matches_domain(domain, parent)
        or (
            rule == "DOMAIN-SUFFIX"
            and matches_domain(parent, domain)
        )
        for parent in protected
    )


def read_source(local_file):
    if local_file:
        raw = Path(local_file).read_bytes()
    else:
        request = urllib.request.Request(
            SOURCE,
            headers={
                "User-Agent":
                f"PiHole-Blocklist-Converter/{VERSION}"
            },
        )

        with urllib.request.urlopen(
            request, timeout=30
        ) as response:
            raw = response.read(MAX_DOWNLOAD + 1)

    if not raw or len(raw) > MAX_DOWNLOAD:
        raise RuntimeError("Invalid source file size.")

    return raw.decode("utf-8-sig"), raw


def read_previous_rules():
    path = OUTPUT / "pihole-adblock4limbo.txt"

    if not path.exists():
        return set()

    return {
        line.strip()
        for line in path.read_text().splitlines()
        if line.strip()
        and not line.startswith(("#", "!"))
    }


def atomic_write(filename, content):
    target = OUTPUT / filename

    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=OUTPUT,
        delete=False,
    ) as handle:
        handle.write(content)
        temp_path = Path(handle.name)

    try:
        os.chmod(temp_path, 0o644)
        os.replace(temp_path, target)
    finally:
        temp_path.unlink(missing_ok=True)


def lines_text(entries):
    return "\n".join(entries) + "\n" if entries else ""


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--source",
        help="Read a local source file",
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview without writing output files",
    )

    parser.add_argument(
        "--force",
        action="store_true",
        help="Override change threshold only",
    )

    args = parser.parse_args()

    source, raw = read_source(args.source)

    manual_exclusions = load_config(
        "manual-exclusions.txt"
    )

    protected = (
        PROTECTED_DOMAINS
        | SHARED_SERVICES
        | REVIEW_DOMAINS
        | load_config("protected-domains.txt")
    )

    exact = set()
    suffix = set()
    keywords = set()
    review = set()
    invalid = set()
    excluded = set()
    duplicates = 0

    stats = Counter()
    rule_types = Counter()

    for line in source.splitlines():
        line = line.strip()

        if not line:
            stats["blank_lines"] += 1
            continue

        if line.startswith(("#", "//", ";")):
            stats["comment_lines"] += 1
            continue

        stats["active_lines"] += 1

        parts = [p.strip() for p in line.split(",")]

        if len(parts) != 3:
            invalid.add(line)
            continue

        rule, domain, action = parts
        rule = rule.upper()
        domain = domain.lower().rstrip(".")

        rule_types[rule] += 1

        if action.lower() != "reject":
            stats["non_reject"] += 1
            continue

        if rule == "DOMAIN-KEYWORD":
            keywords.add(domain)
            continue

        if rule not in {"DOMAIN", "DOMAIN-SUFFIX"}:
            invalid.add(line)
            continue

        if not valid_domain(domain):
            invalid.add(line)
            continue

        entry = (
            f"||{domain}^"
            if rule == "DOMAIN-SUFFIX"
            else domain
        )

        if intersects(domain, rule, manual_exclusions):
            excluded.add(entry)
            continue

        if intersects(domain, rule, protected):
            review.add(entry)
            continue

        target = suffix if rule == "DOMAIN-SUFFIX" else exact

        if domain in target:
            duplicates += 1

        target.add(domain)

    before_dedup = len(exact) + len(suffix)

    suffix = {
        domain for domain in suffix
        if not any(
            domain != parent
            and matches_domain(domain, parent)
            for parent in suffix
        )
    }

    exact = {
        domain for domain in exact
        if not any(
            matches_domain(domain, parent)
            for parent in suffix
        )
    }

    redundant = before_dedup - len(exact) - len(suffix)

    rules = exact | {
        f"||{domain}^" for domain in suffix
    }

    previous = read_previous_rules()
    added = rules - previous
    removed = previous - rules

    change_ratio = (
        len(added | removed) / len(previous)
        if previous else None
    )

    errors = []

    if len(rules) < MIN_RULES:
        errors.append(
            f"Minimum rule count not met: {len(rules)}"
        )

    if (
        change_ratio is not None
        and change_ratio > MAX_CHANGE
        and not args.force
    ):
        errors.append(
            f"Change threshold exceeded: "
            f"{change_ratio:.2%}"
        )

    report = {
        "converter_version": VERSION,
        "updated": datetime.now(timezone.utc).isoformat(),
        "source": str(args.source or SOURCE),
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "source_lines": len(source.splitlines()),
        "active_lines": stats["active_lines"],
        "source_rule_types": dict(rule_types),
        "exact_domains": len(exact),
        "suffix_domains": len(suffix),
        "total_rules": len(rules),
        "duplicate_rules": duplicates,
        "redundant_rules": redundant,
        "review_required": len(review),
        "keyword_rules": len(keywords),
        "manual_exclusions": len(excluded),
        "invalid_rules": len(invalid),
        "non_reject": stats["non_reject"],
        "previous_rules": len(previous),
        "added_rules": len(added),
        "removed_rules": len(removed),
        "change_ratio": change_ratio,
        "dry_run": args.dry_run,
        "validation": "failed" if errors else "passed",
        "errors": errors,
    }

    print(json.dumps(report, indent=2))

    if errors:
        raise SystemExit(
            "Validation failed. Existing files preserved."
        )

    if args.dry_run:
        print("\nDry run complete. No files modified.")
        return

    OUTPUT.mkdir(exist_ok=True)

    header = [
        "# Pi-hole Enhanced Blocklist",
        f"# Converter version: {VERSION}",
        "# Derived from limbopro/Adblock4limbo",
        "# Source: " + SOURCE,
        "# Candidate rules; testing recommended.",
        "",
    ]

    files = {
        "review-required.txt": lines_text(sorted(review)),
        "keywords-review.txt": lines_text(sorted(keywords)),
        "invalid-rules.txt": lines_text(sorted(invalid)),
        "excluded-rules.txt": lines_text(sorted(excluded)),
        "upstream-original.txt": source,
        "added-rules.txt": lines_text(sorted(added)),
        "removed-rules.txt": lines_text(sorted(removed)),
        "report.json": json.dumps(report, indent=2) + "\n",
        "pihole-adblock4limbo.txt":
            lines_text(header + sorted(rules)),
    }

    for filename, content in files.items():
        atomic_write(filename, content)

    print("\nConversion completed successfully.")


if __name__ == "__main__":
    main()
