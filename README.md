# Pi-hole Enhanced Blocklist

An independently maintained DNS blocklist derived from
Adblock4limbo, designed for Pi-hole v6.

## Features

- Exact domain blocking
- ABP-style domain suffix blocking
- Duplicate and redundant rule removal
- Protected domain filtering
- Manual exclusions
- High-risk rule isolation
- Minimum rule count validation
- Abnormal change detection
- Last Known Good protection against validation failures
- Daily automated updates (planned)

## Blocklist

The generated Pi-hole-compatible blocklist is located at:

output/pihole-adblock4limbo.txt

## Conversion Policy

| Source rule | Treatment |
|---|---|
| DOMAIN | Exact domain |
| DOMAIN-SUFFIX | ABP suffix rule |
| DOMAIN-KEYWORD | Review only |
| IP addresses | Excluded |
| Disabled rules | Excluded |
| Protected domains | Review only |

## Update Protection

- Minimum valid rules: 100
- Maximum automatic rule change: 20%
- Failed validation preserves the previous blocklist.
- Manual override requires explicit execution.

## Configuration

- config/manual-exclusions.txt
- config/protected-domains.txt

## Usage

Run the converter:

    python3 convert.py

Preview an update without writing files:

    python3 convert.py --dry-run

Use a local source:

    python3 convert.py --source upstream-original.list

## Privacy

Private network analysis, client information, DNS query
history and local Gravity snapshots are not published.

## Disclaimer

DNS-level blocking cannot remove every advertisement.
False positives are possible. Test the list with a
dedicated Pi-hole group before wider deployment.

## Credits

Original source:
https://github.com/limbopro/Adblock4limbo

Copyright (c) 2022 Adblock4limbo original author.

The upstream copyright and MIT license are retained
in the LICENSE file. Third-party rules may be subject
to additional licensing conditions.
