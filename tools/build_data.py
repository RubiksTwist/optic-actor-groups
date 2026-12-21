"""Turn an OPTIC export into data.json for the page.

    python3 build_data.py export.json enterprise-attack.json > ../data.json   then   node layout.mjs ../data.json

data.json:
  built     day this file was made
  attack    version of MITRE ATT&CK the disagreements were checked against
  groups    {name, reports, split}   split: [[ATT&CK group, [names]], ...] when ATT&CK lists the names as several groups
  nodes     [name, group, reports]
  links     [from, to, kind, [[source, article], ...], quote]   the first source is the one quoted
  articles  [url, title, year]
"""
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import date

KINDS = {"same_as": "same", "overlaps_with": "related", "distinct_from": "apart"}
QUOTE_LIMIT = 320
# OPTIC files these as actors, but they are a country, malware, a phishing kit or a loose phrase.
NOT_GROUPS = {
    "North Korea", "Panda", "Shamoon", "Shamoon 2", "Duqu", "Duqu 2.0", "ExileRAT", "NanHaiShu", "CHANITOR", "SocGholish",
    "Rockstar2FA", "FlowerStorm", "Trickbot actors", "Aggah activity", "other groups exploiting Exchange vulnerabilities",
}

# Sentences OPTIC files under the wrong kind, found by reading every quote between groups on 21 December 2026.
# The start of the quote, then the right kind, or None when the sentence says nothing about a link.
MISREAD = {
    "At the time of writing, we don’t believe x4k": "apart",
    "we don’t have any reason to believe that DragonRank": "apart",
    "APT3 and APT18 took a slightly different approach": "apart",
    "Malicious activities that we associate with DeathStalker": "related",
    "APT29 compromised the Democratic National Committee": None,
    "While we have observed other suspected North Korean threat groups such as TEMP.Hermit": None,
    "In late August, Talos became aware of several prominent ransomware operations": None,
    "Qilin accounts for the largest share at 16.4%": None,
    "Aspects of COBALT ILLUSION operations had previously been reported": None,
    "there was no evidence that BlackCat was deployed in this incident": None,
    "Turla is not the only APT group that has used satellite-based": None,
}


def kind_of(claim):
    return next((kind for start, kind in MISREAD.items() if claim["quote"].startswith(start)), KINDS[claim["type"]])


def key(name):
    return re.sub(r"\s+", " ", name).strip().casefold()


def shorten(quote, names):
    """The quote without markdown headings, cut at word ends around the two names, with an ellipsis for each cut."""
    text = re.sub(r"(?m)^#+ .*$", " ", quote) if "\n" in quote else re.sub(r"^#+ (Executive Summary|Introduction) ", "", quote)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) <= QUOTE_LIMIT:
        return text
    found = [text.casefold().find(key(name)) for name in names]
    first = min((at for at in found if at >= 0), default=0)
    start = text.rfind(" ", 0, max(first - 60, 0)) + 1 if first > 60 else 0
    end = start + QUOTE_LIMIT
    if end < len(text):
        end = text.rfind(" ", start, end)
    return ("… " if start else "") + text[start:end].strip() + (" …" if end < len(text) else "")


def attack_groups(path):
    """Current ATT&CK groups by name. Revoked entries are left out: ATT&CK has already folded them into another group."""
    bundle = json.load(open(path))
    version = next((o["x_mitre_version"] for o in bundle["objects"] if o["type"] == "x-mitre-collection"), "unknown")
    return version, {
        o["name"]: {key(alias) for alias in [o["name"], *o.get("aliases", [])]}
        for o in bundle["objects"]
        if o["type"] == "intrusion-set" and not o.get("revoked") and not o.get("x_mitre_deprecated")
    }


def main(export_path, attack_path):
    export = json.load(open(export_path))
    version, attack = attack_groups(attack_path)

    names = {n["id"]: n for n in export["names"] if n["name"] not in NOT_GROUPS}
    claims = defaultdict(list)
    for claim in export["claims"]:
        left, right = sorted((claim["left"], claim["right"]))
        kind = kind_of(claim)
        if kind and left in names and right in names and left != right:
            claims[left, right, kind].append(claim)
    linked = {end for left, right, _ in claims for end in (left, right)}
    size = Counter(n["group"] for n in names.values())
    names = {i: n for i, n in names.items() if i in linked or size[n["group"]] > 1}

    group_ids = list(dict.fromkeys(n["group"] for n in names.values()))
    group_at = {g: i for i, g in enumerate(group_ids)}
    members = defaultdict(list)
    for n in names.values():
        members[n["group"]].append(n["name"])
    groups = []
    for g in group_ids:
        split = [[ref, sorted(m for m in members[g] if key(m) in aliases)] for ref, aliases in attack.items()]
        split = sorted(([ref, found] for ref, found in split if found), key=lambda part: -len(part[1]))
        name = next(n["group_name"] for n in names.values() if n["group"] == g)
        groups.append({"name": name, "reports": export["group_reports"].get(g, 0), "split": split if len(split) > 1 and len(members[g]) > 1 else None})

    node_at = {i: at for at, i in enumerate(names)}
    articles, article_at, links = [], {}, []
    for (left, right, kind), found in sorted(claims.items(), key=lambda item: (node_at[item[0][0]], node_at[item[0][1]], item[0][2])):
        pair = (names[left]["name"], names[right]["name"])
        # Quoted claims first, the shortest quote that names both sides leading.
        found.sort(key=lambda c: (not c["quote"], not all(key(n) in key(c["quote"]) for n in pair), len(c["quote"])))
        sources = {}
        for claim in found:
            url = claim["url"] if (claim["url"] or "").startswith(("https://", "http://")) else None
            if url and url not in article_at:
                article_at[url] = len(articles)
                articles.append([url, claim["title"], (claim["date"] or "")[:4]])
            sources.setdefault(claim["source"], article_at.get(url))
        links.append([node_at[left], node_at[right], kind, [list(s) for s in sources.items()], shorten(found[0]["quote"], pair)])

    json.dump({"built": date.today().strftime("%-d %B %Y"), "attack": version, "groups": groups,
               "nodes": [[n["name"], group_at[n["group"]], n["reports"]] for n in names.values()],
               "links": links, "articles": articles}, sys.stdout, ensure_ascii=False, separators=(",", ":"))


main(*sys.argv[1:])
