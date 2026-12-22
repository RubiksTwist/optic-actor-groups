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
from collections import defaultdict
from datetime import date

KINDS = {"same_as": "same", "overlaps_with": "related", "distinct_from": "apart"}
QUOTE_LIMIT = 320
# OPTIC files these as actors, but they are malware, a kit, a chatbot, a kind of scam or a loose phrase.
NOT_GROUPS = {
    "CHANITOR", "CryptoRom", "Duqu", "ExileRAT", "FakeUpdates", "FlowerStorm", "Gatak", "GOLD", "government-backed attacks",
    "Group B", "Hancitor", "KawaiiGPT", "Lumma Stealer", "NanHaiShu", "Nuclear", "Panda", "Revcode", "Rockstar2FA",
    "Sha Zhu Pan", "Shamoon", "Shamoon 2", "SocGholish", "Spider", "Stuxnet", "SUNBURST", "Taidoor", "WormGPT", "WormGPT 4",
    "Zebrocy",
}

# Pairs OPTIC files as related whose sentence only shares a ranking, a tactic or a victim between the two names. Found by
# reading every quote between groups on 21 December 2026.
NOT_RELATED = {frozenset(pair) for pair in [
    ("LockBit", "Akira"), ("Fog", "Akira"), ("REvil", "DarkSide"), ("REvil", "NetWalker"), ("Cuba", "Play"), ("TeamPCP", "Vect"),
    ("Forest Blizzard", "Void Blizzard"), ("Pressure Chollima", "Golden Chollima"), ("Nickel Gladstone", "Nickel Academy"),
    ("APT38", "APT37"), ("JavaGhost", "Scattered Spider"), ("Cycldek", "Naikon"), ("Prometei", "Prometheus"),
]}


def key(name):
    return re.sub(r"\s+", " ", name).strip().casefold()


def spans(name, text):
    """Where a name appears, however the text spaces or hyphenates it."""
    parts = re.findall(r"[a-z0-9$.]+", name.lower())
    return [m.span() for m in re.finditer(r"(?<![a-z0-9])" + r"[\s\-_‑–]*".join(map(re.escape, parts)) + r"(?![a-z0-9])", text, re.I)]


def cut(text, start, end, room):
    """text[start:end] widened by up to `room` characters, with whole words and an ellipsis at each cut."""
    left, right = max(0, start - room // 3), min(len(text), end + room - room // 3)
    left = text.find(" ", left, start + 1) + 1 if left else 0
    right = max(text.rfind(" ", end, right), end) if right < len(text) else right
    return ("… " if left else "") + text[left:right].strip() + (" …" if right < len(text) else "")


def shorten(quote, names):
    """The part of a passage that holds both names. Two parts when they are far apart."""
    text = re.sub(r"\s+", " ", re.sub(r"(^|\s)#+(?=\s|$)|^\| ", " ", quote.replace("\nPassage: ", " … "))).strip()
    if len(text) <= QUOTE_LIMIT:
        return text
    left, right = (spans(name, text) for name in names)
    if not left or not right:
        start, end = (left or right or [(0, 0)])[0]
        return cut(text, start, end, QUOTE_LIMIT - (end - start))
    a, b = min(((a, b) for a in left for b in right), key=lambda pair: max(pair[0][1], pair[1][1]) - min(pair[0][0], pair[1][0]))
    start, end = min(a[0], b[0]), max(a[1], b[1])
    if end - start <= QUOTE_LIMIT:
        return cut(text, start, end, QUOTE_LIMIT - (end - start))
    return re.sub(r"… …", "…", " ".join(cut(text, *span, QUOTE_LIMIT // 2) for span in sorted((a, b))))


def shown_links(same, reports):
    """Every quoted link, plus the fewest list-only links that still tie each name to its group. A list ties all its names
    to each other, which is too many lines to read."""
    root = {}

    def find(i):
        while root.setdefault(i, i) != i:
            i = root[i]
        return i

    kept = []
    order = sorted(same, key=lambda p: (not same[p]["quoted"], not same[p]["bridge"], -len(same[p]["sources"]), -max(reports[p[0]], reports[p[1]]), p))
    for left, right in order:
        a, b = find(left), find(right)
        if same[left, right]["quoted"] or a != b or same[left, right]["bridge"]:
            kept.append((left, right))
        root[a] = b
    return set(kept)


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
        if left not in names or right not in names:
            continue
        kind = KINDS[claim["type"]]
        if kind != "related" or frozenset((names[left]["name"], names[right]["name"])) not in NOT_RELATED:
            claims[left, right, kind].append(claim)
    linked = {end for left, right, _ in claims for end in (left, right)}
    names = {i: n for i, n in names.items() if i in linked}

    group_ids = list(dict.fromkeys(n["group"] for n in names.values()))
    group_at = {g: i for i, g in enumerate(group_ids)}
    members = defaultdict(list)
    for n in names.values():
        members[n["group"]].append(n["name"])
    attack_of = {n["name"]: {ref for ref, aliases in attack.items() if key(n["name"]) in aliases} for n in names.values()}
    groups = []
    for g in group_ids:
        split = [[ref, sorted(m for m in members[g] if ref in attack_of[m])] for ref in attack]
        split = sorted(([ref, found] for ref, found in split if found), key=lambda part: -len(part[1]))
        name = next(n["group_name"] for n in names.values() if n["group"] == g)
        groups.append({"name": name, "reports": export["group_reports"].get(g, 0), "split": split if len(split) > 1 and len(members[g]) > 1 else None})

    same, crossed = {}, set()
    for (left, right, kind), found in sorted(claims.items(), key=lambda item: (not any(c["quote"] for c in item[1]), -len({c["source"] for c in item[1]}), item[0])):
        if kind != "same":
            continue
        # The first link between two groups that ATT&CK keeps apart says why OPTIC joins them.
        a, b = attack_of[names[left]["name"]], attack_of[names[right]["name"]]
        parts = (names[left]["group"], *sorted((min(a), min(b)))) if a and b and a.isdisjoint(b) else None
        same[left, right] = {"quoted": any(c["quote"] for c in found), "sources": {c["source"] for c in found}, "bridge": parts is not None and parts not in crossed}
        crossed.add(parts)
    shown = shown_links(same, {i: n["reports"] for i, n in names.items()})

    node_at = {i: at for at, i in enumerate(names)}
    articles, article_at, links = [], {}, []
    for (left, right, kind), found in sorted(claims.items(), key=lambda item: (node_at[item[0][0]], node_at[item[0][1]], item[0][2])):
        if kind == "same" and (left, right) not in shown:
            continue
        pair = (names[left]["name"], names[right]["name"])
        # Quoted claims first, the shortest quote that names both sides leading.
        found.sort(key=lambda c: (not c["quote"], not all(spans(n, c["quote"]) for n in pair), len(c["quote"])))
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
