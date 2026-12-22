# OPTIC actor name groups

An interactive graph of threat actor names that security vendors say refer to one group.

**Live page:** https://rubikstwist.github.io/optic-actor-groups/

Every ring is one group, and every dot in it is a name for that group. Bigger dots appear in more reports. Blue lines join names a vendor calls related, such as a sub-group or the operator of a ransomware brand. Pick a group to read the vendor sentence behind each link and open the report it came from.

- **Red rings** are groups that MITRE ATT&CK lists as two or more separate groups. ATT&CK entries that were retired or merged don't count.
- **Grey dots** are names OPTIC has not matched to a group. That doesn't mean no match exists.
- **Dashed lines** show when a vendor tracks two names as separate groups. They appear when you pick a group.

## Data

`data.json` comes from [OPTIC](https://opticlab.net/), exported on 21 December 2026. It has 899 names in 224 groups. OPTIC records what vendors state, with the quote. It makes no attribution calls of its own.

Two names share a group when MITRE ATT&CK lists them together, when two independent sources say so, or when a vendor says so about a name of its own. The sources are vendor reports and the name lists that ATT&CK, MISP, Microsoft and CrowdStrike publish. A model reads each report sentence to check that it says the names are one group. Spellings of one name, such as Black Basta and BlackBasta, share one dot.

Known gaps:

- Some matches are missing. OPTIC finds 1,126 of the 1,618 name pairs (70%) in [ETDA's threat group cards](https://apt.etda.or.th/cgi-bin/aptgroups.cgi), a list it never uses. No source OPTIC holds directly links the names in 382 of the 492 missing pairs.
- Vendors disagree, and a name can only be in one ring. Famous Chollima holds both North Korea's fake IT workers and the Contagious Interview hackers, because CrowdStrike tracks them as one group. Other vendors keep them apart.
- TA413 is in Tropic Trooper on the word of one vendor, Sophos.
- `tools/build_data.py` leaves out 29 names that are not groups, and 13 pairs whose sentence shows no real link. Both lists are at the top of that file.
- A name list ties all its names to each other. The page shows only the list links it needs to tie each name to its group.

## Rebuild the data

`tools/export.sql` reads the OPTIC database and changes nothing. The other input is `enterprise-attack.json` from [MITRE's STIX data](https://github.com/mitre-attack/attack-stix-data).

```
cd tools && npm install
psql -At -f export.sql "$OPTIC_DATABASE_URL" > export.json
python3 build_data.py export.json enterprise-attack.json > ../data.json
node layout.mjs ../data.json
```

## How the page works

One static page with no build step. [sigma.js](https://www.sigmajs.org/) draws the dots and lines with WebGL. `layout.mjs` decides which groups sit near each other. The page then fits the rings to the window without overlaps, so it opens on a finished, still picture. Without WebGL, the page points to the table of groups below the graph.

To run it locally, start `python3 -m http.server` in this folder and open http://localhost:8000/.
