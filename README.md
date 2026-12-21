# OPTIC actor name groups

An interactive graph of threat actor names that security vendors say refer to one group.

**Live page:** https://rubikstwist.github.io/optic-actor-groups/

Every ring is one group, and every dot in it is a name for that group. Bigger dots appear in more reports. Blue lines join names a vendor calls related, such as a sub-group or the operator of a ransomware brand. Pick a group to read the vendor sentence behind each link and open the report it came from.

- **Red rings** are groups that MITRE ATT&CK lists as two or more separate groups. ATT&CK entries that were retired or merged don't count.
- **Grey dots** are names OPTIC has not matched to a group. That doesn't mean no match exists.
- **Dashed lines** show when a vendor looked at two names and found no link. They appear when you pick a group.

## Data

`data.json` comes from [OPTIC](https://opticlab.net/), exported on 21 December 2026. OPTIC records what vendors state, with the quote. It makes no attribution calls of its own.

Known gaps:

- Some names are still split by spelling, such as Lazarus and Lazarus Group.
- Some well-known aliases are missing from their group. Wicked Panda, for example, should be in APT41.
- `tools/build_data.py` leaves out 15 names that are not groups, and corrects 11 quotes that OPTIC filed under the wrong kind of link. Both lists are at the top of that file.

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
